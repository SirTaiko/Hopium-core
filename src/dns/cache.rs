//! DNS transactions are cached by complete query (without ID), transport and network context.
use super::{DnsDial, Resolver, check_envelope};
use crate::wire::invalid;
use hickory_proto::{
    op::{Message, Query, ResponseCode},
    rr::{RData, Record},
};
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    io,
    sync::Arc,
    time::{Duration, Instant},
};

#[derive(Clone, Eq, PartialEq, Hash)]
pub(crate) struct RequestKey {
    query: Vec<u8>,
    server: usize,
    epoch: u64,
}
pub(super) struct Cached {
    reply: Message,
    expires: Instant,
    sequence: u64,
    bytes: usize,
}
#[derive(Default)]
pub(super) struct WireCache {
    entries: HashMap<Arc<RequestKey>, Cached>,
    expirations: BTreeMap<(Instant, u64), Arc<RequestKey>>,
    refreshing: HashSet<RequestKey>,
    bytes: usize,
    sequence: u64,
}

impl WireCache {
    fn remove(&mut self, key: &RequestKey) {
        if let Some(previous) = self.entries.remove(key) {
            self.expirations
                .remove(&(previous.expires, previous.sequence));
            self.bytes -= previous.bytes;
        }
    }

    fn insert(&mut self, key: RequestKey, entry: Cached) {
        let key = Arc::new(key);
        // The sequence distinguishes replies with identical expiration times.
        self.expirations
            .insert((entry.expires, entry.sequence), key.clone());
        self.bytes += entry.bytes;
        self.entries.insert(key, entry);
    }
}

fn ttl(reply: &Message) -> u32 {
    if reply.truncated()
        || !matches!(
            reply.response_code(),
            ResponseCode::NoError | ResponseCode::NXDomain
        )
    {
        return 0;
    }
    let min = reply
        .answers()
        .iter()
        .chain(reply.name_servers())
        .chain(reply.additionals())
        .map(Record::ttl)
        .min()
        .unwrap_or(0);
    if reply.answers().is_empty() {
        reply
            .name_servers()
            .iter()
            .find_map(|r| match r.data() {
                RData::SOA(soa) => Some(min.min(soa.minimum())),
                _ => None,
            })
            .unwrap_or(0)
    } else {
        min
    }
}
pub(super) fn retime(reply: &mut Message, ttl: u32) {
    let update = |records: &mut Vec<Record>| {
        for rr in records {
            rr.set_ttl(ttl);
        }
    };
    update(reply.answers_mut());
    update(reply.name_servers_mut());
    update(reply.additionals_mut());
}
impl Resolver {
    pub(super) async fn cached_query(
        &self,
        request: &Message,
        server: usize,
        epoch: u64,
        dial: &impl DnsDial,
    ) -> io::Result<Message> {
        let question = request
            .query()
            .ok_or_else(|| invalid("missing DNS question"))?;
        // Serialize once. Only the two-byte transaction ID differs between
        // the cache key and the outgoing request (including a TCP retry).
        let mut query = request
            .to_vec()
            .map_err(|_| invalid("invalid DNS question"))?;
        query[..2].fill(0);
        let key = RequestKey {
            query,
            server,
            epoch,
        };
        if !self.config.disable_cache {
            let now = Instant::now();
            let mut cache = self.cache.lock().unwrap();
            if let Some(entry) = cache.entries.get(&key) {
                let fresh = entry.expires > now;
                let stale = now.saturating_duration_since(entry.expires) < self.config.stale_window;
                if fresh || stale {
                    let expires = entry.expires;
                    let mut reply = entry.reply.clone();
                    // Track in-flight work independently of cache eviction.
                    if !fresh
                        && cache.refreshing.len() < 64
                        && !cache.refreshing.contains(&key)
                        && dial.refresh(key.clone())
                    {
                        cache.refreshing.insert(key);
                    }
                    drop(cache);
                    reply.set_id(request.id());
                    retime(
                        &mut reply,
                        if fresh {
                            expires.saturating_duration_since(now).as_secs() as u32
                        } else {
                            1
                        },
                    );
                    return Ok(reply);
                }
            }
        }
        let mut reply = self.fetch_wire(key, question, dial).await?;
        reply.set_id(request.id());
        Ok(reply)
    }

    pub(crate) async fn refresh_wire(&self, key: RequestKey, dial: &impl DnsDial) {
        if let Ok(request) = Message::from_vec(&key.query)
            && let Some(question) = request.query()
        {
            let _ = self.fetch_wire(key.clone(), question, dial).await;
        }
        self.cache.lock().unwrap().refreshing.remove(&key);
    }

    async fn fetch_wire(
        &self,
        mut key: RequestKey,
        q: &Query,
        dial: &impl DnsDial,
    ) -> io::Result<Message> {
        let server = &self.config.servers[key.server];
        let cacheable = !self.config.disable_cache && server.kind != "local";
        let sequence = if cacheable {
            let mut c = self.cache.lock().unwrap();
            c.sequence += 1;
            c.sequence
        } else {
            0
        };
        let id = getrandom::u32().map_err(|_| io::Error::other("DNS query ID unavailable"))? as u16;
        key.query[..2].copy_from_slice(&id.to_be_bytes());
        #[cfg(windows)]
        let physical_transports = Some(&self.physical_transports);
        #[cfg(not(windows))]
        let physical_transports = None;
        let reply = tokio::time::timeout(Duration::from_secs(8), async {
            let mut r = server
                .exchange(dial, &key.query, false, physical_transports)
                .await?;
            check_envelope(&r, id, q)?;
            if r.truncated() && server.kind == "udp" {
                r = server
                    .exchange(dial, &key.query, true, physical_transports)
                    .await?;
                check_envelope(&r, id, q)?;
            }
            Ok::<_, io::Error>(r)
        })
        .await??;
        if !cacheable || !reply.signature().is_empty() {
            return Ok(reply);
        }
        key.query[..2].fill(0);
        let lifetime = ttl(&reply);
        let now = Instant::now();
        let size = if lifetime > 0 {
            key.query.len()
                + reply
                    .to_vec()
                    .map_err(|_| invalid("cannot serialize DNS reply"))?
                    .len()
        } else {
            0
        };
        let mut c = self.cache.lock().unwrap();
        if c.entries.get(&key).is_some_and(|e| e.sequence > sequence) {
            return Ok(reply);
        }
        c.remove(&key);
        if lifetime > 0 {
            while c.entries.len() >= self.max_entries || c.bytes + size > 8 * 1024 * 1024 {
                let Some((_, key)) = c.expirations.pop_first() else {
                    break;
                };
                let old = c.entries.remove(&key).unwrap();
                c.bytes -= old.bytes;
            }
            c.insert(
                key,
                Cached {
                    reply: reply.clone(),
                    expires: now + Duration::from_secs(lifetime.into()),
                    bytes: size,
                    sequence,
                },
            );
        }
        Ok(reply)
    }
}

#[cfg(all(test, feature = "tun", feature = "process", feature = "fakeip"))]
impl Resolver {
    /// A complete synthetic answer in each transport context makes a router's
    /// choice observable without querying infrastructure named in a profile.
    pub(crate) fn fixture_answers(
        &self,
        name: &str,
        epoch: u64,
        geo: bool,
    ) -> HashMap<String, std::net::IpAddr> {
        use hickory_proto::{
            op::{MessageType, Query},
            rr::{
                Name, RecordType,
                rdata::{A, AAAA},
            },
        };
        use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
        let mut labels = HashMap::new();
        let mut cache = self.cache.lock().unwrap();
        for (server, spec) in self.config.servers.iter().enumerate() {
            let ip4 = if geo {
                Ipv4Addr::new(192, 0, 2, 1)
            } else {
                Ipv4Addr::new(203, 0, 113, server as u8 + 1)
            };
            let ip6 = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, server as u16 + 1);
            labels.insert(spec.tag.clone(), IpAddr::V4(ip4));
            for (ty, answer) in [
                (RecordType::A, RData::A(A(ip4))),
                (RecordType::AAAA, RData::AAAA(AAAA(ip6))),
            ] {
                let mut n = Name::from_ascii(name).unwrap();
                n.set_fqdn(true);
                let mut query = Message::new();
                query
                    .set_recursion_desired(true)
                    .add_query(Query::query(n.clone(), ty));
                let key = RequestKey {
                    query: query.to_vec().unwrap(),
                    epoch,
                    server,
                };
                query
                    .set_message_type(MessageType::Response)
                    .add_answer(Record::from_rdata(n, 300, answer));
                let bytes = key.query.len() + query.to_vec().unwrap().len();
                cache.remove(&key);
                cache.sequence += 1;
                let sequence = cache.sequence;
                cache.insert(
                    key,
                    Cached {
                        reply: query,
                        expires: Instant::now() + Duration::from_secs(300),
                        sequence,
                        bytes,
                    },
                );
            }
        }
        labels
    }
}
