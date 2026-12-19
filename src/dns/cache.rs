//! DNS transactions are cached by complete query (without ID), transport and network context.
use super::{DnsDial, Resolver};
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

#[derive(Eq, PartialEq, Hash)]
struct RequestKey {
    query: Vec<u8>,
    server: usize,
    epoch: u64,
}
pub(crate) struct Refresh {
    // The existing cache key stays immutable even if it is evicted while
    // the query buffer from this lookup is used for the outgoing request.
    tracked: Arc<RequestKey>,
    request: RequestKey,
    question: Query,
}

pub(super) enum Answer {
    Uncached(Message),
    Shared(Arc<Message>, Option<u32>),
}

impl Answer {
    pub fn message(&self) -> &Message {
        match self {
            Self::Uncached(message) => message,
            Self::Shared(message, _) => message,
        }
    }

    /// Only wire replies need a caller-specific ID and remaining lifetime.
    /// Address lookups read the immutable answer directly outside the lock.
    pub fn into_reply(self, id: u16) -> Message {
        let mut reply = match self {
            Self::Uncached(message) => message,
            Self::Shared(message, remaining) => {
                let mut reply = Arc::unwrap_or_clone(message);
                if let Some(ttl) = remaining {
                    retime(&mut reply, ttl);
                }
                reply
            }
        };
        reply.set_id(id);
        reply
    }
}

struct Cached {
    reply: Arc<Message>,
    expires: Instant,
    sequence: u64,
    bytes: usize,
}
#[derive(Default)]
pub(super) struct WireCache {
    entries: HashMap<Arc<RequestKey>, Cached>,
    expirations: BTreeMap<(Instant, u64), Arc<RequestKey>>,
    refreshing: HashSet<Arc<RequestKey>>,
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
    // NXDOMAIN can include a CNAME chain for the queried alias. Its records
    // do not turn the missing target into a positive cache entry.
    if reply.response_code() == ResponseCode::NXDomain || reply.answers().is_empty() {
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

#[test]
fn negative_alias_answer_respects_the_authority_lifetime() {
    use hickory_proto::rr::{
        Name, RecordType,
        rdata::{CNAME, SOA},
    };
    let alias = Name::from_ascii("alias.test.").unwrap();
    let zone = Name::from_ascii("test.").unwrap();
    let mut message = Message::new();
    message
        .add_query(Query::query(alias.clone(), RecordType::A))
        .set_response_code(ResponseCode::NXDomain)
        .add_answer(Record::from_rdata(
            alias,
            300,
            RData::CNAME(CNAME(Name::from_ascii("missing.test.").unwrap())),
        ));
    message.add_name_server(Record::from_rdata(
        zone.clone(),
        120,
        RData::SOA(SOA::new(zone.clone(), zone, 1, 600, 60, 3600, 15)),
    ));
    assert_eq!(ttl(&message), 15);
    message.name_servers_mut().clear();
    assert_eq!(ttl(&message), 0);
    message.set_response_code(ResponseCode::NoError);
    assert_eq!(ttl(&message), 300);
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
    ) -> io::Result<Answer> {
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
            if let Some((stored, entry)) = cache.entries.get_key_value(&key) {
                let fresh = entry.expires > now;
                if fresh || now.saturating_duration_since(entry.expires) < self.config.stale_window
                {
                    let reply = entry.reply.clone();
                    let remaining = if fresh {
                        entry.expires.duration_since(now).as_secs() as u32
                    } else {
                        if cache.refreshing.len() < 64 && !cache.refreshing.contains(stored) {
                            let tracked = stored.clone();
                            if dial.refresh(Refresh {
                                tracked: tracked.clone(),
                                request: key,
                                question: question.clone(),
                            }) {
                                cache.refreshing.insert(tracked);
                            }
                        }
                        1
                    };
                    return Ok(Answer::Shared(reply, Some(remaining)));
                }
            }
        }
        // Preserve any preloaded response, but never populate the cache
        // from the OS. Use the original question instead of decoding it again.
        if self.config.servers[server].kind == super::Transport::Local {
            return tokio::time::timeout(
                super::transport::EXCHANGE_TIMEOUT,
                self.local_query(request, dial, key.query),
            )
            .await?
            .map(Answer::Uncached);
        }
        self.fetch_wire(key, question, dial).await
    }

    pub(crate) async fn refresh_wire(&self, refresh: Refresh, dial: &impl DnsDial) {
        let _ = self
            .fetch_wire(refresh.request, &refresh.question, dial)
            .await;
        self.cache
            .lock()
            .unwrap()
            .refreshing
            .remove(&refresh.tracked);
    }

    async fn fetch_wire(
        &self,
        mut key: RequestKey,
        q: &Query,
        dial: &impl DnsDial,
    ) -> io::Result<Answer> {
        let server = &self.config.servers[key.server];
        let cacheable = !self.config.disable_cache;
        let sequence = if cacheable {
            let mut c = self.cache.lock().unwrap();
            c.sequence += 1;
            c.sequence
        } else {
            0
        };
        let reply = server.exchange(dial, &mut key.query, q).await?;
        if !cacheable || !reply.signature().is_empty() {
            return Ok(Answer::Uncached(reply));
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
            return Ok(Answer::Uncached(reply));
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
            let reply = Arc::new(reply);
            c.insert(
                key,
                Cached {
                    reply: reply.clone(),
                    expires: now + Duration::from_secs(lifetime.into()),
                    bytes: size,
                    sequence,
                },
            );
            return Ok(Answer::Shared(reply, None));
        }
        Ok(Answer::Uncached(reply))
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
                        reply: Arc::new(query),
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
