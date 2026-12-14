//! Each interface has its own finite table. Payload storage grows only for
//! bytes actually received. An overlap poisons this ID until its fixed deadline.
use super::ip::{Fragment, Ip, finish_v4};
use std::{
    collections::{BTreeMap, HashMap},
    net::IpAddr,
    time::{Duration, Instant},
};

const MAX_DATAGRAMS: usize = 64;
const MAX_PIECES: usize = 256;
const TIMEOUT: Duration = Duration::from_secs(60);

#[derive(Clone, Copy, Hash, Eq, PartialEq)]
struct Key(IpAddr, IpAddr, u8, u32);
struct Entry {
    expires: Instant,
    pieces: Option<Pieces>,
}
#[derive(Default)]
struct Pieces {
    signature: Vec<u8>,
    head: Vec<u8>,
    quote: Vec<u8>,
    parts: BTreeMap<usize, Vec<u8>>,
    bytes: usize,
    end: Option<usize>,
    ecn_mask: u8,
}
#[derive(Default)]
pub(super) struct Reassembly(HashMap<Key, Entry>);

/// Finalize the assembled packet. For IPv6 the fragment header has already
/// been omitted. Restore the next-header field of its predecessor.
fn finish(packet: &mut [u8], f: Fragment, proto: u8, ecn: u8) {
    if packet[0] >> 4 == 4 {
        packet[1] = (packet[1] & !3) | ecn;
        packet[6..8].fill(0);
        finish_v4(packet);
    } else {
        packet[1] = (packet[1] & !0x30) | (ecn << 4);
        let len = (packet.len() - 40) as u16;
        packet[4..6].copy_from_slice(&len.to_be_bytes());
        packet[f.previous] = proto;
    }
}

/// RFC 791: only copy-bit options appear in subsequent fragments. NOPs and
/// end padding can be aligned differently without changing the copied options.
fn copied_options(mut opts: &[u8], later: bool) -> Option<Vec<u8>> {
    let mut copied = Vec::new();
    while let Some(&kind) = opts.first() {
        match kind {
            0 => break,
            1 => {
                opts = &opts[1..];
                continue;
            }
            _ => {
                let len = usize::from(*opts.get(1)?);
                if len < 2 {
                    return None;
                }
                if kind & 0x80 != 0 {
                    copied.extend_from_slice(opts.get(..len)?);
                } else if later {
                    return None;
                }
                opts = opts.get(len..)?;
            }
        }
    }
    copied.resize(copied.len().next_multiple_of(4), 0);
    Some(copied)
}

impl Reassembly {
    pub fn expire(&mut self, now: Instant) -> Vec<Vec<u8>> {
        let mut quotes = vec![];
        self.0.retain(|_, entry| {
            if entry.expires > now {
                return true;
            }
            if let Some(p) = &mut entry.pieces
                && !p.quote.is_empty()
            {
                quotes.push(std::mem::take(&mut p.quote));
            }
            false
        });
        quotes
    }
    pub fn push(&mut self, b: &[u8], ip: Ip, now: Instant) -> Option<Vec<u8>> {
        let f = ip.fragment?;
        // The unfragmentable extension chain has an independent header budget.
        if f.header > 256 {
            return None;
        }
        let body = &b[ip.header..];
        let ecn = if ip.src.is_ipv4() {
            b[1] & 3
        } else {
            (b[1] >> 4) & 3
        };
        if ip.src.is_ipv6() && f.offset == 0 && !f.more {
            // An atomic fragment is independent of in-flight fragments with
            // the same ID.
            let mut packet = Vec::with_capacity(f.header + body.len());
            packet.extend_from_slice(&b[..f.header]);
            packet.extend_from_slice(body);
            finish(&mut packet, f, ip.protocol, ecn);
            return Some(packet);
        }
        let key = Key(
            ip.src,
            ip.dst,
            if ip.src.is_ipv4() { ip.protocol } else { 0 },
            f.id,
        );
        if !self.0.contains_key(&key) && self.0.len() >= MAX_DATAGRAMS {
            return None;
        }
        let record = self.0.entry(key).or_insert_with(|| Entry {
            expires: now + TIMEOUT,
            pieces: Some(Pieces::default()),
        });
        let p = record.pieces.as_mut()?;
        let limit = 65535
            - if ip.src.is_ipv4() {
                f.header
            } else {
                f.header - 40
            };
        let end = f.offset + body.len();
        let mut signature = b[..f.header].to_vec();
        if ip.src.is_ipv4() {
            let Some(copied) = copied_options(&signature[20..], f.offset != 0) else {
                record.pieces = None;
                return None;
            };
            signature.truncate(20);
            signature[0] = 0x45;
            signature.extend(copied);
            signature[1] &= !3;
            signature[2..4].fill(0);
            signature[6..9].fill(0);
            signature[10..12].fill(0);
        } else {
            signature[1] &= !0x30;
            signature[4..6].fill(0);
            signature[7] = 0;
            signature.push(ip.protocol);
        }
        // Reject even identical overlapping fragments. Keep a tombstone: subsequent
        // pieces cannot splice a new packet together under the same ID.
        let overlap = p
            .parts
            .range(..end)
            .next_back()
            .is_some_and(|(&start, data)| start + data.len() > f.offset);
        let inconsistent_end = p
            .end
            .is_some_and(|last| end > last || (!f.more && end != last) || (f.more && end == last))
            || (!f.more
                && p.parts
                    .iter()
                    .next_back()
                    .is_some_and(|(&start, data)| start + data.len() > end));
        p.ecn_mask |= 1 << ecn;
        if now >= record.expires
            || body.is_empty()
            || end > limit
            || (f.more && !body.len().is_multiple_of(8))
            || overlap
            || inconsistent_end
            || p.parts.len() >= MAX_PIECES
            || (!p.signature.is_empty() && p.signature != signature)
            || (p.ecn_mask & 1 != 0 && p.ecn_mask != 1)
            || (ip.src.is_ipv6() && f.offset == 0 && !first_header_complete(ip.protocol, body))
        {
            record.pieces = None;
            return None;
        }
        if p.signature.is_empty() {
            p.signature = signature;
        }
        if f.offset == 0 {
            p.head = b[..f.header].to_vec();
            p.quote = b[..b.len().min(1232)].to_vec();
        }
        if !f.more {
            p.end = Some(end);
        }
        p.bytes += body.len();
        p.parts.insert(f.offset, body.to_vec());
        if p.end != Some(p.bytes) {
            return None;
        }
        let mut p = self.0.remove(&key)?.pieces?;
        if ip.src.is_ipv4() && p.head.len() + p.bytes > 65535 {
            return None;
        }
        // The complete length is known only after validating all fragments.
        // Append directly to the saved first header, in offset order.
        p.head.reserve_exact(p.bytes);
        for part in p.parts.into_values() {
            p.head.extend_from_slice(&part);
        }
        // RFC 3168: CE dominates; mixed ECT(0)/ECT(1) maps to ECT(0).
        let ecn = if p.ecn_mask & 8 != 0 {
            3
        } else if p.ecn_mask & 4 != 0 {
            2
        } else if p.ecn_mask & 2 != 0 {
            1
        } else {
            0
        };
        finish(&mut p.head, f, ip.protocol, ecn);
        Some(p.head)
    }
}

fn first_header_complete(mut proto: u8, mut data: &[u8]) -> bool {
    if proto == 60 {
        let Some(&v) = data.get(1) else {
            return false;
        };
        let n = (usize::from(v) + 1) * 8;
        if data.len() < n || !super::ip::safe_v6_options(&data[2..n]) {
            return false;
        }
        proto = data[0];
        data = &data[n..];
    }
    match proto {
        6 => data
            .get(12)
            .is_some_and(|b| b >> 4 >= 5 && usize::from(b >> 4) * 4 <= data.len()),
        1 | 17 | 58 => data.len() >= 8,
        _ => false,
    }
}

/// Fragment newly originated packets on the virtual link. UDP outputs from the
/// proxy have no upstream IP header. TCP is fragmented only after reassembly.
pub(super) fn split(b: &[u8], mtu: usize, id: u32) -> Option<Vec<Vec<u8>>> {
    let ip = Ip::parse(b, false)?;
    if b.len() <= mtu || ip.fragment.is_some() {
        return None;
    }
    let v4 = ip.src.is_ipv4();
    let copied = if v4 {
        copied_options(&b[20..ip.header], false)?
    } else {
        Vec::new()
    };
    // Place the IPv6 Fragment header after Hop-by-Hop, before destination
    // options (a routing header and alternate checksum endpoints are unsupported).
    let h = if v4 {
        ip.header
    } else if b[6] == 0 {
        40 + (usize::from(b[41]) + 1) * 8
    } else {
        40
    };
    let previous = if h == 40 { 6 } else { 40 };
    let chunk = mtu.checked_sub(h + if v4 { 0 } else { 8 })? / 8 * 8;
    if chunk < 8 {
        return None;
    }
    let mut out = Vec::new();
    for (i, payload) in b[h..].chunks(chunk).enumerate() {
        let offset = i * chunk;
        let more = h + offset + payload.len() < b.len();
        let mut p = if v4 && i > 0 {
            let mut p = b[..20].to_vec();
            p.extend_from_slice(&copied);
            p[0] = 0x40 | (p.len() / 4) as u8;
            p
        } else {
            b[..h].to_vec()
        };
        if v4 {
            p[4..6].copy_from_slice(&(id as u16).to_be_bytes());
            let flags = (offset / 8) as u16 | if more { 0x2000 } else { 0 };
            p[6..8].copy_from_slice(&flags.to_be_bytes());
            p.extend_from_slice(payload);
            finish_v4(&mut p);
        } else {
            p[previous] = 44;
            p.extend_from_slice(&[b[previous], 0]);
            p.extend_from_slice(&((offset as u16) | u16::from(more)).to_be_bytes());
            p.extend_from_slice(&id.to_be_bytes());
            p.extend_from_slice(payload);
            let len = (p.len() - 40) as u16;
            p[4..6].copy_from_slice(&len.to_be_bytes());
        }
        out.push(p);
    }
    Some(out)
}
