//! RFC 9001 and RFC 9369 Initial packets carry a publicly derivable ClientHello.
//! rustls implements header protection and AEAD; only authenticated CRYPTO
//! bytes contribute to routing. Application traffic is never decrypted here.
use super::{Check, MAX, found, tls};
use std::collections::VecDeque;
use tokio_rustls::rustls::{
    Side, crypto::aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256, quic::Version,
};
struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
}
impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let end = self.pos.checked_add(n)?;
        let s = self.bytes.get(self.pos..end)?;
        self.pos = end;
        Some(s)
    }
    fn byte(&mut self) -> Option<u8> {
        Some(self.take(1)?[0])
    }
    fn var(&mut self) -> Option<usize> {
        let first = self.byte()?;
        let n = 1usize << (first >> 6);
        self.take(n - 1)?
            .iter()
            .try_fold(usize::from(first & 63), |v, b| {
                v.checked_mul(256)?.checked_add(usize::from(*b))
            })
    }
}
struct Crypto {
    data: Vec<Option<u8>>,
    id: Option<Vec<u8>>,
}
impl Crypto {
    fn frames(&mut self, payload: &[u8]) -> Option<()> {
        let mut r = Reader::new(payload);
        while r.pos < payload.len() {
            match r.var()? {
                0 | 1 => {}
                t @ 2..=3 => {
                    r.var()?;
                    r.var()?;
                    let ranges = r.var()?;
                    r.var()?;
                    if ranges > 256 {
                        return None;
                    }
                    for _ in 0..ranges {
                        r.var()?;
                        r.var()?;
                    }
                    if t == 3 {
                        r.var()?;
                        r.var()?;
                        r.var()?;
                    }
                }
                6 => {
                    let offset = r.var()?;
                    let len = r.var()?;
                    let end = offset.checked_add(len)?;
                    if end > MAX {
                        return None;
                    }
                    let bytes = r.take(len)?;
                    if self.data.len() < end {
                        self.data.resize(end, None);
                    }
                    for (slot, &b) in self.data[offset..end].iter_mut().zip(bytes) {
                        if slot.is_some_and(|old| old != b) {
                            return None;
                        }
                        *slot = Some(b);
                    }
                }
                _ => return None,
            }
        }
        Some(())
    }
    fn packet(&mut self, bytes: &[u8]) -> Option<usize> {
        let mut r = Reader::new(bytes);
        let mut first = r.byte()?;
        if first & 0xc0 != 0xc0 {
            return None;
        }
        let ver = u32::from_be_bytes(r.take(4)?.try_into().ok()?);
        let version = match (ver, (first >> 4) & 3) {
            (1, 0) => Version::V1,
            (0x6b33_43cf, 1) => Version::V2,
            _ => return None,
        };
        let n = usize::from(r.byte()?);
        if !(1..=20).contains(&n) {
            return None;
        }
        let dcid = r.take(n)?;
        if self.id.as_deref().is_some_and(|old| old != dcid) {
            return None;
        }
        let n = usize::from(r.byte()?);
        if n > 20 {
            return None;
        }
        r.take(n)?;
        let token = r.var()?;
        r.take(token)?;
        let packet_len = r.var()?;
        let pn_start = r.pos;
        let pn_and_data = r.take(packet_len)?;
        let suite = TLS13_AES_128_GCM_SHA256.tls13()?.quic_suite()?;
        let keys = suite.keys(dcid, Side::Server, version).remote;
        let sample = pn_and_data.get(4..4 + keys.header.sample_len())?;
        let mut pn: [u8; 4] = pn_and_data.get(..4)?.try_into().ok()?;
        keys.header
            .decrypt_in_place(sample, &mut first, &mut pn)
            .ok()?;
        if first & 0x0c != 0 {
            return None;
        }
        let n = usize::from(first & 3) + 1;
        let mut header = bytes[..pn_start].to_vec();
        header[0] = first;
        header.extend_from_slice(&pn[..n]);
        let number = pn[..n].iter().fold(0, |v, b| (v << 8) | u64::from(*b));
        let mut body = pn_and_data[n..].to_vec();
        let clear = keys
            .packet
            .decrypt_in_place(number, &header, &mut body)
            .ok()?;
        self.frames(clear)?;
        self.id.get_or_insert_with(|| dcid.to_vec());
        Some(r.pos)
    }
}
pub(super) fn inspect(datagrams: &VecDeque<super::Captured>) -> Check {
    let mut crypto = Crypto {
        data: Vec::new(),
        id: None,
    };
    for datagram in datagrams {
        let mut remaining = datagram.payload();
        while let Some(n) = crypto.packet(remaining) {
            remaining = &remaining[n..];
        }
    }
    if crypto.id.is_none() {
        return Check::Miss;
    }
    if crypto
        .data
        .first()
        .copied()
        .flatten()
        .is_some_and(|t| t != 1)
    {
        return Check::Miss;
    }
    let hello: Vec<_> = crypto.data.into_iter().map_while(|b| b).collect();
    if hello.len() < 4 {
        return Check::More;
    }
    let n = (usize::from(hello[1]) << 16) | (usize::from(hello[2]) << 8) | usize::from(hello[3]);
    if n > MAX - 4 {
        return Check::Miss;
    }
    if hello.len() < 4 + n {
        return Check::More;
    }
    let mut records = Vec::new();
    for chunk in hello[..4 + n].chunks(16_384) {
        records.extend_from_slice(&[22, 3, 3]);
        records.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
        records.extend_from_slice(chunk);
    }
    match tls(&records) {
        Check::Hit(v) => found("quic", v.domain.as_deref()),
        _ => Check::Miss,
    }
}
