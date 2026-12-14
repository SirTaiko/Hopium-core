//! Inspect only the two first inner TLS records. An inconclusive greeting
//! keeps outer encryption. No TLS keys or application data are decoded here.

const PLAIN_LIMIT: usize = 1 << 14;
const CIPHER_LIMIT: usize = PLAIN_LIMIT + 256;

#[derive(Default)]
struct Hello {
    record: Vec<u8>,
    matched: bool,
}

impl Hello {
    // TCP segmentation and Vision frame boundaries are independent. Retain
    // at most one bounded record per direction until both hellos are known.
    fn feed(&mut self, data: &[u8], client: bool) -> bool {
        if self.matched || data.is_empty() {
            return true;
        }
        let n = (5usize.saturating_sub(self.record.len())).min(data.len());
        self.record.extend_from_slice(&data[..n]);
        if self.record[0] != 22 {
            return false;
        }
        if self.record.len() < 5 {
            return true;
        }
        let h = &self.record;
        let size = usize::from(u16::from_be_bytes([h[3], h[4]]));
        if h[1] != 3 || !matches!(h[2], 1..=3) || !(42..=PLAIN_LIMIT).contains(&size) {
            return false;
        }
        let left = size + 5 - self.record.len();
        self.record
            .extend_from_slice(&data[n..][..left.min(data.len() - n)]);
        if self.record.len() == size + 5 {
            self.matched = hello(&self.record[5..], client).is_some();
            self.record = Vec::new();
            return self.matched;
        }
        true
    }
}

fn take<'a>(input: &mut &'a [u8], n: usize) -> Option<&'a [u8]> {
    let (a, b) = input.split_at_checked(n)?;
    *input = b;
    Some(a)
}
fn u16_be(input: &mut &[u8]) -> Option<u16> {
    Some(u16::from_be_bytes(take(input, 2)?.try_into().ok()?))
}
fn vector<'a>(input: &mut &'a [u8]) -> Option<&'a [u8]> {
    let n = usize::from(u16_be(input)?);
    take(input, n)
}

// RFC 8446 sections 4.1 and 4.2.1. A version marker found in the random,
// session ID or another extension is not a negotiated TLS version.
fn hello(mut msg: &[u8], client: bool) -> Option<()> {
    let header = take(&mut msg, 4)?;
    if header[0] != if client { 1 } else { 2 }
        || header[1] != 0
        || usize::from(u16::from_be_bytes([header[2], header[3]])) != msg.len()
        || u16_be(&mut msg)? != 0x0303
    {
        return None;
    }
    let random = take(&mut msg, 32)?;
    // HelloRetryRequest has the ServerHello format but no established keys.
    if !client
        && random
            == [
                0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65,
                0xb8, 0x91, 0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2,
                0xc8, 0xa8, 0x33, 0x9c,
            ]
    {
        return None;
    }
    let id = take(&mut msg, 1)?[0];
    if id > 32 {
        return None;
    }
    take(&mut msg, usize::from(id))?;
    if client {
        let suites = vector(&mut msg)?;
        if suites.is_empty() || !suites.len().is_multiple_of(2) || take(&mut msg, 2)? != [1, 0] {
            return None;
        }
    } else if !(0x1301..=0x1304).contains(&u16_be(&mut msg)?) || take(&mut msg, 1)? != [0] {
        return None;
    }
    let mut extensions = vector(&mut msg)?;
    if !msg.is_empty() {
        return None;
    }
    let mut found = false;
    while !extensions.is_empty() {
        let kind = u16_be(&mut extensions)?;
        let value = vector(&mut extensions)?;
        if kind != 43 {
            continue;
        }
        if found {
            return None;
        }
        if client {
            let (&len, versions) = value.split_first()?;
            if usize::from(len) != versions.len()
                || !versions.len().is_multiple_of(2)
                || !versions.chunks_exact(2).any(|v| v == [3, 4])
            {
                return None;
            }
        } else if value != [3, 4] {
            return None;
        }
        found = true;
    }
    found.then_some(())
}

#[derive(Default)]
struct Records {
    header: [u8; 5],
    used: usize,
    remaining: usize,
}
impl Records {
    // Return the boundary of the first complete application record. A
    // trailing partial record will be offered again by the AsyncWrite caller.
    fn boundary(&mut self, mut input: &[u8]) -> Result<Option<usize>, ()> {
        let size = input.len();
        while !input.is_empty() {
            if self.used < 5 {
                let n = input.len().min(5 - self.used);
                self.header[self.used..self.used + n].copy_from_slice(&input[..n]);
                self.used += n;
                input = &input[n..];
                if self.used < 5 {
                    break;
                }
                let [kind, major, minor, hi, lo] = self.header;
                self.remaining = usize::from(u16::from_be_bytes([hi, lo]));
                if major != 3
                    || !matches!(minor, 1..=3)
                    || self.remaining > CIPHER_LIMIT
                    || !matches!(kind, 20 | 22 | 23)
                    || (kind == 23 && (minor != 3 || self.remaining < 17))
                {
                    return Err(());
                }
            }
            let n = self.remaining.min(input.len());
            input = &input[n..];
            self.remaining -= n;
            if self.remaining == 0 {
                self.used = 0;
                if self.header[0] == 23 {
                    return Ok(Some(size - input.len()));
                }
            }
        }
        Ok(None)
    }
}

#[derive(Default)]
pub(super) struct Inspect {
    client: Hello,
    server: Hello,
    tx: Records,
}
impl Inspect {
    pub fn incoming(&mut self, data: &[u8], local_client: bool) -> bool {
        if local_client {
            self.server.feed(data, false)
        } else {
            self.client.feed(data, true)
        }
    }
    pub fn outgoing(&mut self, data: &[u8], local_client: bool) -> Result<(usize, bool), ()> {
        let boundary = self.tx.boundary(data)?;
        let n = boundary.unwrap_or(data.len());
        let hello = if local_client {
            &mut self.client
        } else {
            &mut self.server
        };
        if !hello.feed(&data[..n], local_client) {
            return Err(());
        }
        Ok((
            n,
            boundary.is_some() && self.client.matched && self.server.matched,
        ))
    }
}
