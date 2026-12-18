//! Reader for sing-box's binary destination-IP set. Reject other item kinds so
//! a partially understood file can never silently widen a routing rule.
use flate2::{Decompress, FlushDecompress, Status};
use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};

pub(super) const MAX_FILE: usize = 16 * 1024 * 1024;
const MAX_DECOMPRESSED: usize = 32 * 1024 * 1024;
const MAX_RULES: usize = 4096;
fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "invalid or unsupported binary IP rule set",
    )
}

#[derive(Debug)]
pub(crate) struct GeoSet(Vec<IpRule>);
#[derive(Debug)]
struct IpRule {
    ranges: Vec<(IpAddr, IpAddr)>,
    invert: bool,
}
impl GeoSet {
    pub(crate) fn matches(&self, addresses: &[IpAddr]) -> bool {
        self.0.iter().any(|rule| {
            let found = addresses.iter().any(|ip| {
                let i = rule.ranges.partition_point(|(start, _)| start <= ip);
                i > 0 && *ip <= rule.ranges[i - 1].1
            });
            found != rule.invert
        })
    }
    pub(crate) fn parse(bytes: &[u8]) -> io::Result<Self> {
        if bytes.len() > MAX_FILE
            || bytes.len() < 4
            || &bytes[..3] != b"SRS"
            || !(1..=5).contains(&bytes[3])
        {
            return Err(invalid());
        }
        let data = inflate(&bytes[4..])?;
        let mut r = Reader(&data);
        let count = r.varint()?;
        if count > MAX_RULES {
            return Err(invalid());
        }
        let mut rules = Vec::with_capacity(count);
        for _ in 0..count {
            // Compiling an ordinary rule containing only ip_cidr emits a
            // destination-IP item with an inclusive sorted interval list.
            if r.bytes(3)? != [0, 6, 1] {
                return Err(invalid());
            }
            let ranges = usize::try_from(u64::from_be_bytes(r.bytes(8)?.try_into().unwrap()))
                .map_err(|_| invalid())?;
            if ranges > 1_048_576 || ranges > r.0.len() / 10 {
                return Err(invalid());
            }
            let mut list = Vec::new();
            for _ in 0..ranges {
                let (start, end) = (r.addr()?, r.addr()?);
                if start.is_ipv4() != end.is_ipv4()
                    || start > end
                    || list.last().is_some_and(|&(_, last)| last >= start)
                {
                    return Err(invalid());
                }
                list.push((start, end));
            }
            if r.bytes(1)? != [255] {
                return Err(invalid());
            }
            let invert = match r.bytes(1)?[0] {
                0 => false,
                1 => true,
                _ => return Err(invalid()),
            };
            rules.push(IpRule {
                ranges: list,
                invert,
            });
        }
        if !r.0.is_empty() {
            return Err(invalid());
        }
        Ok(Self(rules))
    }
}
struct Reader<'a>(&'a [u8]);
impl<'a> Reader<'a> {
    fn bytes(&mut self, n: usize) -> io::Result<&'a [u8]> {
        let (value, rest) = self.0.split_at_checked(n).ok_or_else(invalid)?;
        self.0 = rest;
        Ok(value)
    }
    fn varint(&mut self) -> io::Result<usize> {
        let mut value = 0u32;
        for i in 0..5 {
            let b = self.bytes(1)?[0];
            if i == 4 && b > 15 {
                return Err(invalid());
            }
            value |= u32::from(b & 127) << (i * 7);
            if b & 128 == 0 {
                return Ok(value as usize);
            }
        }
        Err(invalid())
    }
    fn addr(&mut self) -> io::Result<IpAddr> {
        match self.varint()? {
            4 => Ok(IpAddr::V4(Ipv4Addr::from(
                <[u8; 4]>::try_from(self.bytes(4)?).unwrap(),
            ))),
            16 => Ok(IpAddr::V6(Ipv6Addr::from(
                <[u8; 16]>::try_from(self.bytes(16)?).unwrap(),
            ))),
            _ => Err(invalid()),
        }
    }
}
fn inflate(input: &[u8]) -> io::Result<Vec<u8>> {
    let mut decoder = Decompress::new(true);
    let mut plain = Vec::new();
    let mut chunk = [0; 8192];
    loop {
        let before = decoder.total_in();
        let produced = decoder.total_out();
        let status = decoder
            .decompress(&input[before as usize..], &mut chunk, FlushDecompress::None)
            .map_err(|_| invalid())?;
        let n = (decoder.total_out() - produced) as usize;
        if n > MAX_DECOMPRESSED - plain.len() {
            return Err(invalid());
        }
        plain.extend_from_slice(&chunk[..n]);
        if status == Status::StreamEnd {
            return if decoder.total_in() as usize == input.len() {
                Ok(plain)
            } else {
                Err(invalid())
            };
        }
        if n == 0 && before == decoder.total_in() {
            return Err(invalid());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        env, fs,
        path::{Path, PathBuf},
        process::Command,
    };

    fn agree(binary: &Path, path: &Path, ips: &[IpAddr]) {
        let set = GeoSet::parse(&fs::read(path).unwrap()).unwrap();
        for ip in ips {
            let result = Command::new(binary)
                .args(["rule-set", "match", "-f", "binary"])
                .arg(path)
                .arg(ip.to_string())
                .output()
                .unwrap();
            assert!(result.status.success());
            let matched = [result.stdout, result.stderr]
                .concat()
                .windows(b"match rules.".len())
                .any(|x| x == b"match rules.");
            assert_eq!(
                set.matches(std::slice::from_ref(ip)),
                matched,
                "native/reference membership differs"
            );
        }
    }

    #[test]
    #[ignore = "requires SING_BOX_BIN; optionally HOPIUM_TEST_GEOIP_SEED"]
    fn original_compiler_and_matcher_agree_on_range_edges() {
        let binary = PathBuf::from(env::var_os("SING_BOX_BIN").expect("set SING_BOX_BIN"));
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("rules.json");
        let compiled = dir.path().join("rules.srs");
        let mut source: serde_json::Value =
            serde_json::from_slice(include_bytes!("../../tests/fixtures/geoip-test.json")).unwrap();
        let ips = [
            "192.0.2.0",
            "192.0.2.15",
            "192.0.2.16",
            "198.51.100.40",
            "198.51.100.41",
            "2001:db8:40::",
            "2001:db8:40:1::",
        ]
        .map(|s| s.parse().unwrap());
        for version in 1..=5 {
            source["version"] = version.into();
            fs::write(&file, source.to_string()).unwrap();
            assert!(
                Command::new(&binary)
                    .args(["rule-set", "compile", "-o"])
                    .arg(&compiled)
                    .arg(&file)
                    .status()
                    .unwrap()
                    .success()
            );
            agree(&binary, &compiled, &ips);
        }
        if let Some(seed) = env::var_os("HOPIUM_TEST_GEOIP_SEED") {
            let path = Path::new(&seed);
            let set = GeoSet::parse(&fs::read(path).unwrap()).unwrap();
            let ranges = &set.0[0].ranges;
            let mut ips = ips.to_vec();
            for i in [0, ranges.len() / 2, ranges.len() - 1] {
                let (start, end) = ranges[i];
                ips.push(start);
                ips.push(end);
                if let IpAddr::V4(v) = end
                    && let Some(n) = u32::from(v).checked_add(1)
                {
                    ips.push(IpAddr::V4(n.into()));
                }
            }
            agree(&binary, path, &ips);
        }
    }
}
