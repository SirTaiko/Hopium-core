use crate::invalid;
use bytes::{Buf, BufMut, Bytes};
use std::io;
use tokio::io::{AsyncRead, AsyncReadExt};

pub(crate) const MAX_ADDRESS: usize = 2048;

// Optional scheduling capability on a successful HY2 authentication response.
// Legacy servers and unknown or repeated values retain the original behavior.
pub(crate) const STREAM_TURN: &str = "hopium-stream-turn";

pub(crate) fn supports_stream_turns(headers: &http::HeaderMap) -> bool {
    let values = headers.get_all(STREAM_TURN);
    let mut iter = values.iter();
    iter.next().is_some_and(|v| v == "1") && iter.next().is_none()
}

// These are optional transport hints on an authenticated HTTP/3 exchange.
// A missing or unrecognised hint cannot grant UDP or raise a local rate.
pub(crate) fn peer_rate(headers: &http::HeaderMap) -> u64 {
    let Some(value) = headers.get("hysteria-cc-rx").and_then(|v| v.to_str().ok()) else {
        return 0;
    };
    if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
        return 0;
    }
    // Preserve the server's explicit upper bound on numeric values. On
    // the client the local limit is always applied before using this value.
    value.parse().unwrap_or(u64::MAX)
}

pub(crate) fn response_limits(headers: &http::HeaderMap, upload: u64) -> (bool, u64) {
    // Match Go's ParseBool true spellings. Other values leave TCP usable.
    let udp = matches!(
        headers.get("hysteria-udp").map(http::HeaderValue::as_bytes),
        Some(b"true" | b"True" | b"TRUE" | b"1" | b"t" | b"T")
    );
    let rate = if headers.get("hysteria-cc-rx").is_some_and(|v| v == "auto") {
        0
    } else {
        match peer_rate(headers) {
            0 => upload,
            remote => upload.min(remote),
        }
    };
    (udp, rate)
}

pub(crate) fn address(value: &str) -> io::Result<()> {
    let authority = value
        .parse::<http::uri::Authority>()
        .map_err(|_| invalid("invalid Hysteria2 destination"))?;
    validate(&authority)
}

pub(crate) fn validate(authority: &http::uri::Authority) -> io::Result<()> {
    let value = authority.as_str();
    if value.len() > MAX_ADDRESS
        || value.contains('@')
        || authority.host().is_empty()
        || authority.port_u16().unwrap_or(0) == 0
    {
        return Err(invalid("invalid Hysteria2 destination"));
    }
    Ok(())
}

/// The destination has already been validated. The type takes two
/// octets, the length one or two, and empty padding takes one.
pub(crate) fn tcp_request(destination: &str) -> Bytes {
    let len = destination.len();
    debug_assert!(len <= MAX_ADDRESS);
    let mut header = Vec::with_capacity(len + 4 + usize::from(len >= 64));
    put_number(0x401, &mut header);
    put_number(len, &mut header);
    header.extend_from_slice(destination.as_bytes());
    header.push(0);
    header.into()
}

pub(crate) fn put_number(value: usize, buf: &mut impl BufMut) {
    if value < 64 {
        buf.put_u8(value as u8);
    } else if value < 16384 {
        buf.put_u16(0x4000 | value as u16);
    } else {
        buf.put_u32(0x80000000 | value as u32);
    }
}

pub(crate) fn from_bytes(buf: &mut Bytes) -> Option<usize> {
    let first = *buf.first()?;
    let width = 1 << (first >> 6);
    if buf.len() < width {
        return None;
    }
    let mut value = u64::from(buf.get_u8() & 63);
    for _ in 1..width {
        value = (value << 8) | u64::from(buf.get_u8());
    }
    usize::try_from(value).ok()
}

pub(crate) async fn number(stream: &mut (impl AsyncRead + Unpin)) -> io::Result<u64> {
    let first = stream.read_u8().await?;
    let width = 1 << (first >> 6);
    let mut value = u64::from(first & 63);
    for _ in 1..width {
        value = (value << 8) | u64::from(stream.read_u8().await?);
    }
    Ok(value)
}

pub(crate) async fn field(
    stream: &mut (impl AsyncRead + Unpin),
    limit: usize,
) -> io::Result<Vec<u8>> {
    let len = number(stream).await?;
    if len > limit as u64 {
        return Err(invalid("Hysteria2 field exceeds limit"));
    }
    let mut value = vec![0; len as usize];
    stream.read_exact(&mut value).await?;
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tcp_request_preserves_destination_and_zero_padding_at_length_boundary() {
        for len in [4, 63, 64, MAX_ADDRESS] {
            let addr = format!("{}:53", "a".repeat(len - 3));
            let mut bytes = tcp_request(&addr);
            assert_eq!(bytes.len(), len + if len < 64 { 4 } else { 5 });
            assert_eq!(from_bytes(&mut bytes), Some(0x401));
            assert_eq!(from_bytes(&mut bytes), Some(len));
            assert_eq!(bytes.split_to(len), addr.as_bytes());
            assert_eq!(from_bytes(&mut bytes), Some(0));
            assert!(bytes.is_empty());
        }
    }

    use http::{HeaderMap, HeaderValue};

    #[test]
    fn scheduling_capability_is_optional_and_unambiguous() {
        let mut h = HeaderMap::new();
        assert!(!supports_stream_turns(&h));
        for value in ["", "2", "1, 1", "true"] {
            h.insert(STREAM_TURN, value.parse().unwrap());
            assert!(!supports_stream_turns(&h));
        }
        h.insert(STREAM_TURN, "1".parse().unwrap());
        assert!(supports_stream_turns(&h));
        h.append(STREAM_TURN, "1".parse().unwrap());
        assert!(!supports_stream_turns(&h));
    }

    #[test]
    fn response_accepts_only_positive_udp_spellings() {
        let mut h = HeaderMap::new();
        assert_eq!(response_limits(&h, 123), (false, 123));
        for value in ["true", "1", "t", "T", "True", "TRUE"] {
            h.insert("hysteria-udp", HeaderValue::from_static(value));
            assert_eq!(response_limits(&h, 123), (true, 123), "{value}");
        }
        for value in [
            "false", "0", "f", "F", "False", "FALSE", "", "yes", "trUe", "0.0",
        ] {
            h.insert("hysteria-udp", HeaderValue::from_static(value));
            assert_eq!(response_limits(&h, 123), (false, 123), "{value}");
        }
    }

    #[test]
    fn receive_hint_cannot_increase_configured_upload() {
        let mut h = HeaderMap::new();
        h.insert("hysteria-udp", HeaderValue::from_static("1"));
        for (value, received, tx) in [
            ("auto", 0, 0),
            ("0", 0, 123),
            ("", 0, 123),
            ("unspecified", 0, 123),
            ("45", 45, 45),
            ("555", 555, 123),
            ("18446744073709551616", u64::MAX, 123),
        ] {
            h.insert("hysteria-cc-rx", HeaderValue::from_static(value));
            assert_eq!(peer_rate(&h), received);
            assert_eq!(response_limits(&h, 123), (true, tx));
            assert_eq!(response_limits(&h, 0), (true, 0));
        }
    }
}
