//! Linux UDP buffer requests for a single socket, before registration with Quinn.
use std::io;

pub(super) fn validate(bytes: usize) -> io::Result<()> {
    if !(1..=i32::MAX as usize / 2).contains(&bytes) {
        return Err(crate::invalid("invalid Linux UDP buffer size"));
    }
    Ok(())
}

pub(super) fn configure(
    queue: usize,
    direction: &'static str,
    requested: Option<usize>,
    get: impl Fn() -> io::Result<usize>,
    set: impl FnOnce(usize) -> io::Result<()>,
) {
    const DEFAULT: usize = 256 * 1024;
    let before = get().ok();
    let request = requested.or_else(|| before.is_none_or(|n| n < DEFAULT).then_some(DEFAULT));
    if let Some(bytes) = request
        && let Err(error) = set(bytes)
    {
        tracing::warn!(queue, direction, bytes, %error, "Hysteria2 UDP buffer request failed");
    }
    match get() {
        Ok(actual) => {
            if let Some(bytes) = requested
                && actual < bytes.saturating_mul(2)
            {
                tracing::warn!(
                    queue,
                    direction,
                    bytes,
                    actual,
                    "Hysteria2 UDP buffer limited by OS"
                );
            }
            tracing::info!(queue, direction, requested = ?request, inherited = ?before, actual,
                "Hysteria2 UDP buffer");
        }
        Err(error) => tracing::warn!(queue, direction, requested = ?request, %error,
            "Hysteria2 UDP buffer size unavailable"),
    }
}
