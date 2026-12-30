# Upstream provenance

Derived from quinn-rs/quinn, package `quinn` version `0.11.12`.
The upstream MIT and Apache-2.0 licenses are preserved.

```json
{
  "git": {
    "sha1": "eaec0db4bcb698f76df736d89938743c88a2ad5f"
  },
  "path_in_vcs": "quinn"
}
```

## Local maintenance

The package is named `htrio-quinn`; its Rust library name is unchanged.
Sibling path dependencies keep protocol and UDP types consistent for downstream
Git/path consumers. Changes are maintained and pushed with htrio.

- Expose connection handshake state and stream priority updates for HTTP/3
  early-data policy and request reprioritization.
- Grow receive buffers when rebinding to a socket with a larger GRO capacity,
  retaining the largest allocation across rebinds so the previous socket can
  continue delivering complete GRO trains.
- Stamp each received UDP batch with its own `runtime.now()` receive time so
  concurrent sends cannot produce stale timestamps and zero RTT samples.
- Expose `Connection::ping`, `RecvStream::set_window`, and re-export
  `RttEstimator`.

## Hopium-core changes

Synchronized with [htrio-quinn 0.11.21](https://github.com/nowledge-co/htrio/tree/e41531fc1ae1227bf0ef93a6ae603061cece8727/crates/htrio-quinn).
Published crate SHA-256 `f2d4bd4d29eb7529034b9496212e11682ee29a7b0a074390b4a12842d92e213a`.
The original import is recorded below. Preserve the local API and tests.


Vendored from the published htrio-quinn 0.11.19 package, upstream revision
[99ac9e20e75f65a042f79d3d5440d221995b5912](https://github.com/nowledge-co/htrio/tree/99ac9e20e75f65a042f79d3d5440d221995b5912/crates/htrio-quinn).
The SHA-256 of the original .crate archive is
`71d37f1eaeccae41a8914ba5461cc7ede3988cc171d0b2c847d29715ad33cd64`.
The library source and licenses are preserved. The manifest omits standalone
example, benchmark and integration targets.

The local change in src/connection.rs raises the Linux GSO and Windows USO
segment cap from 10 to 44. The socket limit and a size bound of 65,487 bytes
per UDP payload still apply. The 20-datagram scheduling threshold is checked
after a complete transmit, so a single batch can exceed it. Other targets
keep the upstream cap. The protocol layer uses the [local patch to htrio-quinn-proto](../htrio-quinn-proto/UPSTREAM.md).

The endpoint samples the runtime clock immediately after each successful
socket read. All datagrams and GRO segments in that read share a timestamp.
A later read within the same driver poll can contain ACKs for packets sent
concurrently by another worker. Reusing the earlier timestamp can yield a
zero or artificially small RTT. The receive work limiter keeps its own clock.

The Linux `AsyncUdpSocket::poll_prepared` hook accepts bounded batches
from Hopium's opt-in reader group. Each message keeps its source, destination,
ECN and GRO stride. The endpoint still routes every segment by connection ID.
Other implementations default to the regular receive path.

Tokio returns terminal read errors to the driver. Losing the driver wakes
accept and idle waiters and invalidates outstanding Initials. UDP sockets
and writable pollers live with the connection driver, allowing retained
closed stream handles to release the port. On a fatal transmit failure the
connection driver wakes waiters and releases its endpoint slot once. A
temporarily blocked transmit stays pending. The `quinn::setup` debug target
reports endpoint lock and processing times without packet contents.

The `terminal_send_failure_*` tests inject a failing `AsyncUdpSocket`.
They cover what the connection driver does when that interface returns a
terminal error. The Tokio adapter uses `htrio-quinn-udp` 0.5.17's `send`
on Unix. Only `WouldBlock` escapes that call. MTU probe errors (EMSGSIZE)
are absorbed silently. Other errors are eligible for a rate-limited warning
at the UDP layer, then reported as success to Quinn. GSO fallback remains
in the UDP layer. The Linux test `tokio_send_preserves_udp_error_policy`
checks real send errors and subsequent delivery. Count socket and kernel
drops independently of driver failures.

Also adapted endpoint shutdown and its queued-incoming test from
[nowledge-co/htrio](https://github.com/nowledge-co/htrio/tree/9402b8f99b4e556be3de2c82f71dc8b3487c15af/crates/htrio-quinn),
based on quinn-rs/quinn 3f9b5102 and 60ea3b53. The receive timestamp
change is equivalent to our previous per-batch sampling. The socket
implementation now resolves to htrio-quinn-udp 0.5.19.
