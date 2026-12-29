# Upstream provenance

Derived from quinn-rs/quinn, package `quinn-proto` version `0.11.19`.
The upstream MIT and Apache-2.0 licenses are preserved.

```json
{
  "git": {
    "sha1": "8192ed399a26a6e8f0aba43d10ec8badaa5b905e"
  },
  "path_in_vcs": "quinn-proto"
}
```

## Local maintenance

The package is named `htrio-quinn-proto`; its Rust library name is unchanged.
Sibling path dependencies keep protocol and UDP types consistent for downstream
Git/path consumers. Changes are maintained and pushed with htrio.

- Enforce the ACK Frequency draft-14 delay bound on received and generated
  frames, and reject ACK_FREQUENCY and IMMEDIATE_ACK in 0-RTT packets. The
  frame types and wire encoding remain unchanged.
- Cover asymmetric zero-length CIDs, peer-advertised and local issuance limits,
  and consecutive migrations that cannot receive replacement CIDs between moves.
- Reject RETIRE_CONNECTION_ID sequence numbers at or beyond the next unissued
  ID, including after handshake and preferred-address IDs. Verify encrypted
  client/server rejection and single replenishment for duplicate retirements.
- Add the experimental BBRv3 controller from Glassyiris/quinn commit
  `af9eca9926d6bb0faa3484854120bf2b00ad1e8d`, retaining the IETF 2% loss
  threshold. Feed it per-packet send, ACK, loss, and ECN events, and let it
  control pacing rate and GSO send quantum.

## Hopium-core changes

Vendored from [htrio-quinn-proto 0.11.26](https://github.com/nowledge-co/htrio/tree/99ac9e20e75f65a042f79d3d5440d221995b5912/crates/htrio-quinn-proto).
The original crates.io archive has SHA-256
`f1bbc339234f04634a9c3b772c250920e923a06a8f67b5386dd675307e063b30`.
The normalized manifest declares a standalone workspace so that the
upstream tests can run with their own lockfile. Both licenses are preserved.

The first change is in `src/connection/mod.rs`. When the
congestion window or pacer blocks a queued payload, an established
connection can send a due ACK on its own. This avoids reciprocal waits
for a probe timeout. The packet uses the normal encoder and accounting.
Data remains subject to congestion control, pacing and flow control.
The fallback excludes MTU padding. Regression tests in `src/tests/mod.rs`
cover both kinds of backpressure and the padding condition.

The second change is in `src/connection/streams/state.rs`. Announce returned
stream IDs even below the usual batch threshold once the peer has opened
its last advertised ID. This only exposes credit already released by
finished streams. The test completes a short bidirectional stream before
opening 64 long-lived streams and checks that the 65th cannot open.

Check terminal send-stream state even when another stream has used the
connection credit. A writer woken by STOP_SENDING can now observe the peer's
error immediately. Two paired endpoint tests cover an exhausted local send
window and exhausted MAX_DATA on the same connection.

Check read ordering before removing the receive half from the stream map.
An invalid ordered read following an unordered one still returns
IllegalOrderedRead and preserves the remaining data and final offset.

A controller can opt into bounded turns for equal-priority STREAM frames.
The default remains one frame. A larger turn requires explicit pacing and
segmentation support. It retains the original queue position for a bounded
number of transmissions, so higher-priority streams can still preempt it.
The pacing and congestion checks are unchanged.

The default no-op Controller::on_ack_frame_complete hook runs after the
frame's ACK, loss and ECN processing. The HY2 adapter commits any pending
feedback there. Reading connection statistics no longer determines whether
this feedback is applied before the next MTU update.

Run the protocol tests from this directory with
`cargo test --locked --lib --no-default-features --features rustls-ring`.

`PathStats::can_segment_udp` records whether the most recent transmit poll
allowed multiple UDP segments after applying the transport policy and the
socket limit. It is independent of temporary pacing limits. HY2 uses this
observation when negotiating stream turns during authentication.
- Count incoming and outgoing DATAGRAM frames evicted by buffer pressure,
  separately from queued frames that no longer fit a changed path. Preserve
  wire handling, admission, queue sizes and writer notifications.
