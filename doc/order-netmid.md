# Start order, Vision write readiness and Hysteria 2 upload pressure

These results come from an isolated test fixture on one six-core host.
The generator, client and server guests have four, six and six vCPUs. The
generator has a single virtual network queue pair. Transport guests each
have four. This setup measures a contended virtual LAN.

## Benchmark boundary

Each of 100 profiles gets its own long GET and PUT at 50 Mbit/s each. Start
the pair at minus five seconds plus eight milliseconds times its slot. Run
a twenty-second common window and a one-second drain tail. Open a new
HTTPS connection every 25 ms through the same transport, including the
TCP and SOCKS handshakes in the scheduled-to-complete duration. Count only
the intersection of body offsets sent and received inside the window.
Cap each user's credit at the offered rate before summing. The two
single-direction controls request 100 Mbit/s per user.

With both network legs present, SOCKS to Direct on the middle guest
delivered 4.46 + 4.00 Gbit/s in the first duplex window. Removing periodic
sampling gave 4.25 + 4.07. The same path delivered 9.70 and 9.79 Gbit/s
separately. Direct also had a late-start penalty. Subtracting its latency
percentiles from those of a tunnel would confound queueing and admission.

## VLESS and Vision

Keep identities, both port assignments and probe order fixed. Assign slots
in ascending, descending and shuffled order, then run that list backwards.
The shuffle uses Python Random(20261227).shuffle on the ascending ID list.
The early twenty averaged 43.76, 45.60 and 46.71 Mbit/s on GET. The late
twenty averaged 17.21, 18.74 and 22.84. Among the forty IDs swapping
the earliest and latest slots, earlier placement won 77 of 80 matched
observations. The effect persisted in the last five seconds. Co-locating
the generator with the client removed almost all of the throughput gap.

A large client upload counts toward WriterActivity after 256 KiB. Once
32 writers are active, new pipes defer at 32 occupied semaphore units.
An existing one demotes only above that count, at an empty-pipe boundary.
Client GET uses vision_to_tcp. A late refusal can leave the direction
buffered until EOF. The default instrumented path had 32 splice-dominant GETs. Forcing
all client GETs onto the buffered path after Direct still left a large
gap. Late buffered downloads spent much more time waiting to write to the
generator, with receiver-window pressure propagating back to the server.

A client-only experiment applied TCP_NOTSENT_LOWAT at 64 KiB to network
consumers after the transition and initial bulk threshold. In four new
pairs the median relative changes were -7.47% for full p99, +75.52% for
GET p5, -3.63% for credited GET and +5.33% for credited PUT. GET fell in
three pairs. The probe tail includes TCP retries. In the six permutation
windows, 14 of 26 TCP opens over 900 ms showed a retransmission on the
connected socket before any SOCKS write. Moving just probes to the client
guest reduced full p99 twice, with substantial delay still present.

A socket-specific Reno control changed the client TCP send algorithm
only for the 100 bulk downloads. The send algorithm on the tunnel and
the upload sockets stayed CUBIC. The late-start gap persisted. One
observer sample ran 106.9 ms late, beyond the 100 ms limit. The entire
comparison was repeated with the same ordering.

## Hysteria 2 and UDP

An engine with multiple configured Hysteria 2 outbounds shares an upload
pool. NetMid allows a network producer to join and read up to 256 KiB in
wide mode. With 100 active writers this parked 24 MiB out of 32 MiB.
The client kept its network TCP buffer policy. A loopback origin separately
enabled larger server reads and parking. Moving the origin across a local
veth changed both the path and that server decision.

Two diagnostic builds wrapped sendmsg below htrio-quinn-udp 0.5.17.
They recorded return values, errno and segmentation metadata, with a
persistent batch ID across retries. The Tokio adapter calls the lower
layer's send method, which can normalize some errors. In ten diagnostic duplex
windows across both endpoints, 22,916 out of 12,772,087 sendmsg calls
returned EAGAIN. All affected batches eventually completed locally.
The adapter also returned WouldBlock without a syscall 89,136 times.
No partial send or masked syscall failure was observed. Successful local
submission alone does not establish subsequent QUIC delivery. Of 4,281
server EAGAIN returns, 4,250 were followed by success on a different
descriptor. Repeated STREAM offsets in new packets are accounted for
separately from retries of an already formed batch.

In the central fourteen seconds of one loopback-origin run, 3,089 out of
3,172 blocked first attempts of nine-segment client batches could be
matched to one full 256 KiB STREAM write, including the preceding burst.
Most followed four back-to-back batches of 44 segments each on the same
socket. Reducing the GSO ceiling to 20 alone left pressure. Reducing
network reads to 192 KiB suppressed most client EAGAIN events but reduced
PUT in both selection pairs. Group128 separates admission from the read
ceiling. It retains the ordinary 128 KiB credit ceiling for network reads.

## Paired checks and decision

With a network generator and a loopback origin, NetMid improved GET
and full p99 in all eight fresh comparisons with Combined. Median credited
GET and PUT changed from 0.515 and 3.609 to 2.427 and 3.831 Gbit/s.
Median p99 went from 121 to 75 ms. PUT fell in two pairs, by 1.49% and
3.08%. The lowest per-user PUT fell 4.04% in the latter. With a veth
origin, three of four pairs lost PUT. With the generator on the client
guest both orders showed lower GET despite the local path staying eligible
for the original read size. Treat this as a sensitivity check on a shared
host. A client-side change cannot establish a server speedup.

Split the full-window credit by receiver time to see the directional
trade-off. In the first ten seconds of the eight network-generator pairs
with a loopback origin, median PUT went from 3.493 to 4.126 Gbit/s.
In the last ten seconds it went from 3.825 to 3.623 Gbit/s, falling in
four pairs. Requiring both send and receive offsets to be inside that
second half gives 3.497 and 3.247 Gbit/s and the same four declines.
Over the final five seconds PUT fell in six pairs. GET improved in all
eight pairs in each half. All 12,800 scheduled probes in these pairs
completed. The medians above are medians of individual windows.

Group128 reduced client send pressure but lost PUT in three of four
comparisons with Combined. A single configured outbound does not create
the shared upload group. With only one QUIC connection the 64 bidirectional
streams admitted just 32 long GET/PUT pairs. Those overloaded runs had
timeouts and were excluded. The existing server optimization profile on
the client allowed the pool to grow to four connections on one outbound.
All requests completed in that separate control.

Keep the existing runtime behavior. The experiments and explicit
reversions are in the branch history. The tests cover data and half-close after a
missed pipe, a cancelled partial upload grant during a path transition,
and exact grouped UDP retry behavior with a short final segment. The
protocol, TLS checks and BBR Standard remain unchanged.
