# ACK height during sparse delivery and duplex relay scheduling

These are observations from an isolated Linux test fixture on a single shared
physical host. They do not predict WAN throughput. No changes to the protocol,
TLS verification or default congestion controller follow from this note.

## Reproducing two distinct BBR outcomes

The delivery rate and ACK aggregation filters do different work. A slower
application-limited sample can be excluded from the peak bandwidth estimate
while its acknowledged bytes still participate in the current aggregation
epoch. A lone event may start an epoch without updating the height maximum.
The round counter can keep advancing during this time.

With the standard profile, seed an ACK height of 121,968 bytes. Use single
32-byte deliveries spaced 10 ms apart at an estimated 320 Mbit/s, so each
starts another epoch. A separate 82-byte delivery at exactly the last event's
timestamp yields zero expected bytes and 114 extra bytes. The old maximum
survives when its age is ten delivery rounds. When all three candidates have
age eleven, it is replaced by 114. The same test of the height tracker in
Xray-core, Hysteria 2 and sing-quic produced both results. This synthetic
sequence demonstrates a sufficient condition for the transition.

In a new measured case the latest 82 acknowledged bytes covered two
ack-eliciting packets and no STREAM payload. The older peak had age twelve,
but the other candidates had age three. The new excess was again 114 bytes.
The second estimate of 74,449 bytes took the lead and the window stayed above
32 KiB. Packet composition cannot be inferred from the acknowledged byte
count alone. The tests in the BBR module also cover equal timestamps, a lower
unrestricted rate sample after a pause and loss recovery.

A shadow tracker with a longer, finite age during drained limited feedback
differed from the reference, but enabling it did not consistently improve the
download tail or latency. Keep the existing BBR behavior.

## Reader placement, ownership and queues

The fixture used 100 independent SOCKS profiles with a 50 Mbit/s GET and a
50 Mbit/s PUT per profile. Eight hundred fresh HTTPS exchanges were scheduled
over each 20 s measurement interval. We counted a byte only when both the
source and receiver placed it inside the measurement window. The order of
paired comparisons was reversed between repetitions.

Moving the generator to another guest removed its process from the client
guest but added another TCP hop and changed the eligibility of the client
producer for large local reads. It also increased contention for the shared
host. A direct HTTPS control on the added hop reached the requested rate.
This did not guarantee the same rate through both active relays.

With a local server target, the listener's ordinary allowance could fall to
8 MiB after parking. Much of the wait moved to FIFO admission before the next
STREAM write. With the target across a virtual Ethernet pair, the larger
ordinary budget and smaller reads could move more waiting between acceptance
and the first UDP send. Comparing those paths alone conflates topology and
policy. The separate allowance experiment improved download throughput at
the expense of uploads and small requests.

A client experiment with a 256 KiB ceiling on the network path raised the
minimum and fifth percentile of downloads and lowered the probe p99 in all
four confirmation pairs. Uploads fell by over 6% in two pairs and increased
in the other two. Dedicated upload tests improved. The competing effects
need further testing on independent physical machines before a default change.

## VLESS and Vision

Separating short exchanges into another server process reduced the measured
time between task notification and poll. A substantial part of total latency
remained before notifications, across several TCP and TLS stages. The SOCKS
success response can depend on remote progress. The two sides were timed
locally and joined by connection identity.

In the server path, large responses could consume multiple ready reads in
one poll. Voluntarily yielding after a completed batch improved the probe
p99 during screening but reduced uploads. A larger buffer after a raw
splice fallback reduced server CPU and probe p99 in screening but hurt
downloads. None of these results justifies a special path for probes.

Independent confirmation of the larger fallback copy reduced server CPU
in four out of four pairs, yet probe p99 increased in three. The lower
fifth percentile of per-user download rates fell in every pair. A separate
Linux unsent-data threshold experiment shrank the pending bytes on the
server sockets without reliably resolving the latency of new connections.
Retain the original relay behavior.

The grouped credit test keeps small slices of a full batch alive, cancels
a FIFO waiter and drains the active set. Releasing the parked allowance
must leave the retained bytes charged until their last owners disappear.
