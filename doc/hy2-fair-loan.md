# HY2 listener credit under duplex load

Run JuuTMB, 2026-12-26. Base commit `e15ca8d77d76f18b95ab1cbc53626577e78f5446d2cde83d9fdce7a0eab88c04`, CLI `ca8f52746a2c6502e52cf5432665d55f35605456`, netstack `76b9643da36bd409b88519ce890d0972d6176d1e`. See this branch's history for the admission experiment and its tests. The final tree retains the baseline behavior.

## Reading this branch

Each experiment has been reverted. The regression test and this note are the only net changes. The test revisions below are directly runnable on Linux.

| Revision | Purpose |
|---|---|
| `5c617b0e3191` | HY2 admission and seven targeted tests |
| `9111ae3cac89` | Separate the shared path from the original dedicated splice loop |
| `12e23ec509e7` | Compare the two Vision strategies with the same executable |
| `b56dd37e83a4` | Reclaim idle descriptors and test 32 concurrent borrowers |
| `ea317b220493` | Mixed-size FIFO regression on the original production code |

## Method

One client stimulus per SOCKS profile, 100 independent connections. Each requested 50 Mbit/s down and 50 Mbit/s up concurrently. Each direction used a separate paced HTTPS body. There were 800 additional short requests, one new connection every 25 ms in round-robin order. The shared measurement interval was 20 seconds after five seconds of warmup. Delivery counts only body offsets produced and received in that interval, capped at the requested rate for each profile. The minimum, fifth percentile and mean use actual new rates. The p99 clock starts at the scheduled request time. CPU cost uses uncapped new bytes.

Both guests used Linux 7.3, six vCPUs each, MTU 1500 and four VirtIO queue pairs on the same host. Only the server implementation changed. HY2 used standard BBR and requested 512 KiB and 2 MiB receive buffers at client and server respectively. The comparison used optimized builds without tracing. Paired ABBA and BAAB confirmation orders were fixed before measurement.

## The bottleneck moves

The shared FIFO limits bytes retained for retransmission. An accepted write can sit behind older offsets while transmission repeatedly hits the congestion window. For example, in one recorded 512 KiB write, 1,634,079 older stream bytes had to be sent before the block started. It took 601 ms to transmit its first byte, with at least one cwnd stop on every one of 186 driver polls. The final reference disappeared about 2 ms after the end was sent. The short final interval alone greatly understates credit demand.

Under local competition 40 MiB can be parked out of the 48 MiB ordinary portion of a 64 MiB listener budget. This leaves 16 full 512 KiB grants for bulk responses. The 16 MiB start allowance is separate. At 5 Gbit/s an 8 MiB pool turns over in about 13.42 ms. Compute occupation by integrating bytes owned over time, including owners spanning the interval boundaries. A median lifetime cannot be substituted into that calculation.

A previous adaptive read experiment reduced grant size under debt. In a 14-second diagnostic slice the slowest and middle profiles received 8.07 and 8.00 turns per second respectively. Average acceptance was about 305 and 512 KiB per turn. The FIFO was fairer in turns than in bytes.

We instead gated new bulk requests at two full blocks of outstanding ownership before joining the FIFO. A writer corresponds to one stream. Starts and existing FIFO positions are preserved. Reclamation follows the last slice, and a switch out of wide mode wakes local waiters. The cap reduced peak ownership, but a delayed stream could miss entire turns. In one diagnostic slice the weak stream waited 5.53 seconds locally across its grants, receiving 4.57 full grants/s against 7.71 in the middle.

## Clean confirmation

| Order | GET | Min GET | p5 GET | Min/mean | PUT | p99 |
|---|---:|---:|---:|---:|---:|---:|
| AB | -3.70% | -26.09% | -3.58% | -23.25% | +0.04% | +16.04% |
| BA | -19.35% | -34.64% | -20.27% | -18.97% | +2.66% | +31.72% |
| BA | +16.50% | -17.25% | +12.15% | -28.97% | -0.29% | -11.69% |
| AB | -12.81% | -53.32% | -14.54% | -46.46% | -1.05% | +7.43% |

The minimum regressed in all four pairs, even when 99 of the 100 profiles sped up. The screening pair had shown the opposite sign. Keep the existing policy. A useful next investigation is how bandwidth and ACK-aggregation estimates expire between bursts. The BBR algorithm and queue sizes were left unchanged.

To exercise mixed-size FIFO order and the start allowance in the final tree, run the following command on Linux with the pinned dependencies available.

```sh
cargo test --release --locked -p hopium-hysteria2 --lib mixed_size_bulk_grants_keep_fifo_order_until_the_last_slice_drops
```

## Server-only Vision pipe lending

Use the same unmodified Combined client for all trials. In a one-way GET the server sends the long body via `tcp_to_vision`. The reverse `vision_to_tcp` direction can reach EOF while copying the short prefix, before even deciding whether to start a pipe. Every clean GET in this comparison recorded zero server entries into dedicated splice, shared lending and post-prefix buffered fallback. The client's decisions are separate. A GET spike cannot be attributed to locking the server spare list when no operation reached it.

The two initial unchanged GETs reached 63.97 and 45.17 ms scheduled p99. Repeating the previous lending binary against Combined in adjacent pairs gave 138.08 to 40.38 and 51.65 to 80.90 ms. In one switchable release image, turning on lending changed p99 by +30.97%, +56.15%, +4.75% and -6.73%. Directly replacing Combined with that image in enabled mode instead gave +1.07%, -21.67%, +3.44% and -39.62%. The same-binary switch, the replacement binary, and a repeat of the baseline answer different questions. No reliable equivalence margin was established.

In eight diagnostic GETs, quarters of a second containing the slowest requests were associated with longer gaps between epoll calls, increased scheduler delays and more softnet time squeezes. Both SOCKS completion and the wait for the first HTTPS response were affected. In the four runs with server task instrumentation, the median across runs of mean wake-to-poll time before the HTTP handler rose from 1.53 to 4.29 ms. Persistent-socket retransmissions were present on loopback as well as between the guests. Shared-host pressure and observer overhead limit attribution.

The server relay future measured 1,968 bytes on the baseline, 2,096 with the previous loan patch and 2,000 with the dedicated loop restored and only the shared future boxed on entry. The reverse half carrying GET bodies stayed at 360 bytes. In the clean layout comparison p99 changed by +7.13% and -23.40%. Shrinking this state alone did not reliably lower the tail. Server CPU profiles showed the GET body path in 80–83% of stacks, compared with about 1% for the other half.

In duplex, enabling lending in the same binary reduced server CPU time per delivered GiB in all four pairs, by a median 24.25%. Including the origin reduced the saving to 10.91%. The p99 change ranged from -52.27% to +30.40%. All 6,400 probes still took longer than 50 ms.

With 32 empty pipes in the pool, one surviving relay held all 32 permits until EOF. A separate experiment releases excess spares when borrowers leave and rechecks the count on a late return. With 32 concurrent relays and 31 cancellations this left one pair until EOF, then none. The test primes the bank after all borrowers have joined. Reuse, dirty cancellation, partial forwarding followed by buffered fallback, and a late drain are covered separately. The trimmed version saved 23.00% server CPU per GiB in duplex, but its median p50 change was +12.75%, and one-way GET server CPU per GiB increased in all four pairs. Keep lending out of the default path.

For the experimental tests check out the respective test commit in a separate workspace. Use the same CLI and netstack revisions for benchmarking. Run the Linux library tests with a single test thread for the process-wide descriptor assertions.

```sh
cargo test --release --locked -p hopium-hysteria2 --lib admission_tests -- --test-threads=1
cargo test --release --locked -p hopium-core --lib platform::linux::splice::tests -- --test-threads=1
```

Use the first command on the HY2 admission test revision and the second on either Vision test revision. The laboratory switch reads `LAB_LOAN` once at startup. The on arm used `LAB_LOAN=1` on the server process only. The switch is absent from the final source. No deployment or change to the default branch is part of this study.

## Scope of verification

The workload produced 139 trials with 278 guest records, including 11 integrity checks covering 2,200 bodies. Two duplex instrumentation windows exceeded the allowed 100 ms sampler jitter and were excluded. Both arms and the failing observations were preserved in the lab. The repeat used an independent observer thread. Timing-sensitive conclusions use clean paired runs. The diagnostics and all raw data are kept outside this branch.
