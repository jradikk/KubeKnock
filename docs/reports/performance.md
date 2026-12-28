# Performance

The targets of section 14 of [SPEC.md](../../SPEC.md), measured by `make perf`. Each part says when. The numbers are indicative only: client, server,
agent, database and Kubernetes share one virtual machine with 4 CPUs and 4 GB of memory. The memory of a sidecar is measured in the test Sidecar / Memory instead.

## flannel

Measured on 2026-12-27 at commit `a07b252`, with kernel 7.0.0-28. Later commits changed the server, not the agent.

5000 rules imported and in force after 2.1 s.

| Measure | Target | Result | |
|---|---|---|---|
| Added latency of a new connection, p99 | under 1 ms | 0.10 ms | met |
| The same with 100 pods and 5062 rules | under 1 ms | 0.19 ms | met |
| Round trip on an established connection, p50 and p99 | as without the agent | 69 and 107 µs, without 64 and 90 µs | |
| 10,000 new connections per second for 10 s | no drops | 9996 per second, 0 packets dropped, p99 2.8 ms | met |
| The same with many pods and rules | no drops | 9997 per second, 0 packets dropped, p99 46.4 ms | met |
| Memory of the agent with many pods and rules | under 150 MB | 78 MB, 69 MB after the load | met |
| Approval until the connection is open, p95 of 60 | under 500 ms | 284 ms, p50 265 ms | met |

Highest rate with 32 workers: 91087 per second without the agent, 37773 with it, 13614 with many pods and rules.
10,000 per second without the agent: 9996 reached, p99 6.8 ms.
New connection without the agent: p50 21 µs, p99 58 µs. With it: 90 and 154 µs. With many pods and rules: 161 and 243 µs.

## ambient

Measured on 2026-12-27 at commit `a07b252`, with kernel 7.0.0-28. Later commits changed the server, not the agent.

5000 rules imported and in force after 2.0 s.

| Measure | Target | Result | |
|---|---|---|---|
| Added latency of a new connection, p99 | under 1 ms | 0.12 ms | met |
| The same with 100 pods and 5062 rules | under 1 ms | 0.22 ms | met |
| Round trip on an established connection, p50 and p99 | as without the agent | 66 and 134 µs, without 64 and 99 µs | |
| 10,000 new connections per second for 10 s | no drops | 9997 per second, 0 packets dropped, p99 2.8 ms | met |
| The same with many pods and rules | no drops | 9997 per second, 0 packets dropped, p99 50.3 ms | met |
| Memory of the agent with many pods and rules | under 150 MB | 77 MB, 69 MB after the load | met |
| Approval until the connection is open, p95 of 60 | under 500 ms | 299 ms, p50 267 ms | met |

Highest rate with 32 workers: 94995 per second without the agent, 35183 with it, 15733 with many pods and rules.
10,000 per second without the agent: 9995 reached, p99 4.6 ms.
New connection without the agent: p50 21 µs, p99 58 µs. With it: 93 and 174 µs. With many pods and rules: 159 and 273 µs.

## cilium

Measured on 2026-12-27 at commit `a07b252`, with kernel 7.0.0-28. Later commits changed the server, not the agent.

5000 rules imported and in force after 2.1 s.

| Measure | Target | Result | |
|---|---|---|---|
| Added latency of a new connection, p99 | under 1 ms | 0.12 ms | met |
| The same with 100 pods and 5062 rules | under 1 ms | 0.24 ms | met |
| Round trip on an established connection, p50 and p99 | as without the agent | 65 and 127 µs, without 63 and 95 µs | |
| 10,000 new connections per second for 10 s | no drops | 9996 per second, 0 packets dropped, p99 2.7 ms | met |
| The same with many pods and rules | no drops | 9997 per second, 0 packets dropped, p99 10.3 ms | met |
| Memory of the agent with many pods and rules | under 150 MB | 67 MB, 61 MB after the load | met |
| Approval until the connection is open, p95 of 60 | under 500 ms | 319 ms, p50 269 ms | met |

Highest rate with 32 workers: 101249 per second without the agent, 40282 with it, 17912 with many pods and rules.
10,000 per second without the agent: 9991 reached, p99 4.2 ms.
New connection without the agent: p50 17 µs, p99 55 µs. With it: 84 and 171 µs. With many pods and rules: 148 and 296 µs.

## multinode

Measured on 2026-12-27 at commit `a07b252`, with kernel 7.0.0-28. Later commits changed the server, not the agent.

5000 rules imported and in force after 2.2 s.

| Measure | Target | Result | |
|---|---|---|---|
| Added latency of a new connection, p99 | under 1 ms | 0.15 ms | met |
| The same with 100 pods and 5001 rules | under 1 ms | 0.32 ms | met |
| Round trip on an established connection, p50 and p99 | as without the agent | 94 and 170 µs, without 87 and 142 µs | |
| 10,000 new connections per second for 10 s | no drops | 9997 per second, 0 packets dropped, p99 3.2 ms | met |
| The same with many pods and rules | no drops | 9997 per second, 0 packets dropped, p99 87.6 ms | met |
| Memory of the agent with many pods and rules | under 150 MB | 69 MB, 64 MB after the load | met |
| Approval until the connection is open, p95 of 60 | under 500 ms | 351 ms, p50 274 ms | met |

Highest rate with 32 workers: 50532 per second without the agent, 23205 with it, 12351 with many pods and rules.
10,000 per second without the agent: 9993 reached, p99 5.6 ms.
New connection without the agent: p50 48 µs, p99 90 µs. With it: 160 and 238 µs. With many pods and rules: 227 and 405 µs.

## airgap

Measured on 2026-12-27 just before commit `f8f25d5`, with kernel 7.0.0-28.

5000 rules imported and in force after 2.0 s.

| Measure | Target | Result | |
|---|---|---|---|
| Added latency of a new connection, p99 | under 1 ms | 0.09 ms | met |
| The same with 100 pods and 5062 rules | under 1 ms | 0.19 ms | met |
| Round trip on an established connection, p50 and p99 | as without the agent | 70 and 105 µs, without 65 and 91 µs | |
| 10,000 new connections per second for 10 s | no drops | 9998 per second, 0 packets dropped, p99 2.7 ms | met |
| The same with many pods and rules | no drops | 9997 per second, 0 packets dropped, p99 5.1 ms | met |
| Memory of the agent with many pods and rules | under 150 MB | 70 MB, 71 MB after the load | met |
| Approval until the connection is open, p95 of 60 | under 500 ms | 280 ms, p50 261 ms | met |

Highest rate with 32 workers: 93141 per second without the agent, 38164 with it, 15677 with many pods and rules.
10,000 per second without the agent: 9991 reached, p99 5.3 ms.
New connection without the agent: p50 21 µs, p99 59 µs. With it: 90 and 149 µs. With many pods and rules: 154 and 246 µs.
