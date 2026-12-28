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
