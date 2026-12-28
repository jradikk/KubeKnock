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
