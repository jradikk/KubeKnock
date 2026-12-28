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
