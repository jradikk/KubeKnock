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
