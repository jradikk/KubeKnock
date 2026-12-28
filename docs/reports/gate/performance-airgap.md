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
