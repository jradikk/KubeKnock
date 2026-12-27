# Progress

Last update: 2026-12-27

| Milestone | State |
|---|---|
| M0 | Done. 261 of 261 checks passed in three rounds on three profiles; see `docs/m0-report.md` |
| M1 to M6 | Written. Every profile has passed the complete suite on a fresh cluster, some before the last fixes. The first try of the gate ended in round 1 on `multinode`, through a fault of a test script; it starts again from zero |

## Next steps

1. The gate: `PERF=1 REPORT=docs/reports/gate hack/verify.sh 3`. The suite holds the tests of all milestones, so its three rounds are the gate for all of them.
2. `python3 -I hack/report.py docs/reports/gate` writes the reports. `docs/reports/notes.md` is written by hand.
3. `make verify` from a clean clone.

## Things to know

- Always use the `make` targets. They keep one kubeconfig per profile in `.state/` and refuse clusters they did not create.
- `hack/netguard.sh` must be armed before any change to host networking.
- `*.githubusercontent.com` refuses connections at times, for hours. The reset comes from outside the VM. `hack/tools.sh` keeps its downloads in `.tools/cache`, so only a clean clone needs that host.
