# Progress

Last update: 2026-12-26

| Milestone | State |
|---|---|
| M0 | Done. 261 of 261 checks passed in three rounds on three profiles; see `docs/m0-report.md` |
| M1 to M5 | Written. The complete suite has passed once on fresh clusters of `flannel`, `ambient` and `cilium` (304 results each). `multinode`, `multi` and `airgap` still have to. No gate has been run |
| M6 | Written: programs, integration guide, two servers, air-gapped profile, upgrade and rollback, performance test, OTLP export, install guide. Run once on `flannel`: programs, two servers, upgrade and rollback, OTLP export, performance (all targets met). Not run yet: air-gapped profile, install guide |

## Next steps

1. The complete suite once on every profile: `hack/verify.sh 1 <profile>`. Fix what it finds.
2. The gates: `REPORT=docs/reports/<milestone> hack/verify.sh 3 <profiles>`, with `PERF=1` for M6. The suite holds the tests of all milestones, so one run of three rounds is the gate for all of them.
3. The reports, one for each milestone.

## Things to know

- Always use the `make` targets. They keep one kubeconfig per profile in `.state/` and refuse clusters they did not create.
- `hack/netguard.sh` must be armed before any change to host networking.
- `*.githubusercontent.com` refuses connections at times, for hours. The reset comes from outside the VM. `hack/tools.sh` keeps its downloads in `.tools/cache`, so only a clean clone needs that host.
