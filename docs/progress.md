# Progress

Last update: 2026-12-26

| Milestone | State |
|---|---|
| M0 | Checks done, gate running. The owner accepted the 10 s inbound limit on ambient |
| M1 | In progress. Done, with unit tests only: `internal/rules`, `internal/packet`, `internal/dnsmap`, `internal/ocsf`. To do: datapath, local rule file, agent, CNI plugin and installer, images, Helm chart, end-to-end suite |
| M2 to M6 | Not started |

## Next steps

1. Wait for `spike/m0/gate.sh 3 flannel ambient cilium`, re-score every round with `spike/m0/verdict.py`, and add the results to `docs/m0-report.md`.
2. Write the Talos script for manual checks.
3. Start M1. `internal/nfq` and `internal/sockdiag` are meant for the product; `spike/` is not.

## Things to know

- Always use the `make` targets. They keep one kubeconfig per profile in `.state/` and refuse clusters they did not create.
- `hack/netguard.sh` must be armed before any change to host networking.
- `*.githubusercontent.com` refused connections for a few minutes once. `hack/tools.sh` retries.
