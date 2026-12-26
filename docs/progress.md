# Progress

Last update: 2026-12-26

| Milestone | State |
|---|---|
| M0 | Checks done. One fails on ambient (inbound hold over 10 s); waiting for the owner. Gate not passed |
| M1 to M6 | Not started |

## Next steps

1. Get the owner's answer on inbound holds in ambient (`docs/adr/0001-datapath.md`).
2. Run `spike/m0/gate.sh 3 flannel ambient cilium` and add the results to `docs/m0-report.md`.
3. Write the Talos script for manual checks.
4. Start M1. `internal/nfq` and `internal/sockdiag` are meant for the product; `spike/` is not.

## Things to know

- Always use the `make` targets. They keep one kubeconfig per profile in `.state/` and refuse clusters they did not create.
- `hack/netguard.sh` must be armed before any change to host networking.
- `*.githubusercontent.com` refused connections for a few minutes once. `hack/tools.sh` retries.
