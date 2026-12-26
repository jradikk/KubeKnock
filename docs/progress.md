# Progress

Last update: 2026-12-26

| Milestone | State |
|---|---|
| M0 | Checks done. The three-round gate was restarted after an outage outside the VM broke the first run; the results of that run are in `docs/m0/interrupted/` |
| M1 | Code, chart and end-to-end suite are written. **Nothing of it has run on a cluster yet**; the datapath has only been compiled |
| M2 | Started, with unit tests only: identities and CA, token checks, PostgreSQL store, rule sync, enrolment. To do: public API, controller, server command, agent integration, charts, end-to-end tests |
| M3 to M6 | Not started |

## Next steps

1. When the M0 gate has finished: add the results to `docs/m0-report.md`, measure performance again on an idle VM, write the Talos script.
2. Install Docker for image builds and k3d, then run the M1 suite on `flannel` and fix what it finds, before more work on M2.
3. Implement the `multinode` profile and run the M1 gate.

## Things to know

- Always use the `make` targets. They keep one kubeconfig per profile in `.state/` and refuse clusters they did not create.
- `hack/netguard.sh` must be armed before any change to host networking.
- `*.githubusercontent.com` refused connections for a few minutes once. `hack/tools.sh` retries.
