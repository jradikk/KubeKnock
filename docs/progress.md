# Progress

Last update: 2026-12-26

| Milestone | State |
|---|---|
| M0 | Done. 261 of 261 checks passed in three rounds on three profiles; see `docs/m0-report.md` |
| M1 | Code, chart and end-to-end suite are written. **Nothing of it has run on a cluster yet**; the datapath has only been compiled |
| M2 | Written, with unit tests: server, API, controller, enrolment, rule sync, agent integration, both charts, end-to-end tests. **Not run on a cluster yet.** To do: the `multi` profile test |
| M3 | Written, with unit tests: holding, requests, approvals, command line client, end-to-end tests. **Not run on a cluster yet** |
| M4 | Written, with unit tests: login through OIDC, roles, statistics, suggestions, webhooks, exemptions, the UI. The browser tests pass against a server with sample data. The tests for a deployed server are written. **Not run on a cluster yet** |
| M5 | Written, with unit tests: sidecar agent, injection webhooks, chart. To do: the end-to-end tests in sidecar mode. **Not run on a cluster yet** |
| M6 | Not started |

## Next steps

1. When the M0 gate has finished: add the results to `docs/m0-report.md`, measure performance again on an idle VM, write the Talos script.
2. Install Docker for image builds and k3d, then run the M1 suite on `flannel` and fix what it finds, before relying on anything built on top.
3. Implement the `multinode` profile and run the M1 gate.

## Things to know

- Always use the `make` targets. They keep one kubeconfig per profile in `.state/` and refuse clusters they did not create.
- `hack/netguard.sh` must be armed before any change to host networking.
- `*.githubusercontent.com` refused connections for a few minutes once. `hack/tools.sh` retries.
