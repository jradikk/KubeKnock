# Progress

Last update: 2026-12-27

| Milestone | State |
|---|---|
| M0 | Done. 261 of 261 checks passed in three rounds on three profiles; see `docs/m0-report.md` |
| M1 to M6 | Written. Every profile has passed the complete suite on a fresh cluster, some before the last fixes. The gate has not passed yet. Its tries, and tests repeated between them, found three faults of the server without its database (decisions 68 to 70), three of the tests and scripts, and an automatic upgrade of the VM. It starts again from zero each time |

## Next steps

1. The gate: `PERF=1 REPORT=docs/reports/gate hack/verify.sh 3`. The suite holds the tests of all milestones, so its three rounds are the gate for all of them.
2. `python3 -I hack/report.py docs/reports/gate` writes the reports. `docs/reports/notes.md` is written by hand.
3. `make verify` from a clean clone.

## Things to know

- Always use the `make` targets. They keep one kubeconfig per profile in `.state/` and refuse clusters they did not create.
- `hack/netguard.sh` must be armed before any change to host networking.
- `*.githubusercontent.com` refuses connections at times, for hours. The reset comes from outside the VM. `hack/tools.sh` keeps its downloads in `.tools/cache`, so only a clean clone needs that host.
- Ubuntu upgrades itself once a day (`systemctl list-timers apt-daily-upgrade.timer`). That restarts `systemd-networkd`, which removes the IPv6 address that the test cluster has on the network card, and the check of the host then fails, as it should. Do not run the tests at that time.
- The VM stopped on 2026-12-27 at about 14:35 UTC, during a run, and started again on 2026-12-28 with kernel 7.0.0-48. The log has no sign of a crash. After a restart of the VM, `make setup-host` turns the swap file on again.
