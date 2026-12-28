# Acceptance tests

The list of section 15 of [SPEC.md](../../SPEC.md), with the tests that prove each point. A cell says in how many rounds the test passed; – means that the profile does not run it.

## Restarting the agent does not drop established connections

| Test | flannel | ambient | cilium | multinode | multi | airgap |
|---|---|---|---|---|---|---|
| lifecycle / agent restart | 1 of 1 | – | – | – | – | – |
| lifecycle / agent killed | 1 of 1 | – | – | – | – | – |

## With the server down, cached rules are still enforced

| Test | flannel | ambient | cilium | multinode | multi | airgap |
|---|---|---|---|---|---|---|
| server / server down | – | – | 1 of 1 | – | – | – |
| server / network cut | – | – | 1 of 1 | – | – | – |
| sidecar / server down | – | 1 of 1 | – | – | – | – |

## An approval releases a waiting connection without an application retry

| Test | flannel | ambient | cilium | multinode | multi | airgap |
|---|---|---|---|---|---|---|
| server / hold / approval releases | – | – | – | 1 of 1 | – | – |
| sidecar / hold / approval releases | – | 1 of 1 | – | – | – | – |

## A request left for 7 days is still pending, and attempts are still held under it

| Test | flannel | ambient | cilium | multinode | multi | airgap |
|---|---|---|---|---|---|---|
| server / hold / seven days | – | – | – | 1 of 1 | – | – |

## An app that timed out connects on its next attempt after approval

| Test | flannel | ambient | cilium | multinode | multi | airgap |
|---|---|---|---|---|---|---|
| server / hold / approved after timeout | – | – | – | 1 of 1 | – | – |

## No held connection receives a reset before a decision

| Test | flannel | ambient | cilium | multinode | multi | airgap |
|---|---|---|---|---|---|---|
| server / hold / approval releases | – | – | – | 1 of 1 | – | – |
| server / hold / ingress | – | – | – | 1 of 1 | – | – |
| server / hold / seven days | – | – | – | 1 of 1 | – | – |

## Pending requests survive restarts of the server and the agent

| Test | flannel | ambient | cilium | multinode | multi | airgap |
|---|---|---|---|---|---|---|
| server / hold / restarts keep requests | – | – | – | 1 of 1 | – | – |

## In permissive mode nothing is ever held

| Test | flannel | ambient | cilium | multinode | multi | airgap |
|---|---|---|---|---|---|---|
| server / hold / permissive never holds | – | – | – | 1 of 1 | – | – |
| permissive only observes | 1 of 1 | 1 of 1 | 1 of 1 | 1 of 1 | – | 1 of 1 |

## The full suite passes with no Skaldhall component installed

| Test | flannel | ambient | cilium | multinode | multi | airgap |
|---|---|---|---|---|---|---|
| lifecycle | 1 of 1 | 1 of 1 | 1 of 1 | 1 of 1 | – | 1 of 1 |
| server | – | – | 1 of 1 | 1 of 1 | – | 1 of 1 |
| sidecar | – | 1 of 1 | – | – | – | – |

## One hundred replicas calling a new host create one request

| Test | flannel | ambient | cilium | multinode | multi | airgap |
|---|---|---|---|---|---|---|
| server / hold / replicas make one request | – | – | – | 1 of 1 | – | – |

## Health probes keep working in restrictive mode with no user rules

| Test | flannel | ambient | cilium | multinode | multi | airgap |
|---|---|---|---|---|---|---|
| probes need no rules | 1 of 1 | 1 of 1 | 1 of 1 | – | – | – |
| sidecar / probes need no rules | – | 1 of 1 | – | – | – | – |

## A sidecar cannot read another pod's rules

| Test | flannel | ambient | cilium | multinode | multi | airgap |
|---|---|---|---|---|---|---|
| sidecar / sees only its pod | – | 1 of 1 | – | – | – | – |

## Uninstalling leaves nothing behind

| Test | flannel | ambient | cilium | multinode | multi | airgap |
|---|---|---|---|---|---|---|
| lifecycle / uninstall | 1 of 1 | 1 of 1 | 1 of 1 | 1 of 1 | – | 1 of 1 |
| server / uninstall | – | – | 1 of 1 | 1 of 1 | – | 1 of 1 |
| sidecar / uninstall | – | 1 of 1 | – | – | – | – |

## An alert arrives signed at a webhook and in a Matrix room, and changes nothing

| Test | flannel | ambient | cilium | multinode | multi | airgap |
|---|---|---|---|---|---|---|
| server / access / alerts | – | – | – | – | – | 1 of 1 |

## An application connected through MCP gets only what its person allowed

| Test | flannel | ambient | cilium | multinode | multi | airgap |
|---|---|---|---|---|---|---|
| server / access / browser | – | – | – | – | – | 1 of 1 |

## Every emitted event validates against the pinned OCSF schema

| Test | flannel | ambient | cilium | multinode | multi | airgap |
|---|---|---|---|---|---|---|
| lifecycle / events match the schema | 1 of 1 | – | – | – | – | – |
| sidecar / events match the schema | – | 1 of 1 | – | – | – | – |
