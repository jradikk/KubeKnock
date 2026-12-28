# Contributing

## Build and unit tests

You need Linux, Go and Node.js.

```sh
make ui      # build the web interface, which the server embeds
make test    # unit tests; they need the programs of PostgreSQL
hack/ui-demo.sh        # the UI with sample data, without a cluster
hack/ui-demo.sh test   # browser tests against it
```

## End-to-end tests

They create real clusters and remove them again. Run them on a Linux machine for arm64 that has root access and no Kubernetes of its own.

```sh
make setup-host check-host
make cluster-up PROFILE=flannel   # or ambient, cilium, multinode, multi, airgap
make deploy PROFILE=flannel
make e2e PROFILE=flannel
make cluster-down PROFILE=flannel
make verify                       # all of it, for every profile, in about 30 minutes
```

Do not run them while the machine upgrades itself. The tests check that nothing changes on the host, and an upgrade that restarts the network makes them fail.

## Changes

- A new feature needs an end-to-end test with real pods. If it blocks connections, it also needs a test that tries to get around it.
- After a change below `proto/`, run `make generate` and commit the result.
- Pull requests run all of these tests. How releases are made is in [.github/RELEASING.md](.github/RELEASING.md).
