# Continuous integration and releases

## What runs when

| Event | Workflow | What it does |
|---|---|---|
| Push to `main`, pull request | [ci.yaml](workflows/ci.yaml) | Lint, unit tests on amd64 and arm64, browser tests, images, and the end-to-end tests on six k3s clusters, each on its own machine |
| Tag `vX.Y.Z` or `vX.Y.Z-rc.N` | [release.yaml](workflows/release.yaml) | All of the above, then the release. Nothing is published if a test fails |

The end-to-end jobs run `hack/verify.sh`, the same script as `make verify`. The logs of each are attached to the run.

## Before the first release

1. The images and the chart go to `ghcr.io/<owner>`. The chart names `ghcr.io/jradikk`. A release from another account stops until `image.repository` in both parts of the chart is changed.
2. Push the tag `m5-upgrade-base` too. The upgrade test starts from that version, and the images cannot be built without it.
3. No secrets are needed. The workflow uses the token that GitHub gives it.
4. Protect `main` and the tags `v*`, so that only reviewed code is released.

## Release

If users must know something, such as a change in behaviour, write it into `.github/release-notes/X.Y.Z.md` first. It becomes part of the release text.

```console
git tag -a v0.1.0 -m "KubeKnock 0.1.0"
git push origin v0.1.0
```

This publishes:

- the images `kubeknock-agent`, `kubeknock-server` and `kubeknock-controller`, for amd64 and arm64, each with a list of its contents (SBOM)
- the chart `oci://ghcr.io/<owner>/charts/kubeknock`, with the same version
- a GitHub release with the command line client for Linux and macOS, the chart, `IMAGE-DIGESTS.txt` and `SHA256SUMS`

New packages on GHCR are private. After the first release, make the three images and the chart public in their package settings, or nobody else can install them.

In a public repository, everything also gets a signed proof of where it was built. To check it: `gh attestation verify <file> --repo <owner>/kubeknock`.

If a release stops halfway, run the failed jobs again. Never move a published tag.
