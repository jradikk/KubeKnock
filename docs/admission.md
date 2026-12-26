# Admission policies

KubeKnock reports pods that it cannot protect, but does not refuse them. A cluster policy should. There are two things to set up.

## Refuse pods that cannot be protected

| Pod | Why |
|---|---|
| `hostNetwork: true` | It has no network of its own, so there is no place for rules |
| `privileged: true` | It can remove the rules of its pod |
| `NET_ADMIN` or `SYS_ADMIN` | The same. The node agent restores the rules within seconds and reports it; a sidecar cannot be relied on for that |

[examples/admission/policy.yaml](../examples/admission/policy.yaml) does this with the admission policies built into Kubernetes 1.30 and later, so nothing else has to be installed:

```sh
kubectl apply -f examples/admission/policy.yaml
kubectl label namespace my-apps connections=enforced
```

The end-to-end tests apply this file. With Kyverno or Gatekeeper, write the same three conditions; we have not tested those.

## Let the sidecar through

This is needed only for namespaces in the sidecar mode. The sidecar needs `NET_ADMIN` and `NET_RAW`, which the Pod Security levels `baseline` and `restricted` both forbid. Pod Security has no exceptions for single containers, so label these namespaces `privileged` and let the policy above take over the part that matters:

```yaml
apiVersion: v1
kind: Namespace
metadata:
  name: my-apps
  labels:
    connections: enforced
    pod-security.kubernetes.io/enforce: privileged
    pod-security.kubernetes.io/warn: baseline
```

If you rely on other parts of `baseline` or `restricted`, such as `runAsNonRoot`, add conditions for them to the policy, with the same exception for the container `kubeknock-agent`. Its webhook refuses any other container with that name.

In the DaemonSet mode, only the namespace of KubeKnock needs the level `privileged`. Your own namespaces can stay `restricted`.
