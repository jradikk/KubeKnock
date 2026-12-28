# Operations

## Labels

KubeKnock manages a pod if its namespace or the pod itself has the label `kubeknock.io/managed: "true"`. With `kubeknock.io/mode: restrictive`, connections that no rule allows wait for a decision. The [README](../README.md#choose-what-it-manages) has examples.

- The stricter one counts: a pod cannot leave a managed namespace, and neither a pod's label nor the UI can loosen a namespace with `restrictive`. To exclude one workload, label the other workloads instead of the namespace.
- `kubeknock.io/mode` without `kubeknock.io/managed` does nothing. Other values, such as `yes`, do nothing either. The page *Workloads* in the UI shows what is managed.
- Remove the label, and the rules leave the pods within seconds: `kubectl label namespace my-app kubeknock.io/managed-`. If the agent of a node is down at that time, this happens when it is back.
- Who may change the labels of a namespace can switch its protection off. If you label only the pods, this is everybody who may change those pods.
- In the [sidecar mode](configuration.md#agents-inside-the-pods), a label takes effect when a pod is created.

## Protect a namespace

For an application that is already running:

1. Label the namespace, without a mode: `kubectl label namespace my-app kubeknock.io/managed=true`. Let KubeKnock watch it for some days. Nothing is blocked in this time.
2. Open *Suggestions* in the UI. It drafts rules from what was seen. Read each one before you save it.
3. Open *Workloads* and switch the namespace to restrictive. The UI first lists what the rules would have blocked in the last 7 days. Go on when nothing in the list surprises you.

From now on, connections without a rule wait under *Approvals* until somebody decides.

To try it without risk, use a namespace that nobody needs:

```sh
kubectl create namespace knock-demo
kubectl label namespace knock-demo kubeknock.io/managed=true kubeknock.io/mode=restrictive
kubectl -n knock-demo run client --image=busybox --command -- sleep 86400
```

Then connect to something:

```sh
kubectl -n knock-demo exec client -- wget -qO- -T 120 http://example.com
```

The command waits. Allow the request in the UI, and the page arrives.

Good to know:

- Connections that are open already are never cut.
- DNS to the resolvers of the cluster, loopback and health probes need no rule.
- `kube-system` and the namespace of KubeKnock stay permissive when you switch a whole cluster, so that you cannot lock yourself out.

## Emergency switch

This removes all rules from every pod at once. It works without the server:

```sh
for p in $(kubectl -n kubeknock get pod -l app.kubernetes.io/name=kubeknock-agent -o name); do
  kubectl -n kubeknock exec "$p" -- /agent detach --all
done
```

Protection stays off until you run the same loop with `/agent attach`.

## Upgrade

```sh
helm upgrade kubeknock oci://ghcr.io/jradikk/charts/kubeknock -n kubeknock --reset-then-reuse-values
```

Open connections survive. Pods stay protected while the agents restart.

**From 0.1.0:** that version managed every pod. Later ones manage only what has a label, so label your namespaces *before* the upgrade, or their protection ends with it.

## Uninstall

```sh
helm uninstall kubeknock -n kubeknock --wait
```

The agents take their rules out of every pod and their files off every node. Do this **before** you delete the namespace, or they cannot.

The database volume, its password and the certificate authority stay, so that a new installation continues where this one ended. To delete them too, with all rules and history:

```sh
kubectl delete namespace kubeknock
```

## Problems

| What you see | What to do |
|---|---|
| `kubeknock-server-db-0` stays *Pending* | The cluster has no default StorageClass. Set `server.database.persistence.storageClass`, or [use your own database](configuration.md#your-own-database). |
| The agents are not created | The cluster enforces Pod Security. Run `kubectl label namespace kubeknock pod-security.kubernetes.io/enforce=privileged`. The agents need this; your own namespaces do not. |
| The login does not stay in Safari | Safari does not keep secure cookies for `http://localhost`. Use another browser, or [a domain](configuration.md#a-domain-with-https). |
| A pod is *unenforceable* | It is privileged or uses the network of the node. See [admission policies](admission.md). |
