# Install KubeKnock on a k3s cluster

This guide takes an existing cluster from nothing to the first approval, in about 15 minutes. `hack/guide-check.sh` runs every command below on a fresh cluster, so they are known to work.

**You need**

- k3s 1.29 or later on Linux with kernel 5.15 or later, and administrator access. For rules that name a program, the kernel needs BTF, which every current distribution has.
- `kubectl`, `helm`, `jq` and `openssl` on your machine, and the KubeKnock source directory as the working directory.
- The images in a registry that your nodes can reach. Releases are on `ghcr.io/jradikk`, see [RELEASING.md](../.github/RELEASING.md). Until the first one, or for a version of your own, build them with `make images` and push the archives from `.state/images`, for example with `crane push .state/images/agent.tar registry.example.com/kubeknock-agent:dev`. The same goes for `server` and `controller`.
- A PostgreSQL database, version 15 or later. This guide starts a small one for trying things out.

KubeKnock changes nothing at first: it starts in **permissive** mode, which only watches.

## 1. Settings

```sh
export REGISTRY="${REGISTRY:-registry.example.com}"   # where your images are
export CLUSTER=home                                    # a name of your choice
export NODE="$(kubectl get node -o jsonpath='{.items[0].status.addresses[?(@.type=="InternalIP")].address}' | cut -d' ' -f1)"
kubectl create namespace kubeknock
```

## 2. Database

For real use, take a database with backups, and put its address into the Secret. For a trial:

```sh
PW="$(openssl rand -hex 24)"
kubectl create namespace kubeknock-db
kubectl -n kubeknock-db create secret generic postgres --from-literal=password="$PW"
kubectl apply -f test/e2e/testdata/postgres.yaml
kubectl -n kubeknock create secret generic kubeknock-db \
  --from-literal=url="postgres://postgres:$PW@postgres.kubeknock-db.svc:5432/kubeknock?sslmode=disable"
kubectl -n kubeknock-db rollout status statefulset/postgres --timeout=180s
```

This trial database keeps its data only as long as its pod exists.

## 3. Certificate for the UI and the API

Use a certificate that your browser trusts, or an ingress with TLS. For a trial, make one:

```sh
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 90 -subj "/CN=kubeknock" \
  -addext "subjectAltName=IP:$NODE" -keyout /tmp/kubeknock.key -out /tmp/kubeknock.crt
kubectl -n kubeknock create secret tls kubeknock-api --cert /tmp/kubeknock.crt --key /tmp/kubeknock.key
rm /tmp/kubeknock.key
```

## 4. Server

```sh
helm install kubeknock-server charts/server -n kubeknock \
  --set image.repository="$REGISTRY/kubeknock-server" --set image.tag=dev \
  --set database.existingSecret=kubeknock-db \
  --set api.tlsSecret=kubeknock-api --set api.service.type=NodePort --set api.service.nodePort=30080 \
  --wait --timeout 5m
```

## 5. Register the cluster

The server accepts only agents whose token is signed by a cluster that it knows. The command line client is built by `make images`.

```sh
export KUBEKNOCK_SERVER="https://$NODE:30080" KUBEKNOCK_CA_FILE=/tmp/kubeknock.crt
curl -sS -o /dev/null --retry 30 --retry-delay 1 --retry-all-errors --cacert "$KUBEKNOCK_CA_FILE" "$KUBEKNOCK_SERVER/"   # a new node port may take a moment
export KUBEKNOCK_TOKEN="$(kubectl -n kubeknock get secret kubeknock-server-admin -o jsonpath='{.data.token}' | base64 -d)"
kubectl get --raw /openid/v1/jwks > /tmp/jwks.json
bin/kubeknock register -name "$CLUSTER" -jwks /tmp/jwks.json \
  -issuer "$(kubectl get --raw /.well-known/openid-configuration | jq -r .issuer)"
```

## 6. Agents

```sh
kubectl -n kubeknock get secret kubeknock-server-ca -o jsonpath='{.data.tls\.crt}' | base64 -d > /tmp/server-ca.crt
helm install kubeknock-agent charts/agent -n kubeknock \
  --set cluster.name="$CLUSTER" \
  --set image.repository="$REGISTRY/kubeknock-agent" --set image.tag=dev \
  --set controller.image.repository="$REGISTRY/kubeknock-controller" --set controller.image.tag=dev \
  --set server.address=kubeknock-server-agents.kubeknock.svc:8443 --set-file server.caCert=/tmp/server-ca.crt \
  --wait --timeout 5m
sleep 10   # the agents connect to the server
bin/kubeknock agents -cluster "$CLUSTER"
```

The last command lists one agent for every node. Now open `https://<address of a node>:30080` and log in as `admin`, with the token from step 5 as the password. *Connections* shows what your workloads do.

## 7. Block the first connection

Try it on a namespace that nobody needs:

```sh
kubectl create namespace demo
kubectl -n demo run client --image=docker.io/library/busybox@sha256:5b0da975d434fb4475a57a353c505122dffbe8b066b7414a3a4391e20bc41028 --command -- sleep 86400
kubectl -n demo wait pod client --for=condition=Ready --timeout=120s
printf 'apiVersion: kubeknock.io/v1alpha1\nkind: ModeSetting\nmetadata:\n  name: demo\nspec:\n  namespace: demo\n  mode: restrictive\n' | bin/kubeknock import -
sleep 5
(kubectl -n demo exec client -- nc -w 60 "$NODE" 30080 </dev/null && echo "the connection went through") &
sleep 5
bin/kubeknock requests
```

The connection waits, and the request is in the list, and in the UI under *Approvals*. Allow it for an hour:

```sh
bin/kubeknock approve -for 1h "$(bin/kubeknock requests | awk 'NR==2 {print $1}')"
wait
```

The waiting connection goes through at once. The program inside the pod did not have to try again.

## 8. Before you protect a real namespace

1. Leave it in permissive mode for some days.
2. Open *Suggestions* in the UI. It drafts rules from what was seen. Read each one before you save it.
3. When you switch to restrictive mode, the UI lists what would have been blocked in the last 7 days. Go on when nothing in the list surprises you.

Some things to know:

- Connections that exist already are never cut.
- DNS to the resolvers of the cluster, loopback and health probes need no rule.
- While the agent of a node is down, restrictive namespaces accept no new connections, **health probes included**. The kubelet therefore restarts pods if this takes longer than their liveness probes allow. For a namespace where this is worse than an open door, set `defaults.namespaceFailurePolicy`.
- Pods that are privileged or use the network of the node cannot be protected. The UI marks them as *unenforceable*.

## If something goes wrong

This removes all rules from every pod of a node at once, without the server:

```sh
kubectl -n kubeknock exec ds/kubeknock-agent -- /agent detach --all
```

It stays that way until you run:

```sh
kubectl -n kubeknock exec ds/kubeknock-agent -- /agent attach
```

With several nodes, `ds/kubeknock-agent` picks only one of them. Name the pod of the node instead.

## Upgrade

Upgrade the server first, then the agents, with the same `helm` commands but `helm upgrade --reset-then-reuse-values`. Existing connections survive.

## Uninstall

```sh
helm uninstall kubeknock-agent -n kubeknock --wait
helm uninstall kubeknock-server -n kubeknock --wait
kubectl delete namespace kubeknock kubeknock-db demo
```

The agents take their rules out of every pod, and their files off every node. Uninstall them **before** you delete the namespace, or they cannot do that.

## More

- [Integrating another platform](integration.md)
- Alerts to a webhook or a Matrix room: in the UI, *Settings* → *Alerts*. [Details](integration.md#alerts-for-people)
- AI applications: [connect them with MCP](integration.md#4-connect-an-ai-application-with-mcp)
- Login through an identity provider, webhooks for programs, two servers, your own certificate authority: comments in [charts/server/values.yaml](../charts/server/values.yaml)
- Agents inside the pods instead of on the nodes: `agentMode` in [charts/agent/values.yaml](../charts/agent/values.yaml)
