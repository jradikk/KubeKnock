# Configuration

The defaults are enough to run KubeKnock in one cluster. This page has what people change most. Put the settings into a file and apply it:

```sh
helm upgrade --install kubeknock oci://ghcr.io/jradikk/charts/kubeknock -n kubeknock --create-namespace -f values.yaml
```

All settings, with comments: [server](../charts/kubeknock/charts/server/values.yaml), [agent](../charts/kubeknock/charts/agent/values.yaml). They go below `server:` and `agent:`.

## A domain with HTTPS

```yaml
server:
  ingress:
    enabled: true
    className: nginx
    host: kubeknock.example.com
    tlsSecret: kubeknock-tls   # empty: the default certificate of the ingress controller
    annotations: {}            # for example for cert-manager
```

If something else terminates TLS, set only `server.url: https://kubeknock.example.com` and send its traffic to the Service `kubeknock-server-api`, port 8080.

## Single sign-on

Any OpenID Connect provider works. Register `https://kubeknock.example.com/auth/callback` there.

```yaml
server:
  oidc:
    issuer: https://login.example.com
    clientID: kubeknock
    existingSecret: kubeknock-oidc   # with the key "clientSecret"
```

Give people a role in the UI under *Settings*. Without one, they see nothing. When an administrator can log in this way, switch the shared password off with `server.bootstrapAdmin.enabled: false`.

## Your own database

The chart runs a small PostgreSQL without backups. For anything important, use your own, version 15 or later:

```sh
kubectl -n kubeknock create secret generic kubeknock-database \
  --from-literal=url='postgres://user:password@db.example.com:5432/kubeknock?sslmode=verify-full'
```

```yaml
server:
  database:
    existingSecret: kubeknock-database
  replicas: 2   # the server can then run more than once
```

## The name of the cluster

```yaml
global:
  clusterName: production   # "main" if you do not set it
```

Set it at the installation. Under a new name, the cluster appears as a new one, without the rules and history of the old one.

## More clusters

One server is enough for all of them. It must be reachable from the other clusters on port 8443, without a proxy that ends TLS.

1. In the cluster of the server, publish that port under a name:

   ```yaml
   server:
     agents:
       names: [agents.kubeknock.example.com]
       service:
         type: LoadBalancer
   ```

2. Save the certificate of the server. It is public:

   ```sh
   kubectl -n kubeknock get configmap kubeknock-server-ca -o jsonpath='{.data.ca\.crt}' > ca.crt
   ```

3. Tell the server about the new cluster. `kubeknock` is the command line client from the [releases](https://github.com/jradikk/KubeKnock/releases). `kubectl` must point to the **new** cluster:

   ```sh
   export KUBEKNOCK_SERVER=https://kubeknock.example.com KUBEKNOCK_TOKEN=...
   kubectl get --raw /openid/v1/jwks > jwks.json
   kubeknock register -name staging -jwks jwks.json \
     -issuer "$(kubectl get --raw /.well-known/openid-configuration | jq -r .issuer)"
   ```

4. Install only the agents there:

   ```sh
   helm install kubeknock oci://ghcr.io/jradikk/charts/kubeknock -n kubeknock --create-namespace \
     --set server.enabled=false --set global.clusterName=staging \
     --set agent.server.address=agents.kubeknock.example.com:8443 \
     --set agent.server.existingCAConfigMap= --set-file agent.server.caCert=ca.crt
   ```

If that cluster replaces the keys of its ServiceAccounts, repeat step 3.

## While an agent is down

In restrictive namespaces, new connections are then blocked, **health probes included**. The kubelet restarts pods if this takes longer than their liveness probes allow. For a namespace where this is worse than an open door:

```yaml
agent:
  defaults:
    namespaceFailurePolicy: {ingress: open}
```

## Agents inside the pods

Where nothing privileged may run on the nodes, the agent can run as a sidecar:

```yaml
agent:
  agentMode:
    namespaces: {team-a: sidecar}
```

This changes only pods that are created afterwards. See [admission policies](admission.md#let-the-sidecar-through) for the rights that it needs. Rules cannot name programs in this mode.

## Argo CD, Flux and other tools

Helm makes the certificate authority and the passwords at the first installation, and reads them from the cluster later. Flux does the same. Argo CD renders the chart without access to the cluster and would make new ones each time, so create these yourself:

| Setting | Secret or ConfigMap with |
|---|---|
| `server.ca.existingSecret` | `tls.crt`, `tls.key` of a certificate authority |
| `agent.server.existingCAConfigMap` | the same `tls.crt`, as `ca.crt` |
| `server.secretKey.existingSecret` | `key`, at least 32 characters |
| `server.bootstrapAdmin.existingSecret` | `token`, at least 32 characters |
| `server.database.existingSecret` | `url` of your database |

## Without internet access

Copy the images and the chart into your own registry. Then set `server.image.repository`, `agent.image.repository`, `agent.controller.image.repository` and, for the database of the chart, `server.database.image`.
