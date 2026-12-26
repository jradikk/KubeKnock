# Integrating another platform

KubeKnock has its own UI, but everything the UI does goes through the public API. Another platform can therefore show approvals, rules and connections on its own screens. There are four interfaces:

| Interface | Use it to |
|---|---|
| HTTP/JSON API, described in [api/openapi.json](../api/openapi.json) | read and change everything |
| OIDC | act as the person who is logged in |
| Webhooks | hear about new and resolved requests at once |
| OCSF events on the agents' standard output | feed connections to a log system |

[examples/integration](../examples/integration/main.go) is a complete small client. It uses only the Go standard library, and the end-to-end tests run it against a real server.

## 1. Act as the user

Call the API with the ID token of the **person**, not with a token of your platform. KubeKnock then applies that person's role, and the audit log names them. There is no shared super-user token.

1. Register your platform as a client of the same identity provider that KubeKnock uses.
2. Tell KubeKnock to accept tokens of this client, in the values of the server chart:

   ```yaml
   oidc:
     audiences: [my-platform]
   ```

3. Send the token with every call: `Authorization: Bearer <ID token>`.
4. Give people a role, in the UI under *Settings* or with `PUT /api/v1/grants`. Without one, they see nothing.

| Status | Meaning |
|---|---|
| 401 | The token is missing, has expired, or is for a client that is not in `audiences`. |
| 403 | The person may see this, but not change it. |
| 404 | It does not exist, or the person may not see it. |
| 409 | Somebody else has changed it. Read it again and repeat. |

## 2. Show and decide requests

```sh
curl -H "Authorization: Bearer $TOKEN" "$URL/api/v1/requests"
curl -H "Authorization: Bearer $TOKEN" -X POST "$URL/api/v1/requests/$ID/decide" \
  -d '{"action": "ACTION_ALLOW", "period": "3600s", "comment": "ticket 4711"}'
```

- `"always": true` instead of `period` makes a rule without an end.
- `"bothSides": true` also creates the rule for the other side, if that is a workload of the cluster.
- Requests never expire. Do not close old ones by a timer.
- A request without `peer` stands for many destinations, for example a port scan. It can only be dismissed.
- A decision releases a waiting connection, usually well within a second.
- `process` is the program that connected, if it is known.

## 3. Receive webhooks

In the values of the server chart:

```yaml
webhooks:
  - name: my-platform
    url: https://platform.example.com/hooks/kubeknock
    existingSecret: my-platform-hook   # key "secret", at least 24 characters
```

Every message has a `type`, `request.created` or `request.resolved`, and the request in `data`. Messages follow the [Standard Webhooks](https://www.standardwebhooks.com) specification:

- Check the signature: HMAC-SHA256 with your secret over `<webhook-id>.<webhook-timestamp>.<body>`, as Base64 after `v1,` in the header `webhook-signature`. The key is the text of the secret as it is.
- Refuse old timestamps, for example after 5 minutes.
- Answer with a 2xx status. Otherwise KubeKnock tries again for up to three days.
- The same event can come twice, with the same `webhook-id`.
- Do not take a decision from a webhook alone. Ask the API for the current state first.

## 4. Collect events

Agents write one OCSF 1.10.0 *Network Activity* object per line to standard output, so the log collector of the cluster has them already. Take the lines with `"class_uid": 4001`. All other lines are messages of the agent.

## Try it

```sh
go build -o integration ./examples/integration
export KUBEKNOCK_URL=https://kubeknock.example.com USER_TOKEN_FILE=./token
./integration pending
./integration approve <ID> 3600s
WEBHOOK_SECRET_FILE=./secret ./integration serve :8080
```

## What stays stable

The API is `v1`. Fields and values can be added, so ignore those that you do not know. Nothing is removed or changes its meaning within `v1`.
