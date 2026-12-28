# Integrating another platform

KubeKnock has its own UI, but everything the UI does goes through the public API. Another platform can therefore show approvals, rules and connections on its own screens. There are five interfaces:

| Interface | Use it to |
|---|---|
| HTTP/JSON API, described in [api/openapi.json](../api/openapi.json) | read and change everything |
| OIDC | act as the person who is logged in |
| Webhooks | hear about new and resolved requests at once |
| MCP | let an AI application act for a person |
| OCSF events on the agents' standard output | feed connections to a log system |

[examples/integration](../examples/integration/main.go) is a complete small client. It uses only the Go standard library, and the end-to-end tests run it against a real server.

## 1. Act as the user

Call the API with the ID token of the **person**, not with a token of your platform. KubeKnock then applies that person's role, and the audit log names them. There is no shared super-user token.

1. Register your platform as a client of the same identity provider that KubeKnock uses.
2. Tell KubeKnock to accept tokens of this client, in the [settings](configuration.md):

   ```yaml
   server:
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

In the [settings](configuration.md):

```yaml
server:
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

### Alerts for people

Alerts are something else: an administrator sets them up in the UI under *Settings*, and they go to a webhook or a Matrix room. A webhook gets a POST with a `type`, a `text` for people, and `data` for programs:

| `type` | Meaning |
|---|---|
| `alert.request_waiting` | Requests wait for longer than the limit |
| `alert.agent_silent` | An agent stopped reporting |
| `alert.denied_jump` | A workload has many denied connections |
| `alert.restrictive_off` | Restrictive mode was switched off |
| `alert.rule_ending` | A rule ends soon |

`data` holds `title`, `lines`, `link`, and `items` with the workloads, agents or rules. `more` counts the items beyond the first 20. If the destination has a key, the signature is the same as above.

For Matrix, create an account for KubeKnock, invite it to a room without encryption, and accept the invitation. The destination needs the address of the homeserver, the ID of the room (`!…`) and an access token of the account.

## 4. Connect an AI application with MCP

In the [settings](configuration.md):

```yaml
server:
  url: https://kubeknock.example.com   # where people open the UI
  mcp:
    enabled: true
```

Then add `https://kubeknock.example.com/mcp` to the application as a remote MCP server (Streamable HTTP). For Claude Code:

```console
claude mcp add --transport http kubeknock https://kubeknock.example.com/mcp
```

The application opens a browser. There, the person logs in and chooses what to allow: to look, to decide requests, or also to change rules. The application never gets more than this person may do, and never the rights of an administrator.

- *Settings* → *Connected apps* lists the applications, and disconnects them at once.
- The audit log names the person and the application.
- After 7 days, the person has to connect it again. `server.mcp.loginLifetime` changes that.
- The application must trust the certificate of KubeKnock.
- If the server has no internet, set `server.mcp.clientDocuments: false`.
- Host names and program names in the answers come from outside. Somebody could write instructions for the AI into them. Allow an application to decide or to change rules only if you accept that.

## 5. Collect events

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
