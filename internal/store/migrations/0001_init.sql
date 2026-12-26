CREATE TABLE clusters (
    name            text PRIMARY KEY,
    issuer          text NOT NULL,
    jwks            jsonb NOT NULL,
    agent_namespace text NOT NULL,
    agent_account   text NOT NULL,
    controller_account text NOT NULL,
    created_at      timestamptz NOT NULL DEFAULT now(),
    updated_at      timestamptz NOT NULL DEFAULT now()
);

-- The current state of each rule. History is in rule_revisions.
CREATE TABLE rules (
    id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    name       text NOT NULL,
    -- '' means every cluster or namespace, as in the rule itself.
    cluster    text NOT NULL,
    namespace  text NOT NULL,
    body       bytea NOT NULL, -- api.v1.Rule
    author     text NOT NULL,
    source     text NOT NULL,
    revision   bigint NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (cluster, namespace, name)
);

-- Never updated or deleted.
CREATE TABLE rule_revisions (
    rule_id  uuid NOT NULL,
    revision bigint NOT NULL,
    author   text NOT NULL,
    reason   text NOT NULL,
    at       timestamptz NOT NULL DEFAULT now(),
    before   bytea, -- NULL: created
    after    bytea, -- NULL: deleted
    PRIMARY KEY (rule_id, revision)
);

CREATE TABLE modes (
    cluster       text NOT NULL,
    namespace     text NOT NULL,
    workload_kind text NOT NULL,
    workload_name text NOT NULL,
    mode          smallint NOT NULL,
    PRIMARY KEY (cluster, namespace, workload_kind, workload_name)
);

CREATE TABLE pods (
    cluster text NOT NULL REFERENCES clusters ON DELETE CASCADE,
    uid     text NOT NULL,
    node    text NOT NULL,
    body    bytea NOT NULL, -- agent.v1.Pod
    PRIMARY KEY (cluster, uid)
);
CREATE INDEX pods_by_node ON pods (cluster, node);

CREATE TABLE services (
    cluster   text NOT NULL REFERENCES clusters ON DELETE CASCADE,
    namespace text NOT NULL,
    name      text NOT NULL,
    body      bytea NOT NULL, -- agent.v1.Service
    PRIMARY KEY (cluster, namespace, name)
);

-- The last report of each agent and controller.
CREATE TABLE agents (
    identity  text PRIMARY KEY,
    cluster   text NOT NULL REFERENCES clusters ON DELETE CASCADE,
    body      bytea NOT NULL, -- agent.v1.AgentStatus
    revision  text NOT NULL,
    last_seen timestamptz NOT NULL
);

-- Certificates of an identity that were issued before this time are refused.
CREATE TABLE revocations (
    identity       text PRIMARY KEY,
    issued_before  timestamptz NOT NULL
);

CREATE TABLE audit_log (
    id     bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    at     timestamptz NOT NULL DEFAULT now(),
    actor  text NOT NULL,
    action text NOT NULL,
    target text NOT NULL,
    detail jsonb NOT NULL
);
