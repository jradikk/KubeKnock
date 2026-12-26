-- Connections that wait for an approval. Nothing deletes or closes a row because of
-- its age.
CREATE TABLE requests (
    id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    cluster         text NOT NULL REFERENCES clusters ON DELETE CASCADE,
    namespace       text NOT NULL,
    workload_kind   text NOT NULL,
    workload_name   text NOT NULL,
    direction       smallint NOT NULL,
    protocol        smallint NOT NULL,
    port            int NOT NULL,
    peer            text NOT NULL, -- '' stands for more destinations than are listed
    -- Of the last attempt, to find out whether a new rule covers the request.
    peer_info       bytea NOT NULL, -- api.v1.PeerInfo
    service_account text NOT NULL,
    labels          jsonb NOT NULL,
    attempts        bigint NOT NULL,
    first_seen      timestamptz NOT NULL,
    last_seen       timestamptz NOT NULL,
    state           smallint NOT NULL DEFAULT 1, -- api.v1.RequestState
    decided_by      text NOT NULL DEFAULT '',
    decided_at      timestamptz,
    comment         text NOT NULL DEFAULT '',
    rule_id         text NOT NULL DEFAULT ''
);
CREATE UNIQUE INDEX one_pending_request ON requests (cluster, namespace, workload_kind, workload_name, direction, protocol, port, peer) WHERE state = 1;
CREATE INDEX requests_by_time ON requests (state, last_seen DESC);
