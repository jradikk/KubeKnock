-- How many connections there were in each hour. Old hours are deleted.
CREATE TABLE connections (
    hour            timestamptz NOT NULL,
    cluster         text NOT NULL REFERENCES clusters ON DELETE CASCADE,
    namespace       text NOT NULL,
    workload_kind   text NOT NULL,
    workload_name   text NOT NULL,
    direction       smallint NOT NULL,
    protocol        smallint NOT NULL,
    port            int NOT NULL,
    peer            text NOT NULL, -- '' stands for more peers than are counted one by one
    verdict         smallint NOT NULL, -- api.v1.Verdict
    -- Of the last connection.
    peer_info       bytea NOT NULL, -- api.v1.PeerInfo
    service_account text NOT NULL,
    labels          jsonb NOT NULL,
    rule_id         text NOT NULL,
    count           bigint NOT NULL,
    first_seen      timestamptz NOT NULL,
    last_seen       timestamptz NOT NULL,
    PRIMARY KEY (cluster, hour, namespace, workload_kind, workload_name, direction, protocol, port, peer, verdict)
);
CREATE INDEX connections_by_hour ON connections (hour);
