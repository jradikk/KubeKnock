-- Where alerts can go. The secret is encrypted with the key of the server.
CREATE TABLE alert_destinations (
    id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    name        text NOT NULL UNIQUE,
    type        smallint NOT NULL, -- api.v1.AlertDestinationType
    url         text NOT NULL,
    room        text NOT NULL,
    secret      bytea, -- NULL: none
    last_sent   timestamptz,
    last_failed timestamptz,
    error       text NOT NULL DEFAULT ''
);
CREATE TABLE alerts (
    kind        smallint PRIMARY KEY, -- api.v1.AlertKind
    enabled     boolean NOT NULL,
    threshold   int NOT NULL, -- seconds, or a number of connections
    destination uuid REFERENCES alert_destinations ON DELETE SET NULL
);
INSERT INTO alerts VALUES (1, true, 300), (2, true, 300), (3, true, 50), (4, true, 0), (5, false, 86400);
CREATE TABLE alert_state (
    one          boolean PRIMARY KEY DEFAULT true CHECK (one),
    repeat_after interval NOT NULL DEFAULT '1 hour',
    -- When somebody last looked for alerts, and since when without a pause. While no
    -- server runs, no agent can report, and that is not the fault of the agents.
    checked_at   timestamptz NOT NULL DEFAULT now(),
    since        timestamptz NOT NULL DEFAULT now()
);
INSERT INTO alert_state DEFAULT VALUES;
-- When there was last an alert about something, so that it is not repeated too early.
CREATE TABLE alert_sent (
    kind    smallint NOT NULL,
    subject text NOT NULL,
    at      timestamptz NOT NULL,
    PRIMARY KEY (kind, subject)
);
-- What still has to be delivered.
CREATE TABLE alert_events (
    id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    destination uuid NOT NULL REFERENCES alert_destinations ON DELETE CASCADE,
    body        jsonb NOT NULL,
    at          timestamptz NOT NULL DEFAULT now(),
    attempts    int NOT NULL DEFAULT 0,
    next_try    timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX alert_events_due ON alert_events (next_try);

-- Applications that people have connected through OAuth. Only hashes of the codes and
-- tokens are stored.
CREATE TABLE apps (
    id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    client_id      text NOT NULL,
    name           text NOT NULL,
    username       text NOT NULL,
    groups         text[] NOT NULL,
    -- Of the token of the bootstrap administrator, if that is who logged in.
    bootstrap      bytea,
    scopes         text[] NOT NULL,
    redirect_uri   text NOT NULL,
    challenge      text NOT NULL,
    code           bytea NOT NULL UNIQUE,
    code_expires   timestamptz NOT NULL,
    access         bytea UNIQUE, -- NULL: the code was not used yet
    access_expires timestamptz,
    refresh        bytea UNIQUE,
    refresh_before bytea UNIQUE, -- the one that was replaced last
    created_at     timestamptz NOT NULL DEFAULT now(),
    last_used      timestamptz NOT NULL DEFAULT now(),
    expires_at     timestamptz NOT NULL
);
CREATE INDEX apps_by_user ON apps (username, created_at);

-- Connections of the last two hours in steps of five minutes, for the overview.
CREATE TABLE recent_connections (
    hour          timestamptz NOT NULL, -- the start of the step
    cluster       text NOT NULL REFERENCES clusters ON DELETE CASCADE,
    namespace     text NOT NULL,
    workload_kind text NOT NULL,
    workload_name text NOT NULL,
    verdict       smallint NOT NULL,
    count         bigint NOT NULL,
    PRIMARY KEY (cluster, hour, namespace, workload_kind, workload_name, verdict)
);
CREATE INDEX recent_connections_by_hour ON recent_connections (hour);
