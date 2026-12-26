-- Built-in exemptions that are switched off or on again in some place.
CREATE TABLE exemptions (
    exemption     text NOT NULL,
    cluster       text NOT NULL,
    namespace     text NOT NULL,
    workload_kind text NOT NULL,
    workload_name text NOT NULL,
    enabled       boolean NOT NULL,
    PRIMARY KEY (exemption, cluster, namespace, workload_kind, workload_name)
);

-- The names of the configured webhooks, and what they have not received yet. The
-- events are written together with the change that they are about.
CREATE TABLE webhooks (name text PRIMARY KEY);
CREATE TABLE webhook_events (
    id       uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    hook     text NOT NULL REFERENCES webhooks ON DELETE CASCADE,
    body     jsonb NOT NULL,
    at       timestamptz NOT NULL DEFAULT now(),
    attempts int NOT NULL DEFAULT 0,
    next_try timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX webhook_events_due ON webhook_events (next_try);
