-- Who has which role. '' as cluster or namespace means all of them.
CREATE TABLE grants (
    kind      text NOT NULL CHECK (kind IN ('user', 'group')),
    subject   text NOT NULL CHECK (subject <> ''),
    cluster   text NOT NULL,
    namespace text NOT NULL,
    role      smallint NOT NULL,
    PRIMARY KEY (kind, subject, cluster, namespace)
);
