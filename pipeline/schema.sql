CREATE TABLE IF NOT EXISTS raw_logs (
    line_hash   bytea PRIMARY KEY,          -- SHA-256 of the line, so reruns skip it
    source_file text NOT NULL,
    line_no     integer NOT NULL,
    content     text NOT NULL,
    loaded_at   timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS events (
    event_id   uuid PRIMARY KEY,
    line_hash  bytea NOT NULL UNIQUE REFERENCES raw_logs,
    event_time timestamptz NOT NULL,
    event_type text NOT NULL CHECK (event_type IN ('login', 'web', 'firewall')),
    src_ip     inet NOT NULL,
    username   text,
    success    boolean,
    country    text,
    lat        double precision,
    lon        double precision,
    method     text,
    path       text,
    status     integer,
    dst_ip     inet,
    dst_port   integer,
    action     text
);
CREATE INDEX IF NOT EXISTS events_time ON events (event_time);

CREATE TABLE IF NOT EXISTS rejected_logs (
    line_hash bytea PRIMARY KEY REFERENCES raw_logs,
    reason    text NOT NULL
);

CREATE TABLE IF NOT EXISTS hourly_summary (
    hour          timestamptz NOT NULL,
    event_type    text NOT NULL,
    events        bigint NOT NULL,
    failed_logins bigint NOT NULL,
    PRIMARY KEY (hour, event_type)
);

CREATE TABLE IF NOT EXISTS alerts (
    rule       text NOT NULL,
    severity   text NOT NULL,
    entity     text NOT NULL,               -- the IP address or user
    first_seen timestamptz NOT NULL,
    last_seen  timestamptz NOT NULL,
    count      integer NOT NULL,
    details    text NOT NULL
);

-- What the generator hid in the sample logs. Empty when you use real logs.
CREATE TABLE IF NOT EXISTS known_attacks (
    rule      text NOT NULL,
    entity    text NOT NULL,
    starts_at timestamptz NOT NULL,
    ends_at   timestamptz NOT NULL,
    note      text NOT NULL,
    PRIMARY KEY (rule, entity, starts_at)
);

CREATE OR REPLACE VIEW scorecard AS
WITH attack_results AS (
    SELECT k.rule, EXISTS (
        SELECT FROM alerts a
        WHERE a.rule = k.rule AND a.entity = k.entity
          AND a.first_seen <= k.ends_at AND a.last_seen >= k.starts_at
    ) AS caught
    FROM known_attacks k
), false_alarms AS (
    SELECT a.rule, count(*) AS total
    FROM alerts a
    WHERE (a.first_seen AT TIME ZONE 'UTC')::date IN
          (SELECT (starts_at AT TIME ZONE 'UTC')::date FROM known_attacks)
      AND NOT EXISTS (
        SELECT FROM known_attacks k
        WHERE a.rule = k.rule AND a.entity = k.entity
          AND a.first_seen <= k.ends_at AND a.last_seen >= k.starts_at)
    GROUP BY a.rule
)
SELECT r.rule,
       count(*) AS attacks,
       count(*) FILTER (WHERE caught) AS caught,
       count(*) FILTER (WHERE NOT caught) AS missed,
       coalesce(max(f.total), 0) AS false_alarms
FROM attack_results r LEFT JOIN false_alarms f USING (rule)
GROUP BY r.rule;
