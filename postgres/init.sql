-- Sample company computers. Names and importance levels are invented.
CREATE TABLE assets (
    ip               text PRIMARY KEY,
    asset_name       text NOT NULL,
    asset_importance text NOT NULL CHECK (asset_importance IN ('low', 'medium', 'high'))
);
INSERT INTO assets VALUES
    ('192.168.250.70',  'Main web server',  'high'),
    ('192.168.250.20',  'File server',      'high'),
    ('192.168.250.30',  'Staff portal',     'high'),
    ('192.168.250.100', 'Office computer',  'medium'),
    ('192.168.250.40',  'Test server',      'low');

-- The simulated staff portal writes one row for each login attempt.
CREATE TABLE login_events (
    id         bigserial PRIMARY KEY,
    event_time timestamptz NOT NULL,
    username   text,
    src_ip     text,
    dest_ip    text,
    success    boolean NOT NULL
);

-- NiFi reads this view. "id" lets it ask only for rows it has not seen.
CREATE VIEW login_feed AS
SELECT id,
       'login-' || id AS event_id,
       to_char(event_time AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"') AS time,
       username, src_ip, dest_ip,
       CASE WHEN success THEN 'success' ELSE 'failure' END AS result
FROM login_events;
