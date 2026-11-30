CREATE TABLE IF NOT EXISTS investigations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE,
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    notes TEXT
);

CREATE TABLE IF NOT EXISTS evidence_files (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    investigation_id INTEGER NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
    path TEXT NOT NULL,
    filename TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    size_bytes INTEGER NOT NULL,
    source_type TEXT NOT NULL,
    imported_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    lines_total INTEGER NOT NULL DEFAULT 0,
    events_parsed INTEGER NOT NULL DEFAULT 0,
    lines_unrecognized INTEGER NOT NULL DEFAULT 0,
    UNIQUE (investigation_id, sha256)
);

CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    investigation_id INTEGER NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
    evidence_file_id INTEGER NOT NULL REFERENCES evidence_files(id) ON DELETE CASCADE,
    timestamp TEXT NOT NULL,
    tz_assumed INTEGER NOT NULL DEFAULT 0,
    source_type TEXT NOT NULL,
    event_type TEXT NOT NULL,
    source_ip TEXT,
    destination_ip TEXT,
    username TEXT,
    host TEXT,
    description TEXT NOT NULL,
    raw_evidence TEXT NOT NULL,
    source_file TEXT NOT NULL,
    source_line INTEGER NOT NULL,
    extra_json TEXT,
    UNIQUE (evidence_file_id, source_line)
);

CREATE INDEX IF NOT EXISTS idx_events_inv_time ON events (investigation_id, timestamp);
CREATE INDEX IF NOT EXISTS idx_events_source_ip ON events (investigation_id, source_ip);
CREATE INDEX IF NOT EXISTS idx_events_username ON events (investigation_id, username);
CREATE INDEX IF NOT EXISTS idx_events_source_type ON events (investigation_id, source_type);

CREATE TABLE IF NOT EXISTS correlation_runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    investigation_id INTEGER NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    window_seconds INTEGER NOT NULL,
    scope_start TEXT,
    scope_end TEXT,
    events_in_scope INTEGER NOT NULL DEFAULT 0,
    relationships INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS relationships (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id INTEGER NOT NULL REFERENCES correlation_runs(id) ON DELETE CASCADE,
    investigation_id INTEGER NOT NULL,
    event_a_id INTEGER NOT NULL REFERENCES events(id) ON DELETE CASCADE,
    event_b_id INTEGER NOT NULL REFERENCES events(id) ON DELETE CASCADE,
    category TEXT NOT NULL,
    score INTEGER NOT NULL,
    time_diff_seconds REAL NOT NULL,
    matched_json TEXT NOT NULL,
    reason TEXT NOT NULL,
    UNIQUE (run_id, event_a_id, event_b_id)
);
CREATE TABLE IF NOT EXISTS event_labels (
    event_id INTEGER PRIMARY KEY REFERENCES events(id) ON DELETE CASCADE,
    labels TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_rel_run ON relationships (run_id);
CREATE INDEX IF NOT EXISTS idx_rel_a ON relationships (event_a_id);
CREATE INDEX IF NOT EXISTS idx_rel_b ON relationships (event_b_id);