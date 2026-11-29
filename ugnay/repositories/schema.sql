
PRAGMA foreign_keys = ON;

-- ==================================================
-- ROLES AND PERMISSIONS
-- ==================================================

CREATE TABLE IF NOT EXISTS roles (
    name TEXT PRIMARY KEY CHECK (
        name IN ('admin', 'user', 'guest')
    ),
    description TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS role_permissions (
    role TEXT NOT NULL REFERENCES roles(name),
    permission TEXT NOT NULL,
    PRIMARY KEY (role, permission)
);

-- ==================================================
-- USER ACCOUNTS
-- ==================================================

CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL COLLATE NOCASE UNIQUE,
    email TEXT COLLATE NOCASE UNIQUE,
    password_hash TEXT,
    role TEXT NOT NULL DEFAULT 'user'
        REFERENCES roles(name),
    active INTEGER NOT NULL DEFAULT 1
        CHECK (active IN (0, 1)),
    approved INTEGER NOT NULL DEFAULT 0
        CHECK (approved IN (0, 1)),
    created_at INTEGER NOT NULL,
    expires_at INTEGER,
    CHECK (
        role = 'guest'
        OR (
            email IS NOT NULL
            AND password_hash IS NOT NULL
        )
    )
);

-- ==================================================
-- USER SESSIONS
-- ==================================================

CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL
        REFERENCES users(id) ON DELETE CASCADE,
    csrf_token TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS sessions_user
ON sessions(user_id);

CREATE INDEX IF NOT EXISTS sessions_expiry
ON sessions(expires_at);

-- ==================================================
-- DEFAULT ROLES
-- ==================================================

INSERT OR IGNORE INTO roles VALUES
    (
        'admin',
        'View results, run discovery, and manage accounts'
    ),
    (
        'user',
        'View results and run discovery'
    ),
    (
        'guest',
        'View results during a temporary read-only session'
    );

INSERT OR IGNORE INTO role_permissions VALUES
    ('admin', 'network.view'),
    ('admin', 'network.scan'),
    ('admin', 'users.manage'),
    ('user', 'network.view'),
    ('user', 'network.scan'),
    ('guest', 'network.view');

INSERT OR IGNORE INTO role_permissions VALUES
    ('admin', 'dashboard.view'),
    ('admin', 'devices.manage'),
    ('admin', 'network.test'),
    ('user', 'network.test');

DELETE FROM role_permissions
WHERE permission = 'dashboard.view'
AND role != 'admin';

-- ==================================================
-- DISCOVERED DEVICES
-- ==================================================

CREATE TABLE IF NOT EXISTS discovered_devices (
    id INTEGER PRIMARY KEY AUTOINCREMENT,

    subnet TEXT NOT NULL,
    ip_address TEXT NOT NULL,
    hostname TEXT,

    label TEXT NOT NULL DEFAULT '',

    trust TEXT NOT NULL DEFAULT 'review'
        CHECK (
            trust IN ('trusted', 'review', 'flagged')
        ),

    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,

    -- Enhanced device identification

    mac_address TEXT,
    vendor TEXT,

    kind TEXT NOT NULL DEFAULT 'unknown',

    is_local_device INTEGER NOT NULL DEFAULT 0
        CHECK (is_local_device IN (0, 1)),

    is_gateway INTEGER NOT NULL DEFAULT 0
        CHECK (is_gateway IN (0, 1)),

    is_locally_administered INTEGER
        CHECK (
            is_locally_administered IN (0, 1)
            OR is_locally_administered IS NULL
        ),

    identification_source TEXT,

    UNIQUE (subnet, ip_address)
);

-- ==================================================
-- NETWORK SCAN HISTORY
-- ==================================================

CREATE TABLE IF NOT EXISTS network_scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scanned_at TEXT NOT NULL,
    subnet TEXT NOT NULL,
    snapshot TEXT NOT NULL
);

-- ==================================================
-- DEVICE PING TESTS
-- ==================================================

CREATE TABLE IF NOT EXISTS device_ping_tests (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    device_id INTEGER NOT NULL
        REFERENCES discovered_devices(id),
    tested_at TEXT NOT NULL,
    result TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS device_ping_latest
ON device_ping_tests(device_id, id DESC);

-- ==================================================
-- NETWORK ACTIVITY
-- ==================================================

CREATE TABLE IF NOT EXISTS network_activity (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    at TEXT NOT NULL,
    kind TEXT NOT NULL,
    message TEXT NOT NULL,
    actor TEXT,
    device_id INTEGER
        REFERENCES discovered_devices(id)
);

-- ==================================================
-- DEVICE SECURITY
-- ==================================================

CREATE TABLE IF NOT EXISTS device_security (
    device_id INTEGER PRIMARY KEY
        REFERENCES discovered_devices(id)
        ON DELETE CASCADE,
    flagged_at TEXT,
    forgotten_at TEXT
);

-- Administrator-approved MAC identities. This is separate from
-- per-address discovery records so trust can follow a device across IP changes.
CREATE TABLE IF NOT EXISTS device_whitelist (
    mac_address TEXT PRIMARY KEY,
    added_at TEXT NOT NULL,
    added_by TEXT NOT NULL
);

-- ==================================================
-- FORGOTTEN DEVICE ARCHIVE
-- ==================================================

CREATE TABLE IF NOT EXISTS forgotten_devices (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    device_id INTEGER NOT NULL
        REFERENCES discovered_devices(id),
    forgotten_at TEXT NOT NULL,
    snapshot TEXT NOT NULL
);

-- Preserve any known flag date when upgrading
-- an existing installation.

INSERT OR IGNORE INTO device_security (
    device_id,
    flagged_at
)
SELECT
    d.id,
    (
        SELECT a.at
        FROM network_activity a
        WHERE a.device_id = d.id
        AND a.kind = 'device_trust'
        AND a.message LIKE '% marked flagged'
        ORDER BY a.id DESC
        LIMIT 1
    )
FROM discovered_devices d
WHERE d.trust = 'flagged';
