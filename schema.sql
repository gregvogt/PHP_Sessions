-- =============================================================================
-- PHP_Sessions — MariaDB / MySQL Schema
-- =============================================================================
--
-- The session table is created automatically by PHP_Sessions on first connect
-- when the table does not yet exist (SQLSTATE 42S02 triggers the CREATE).
-- This file provides a canonical, version-controlled reference and adds the
-- indexes that the runtime auto-creation omits.
--
-- TABLE NAME
--   The table name matches the $prefix argument passed to PHP_Sessions():
--
--     new PHP_Sessions('MyApp', ['mysql_credentials' => [...]]);
--     → table: `<db_name>`.`MyApp`
--
--   Replace `{prefix}` below with your chosen prefix before running.
--   Prefix rules: /^[A-Za-z_][A-Za-z0-9_]{0,63}$/
--
-- COLUMN SIZES (at a glance)
--   id               UUIDv7 (RFC 9562 §5.7)     → 36 chars (xxxxxxxx-xxxx-7xxx-yxxx-xxxxxxxxxxxx)
--   session_id       bin2hex(random_bytes(24))  → 48 hex chars
--   session_csrf     hash_hmac('sha512', …)     → 128 hex chars
--   session_checksum hash('sha256', …)          → 64 hex chars
--   mac_tag          base64(AES-GCM 16-byte tag) → ≤ 24 chars  (NULL for Sodium)
--   nonce            base64(24- or 16-byte nonce) → ≤ 32 chars
--   key_salt         base64(32-byte HKDF salt)   → 44 chars
--
-- LARGE SESSIONS
--   session_data is declared BLOB (64 KB cap).  If your application stores
--   large objects in $_SESSION, change it to MEDIUMBLOB (16 MB) here and
--   update the CREATE TABLE string inside PHP_Sessions.php accordingly.
--
-- =============================================================================

-- Optional: drop any previous version of the table.
-- DROP TABLE IF EXISTS `{db_name}`.`{prefix}`;

CREATE TABLE IF NOT EXISTS `{db_name}`.`{prefix}` (

    -- UUIDv7 primary key (RFC 9562 §5.7).
    -- Generated in PHP via generate_uuid_v7() — time-ordered so InnoDB
    -- B-tree inserts land on adjacent pages rather than scattering writes.
    -- 48-bit ms timestamp prefix + 74 CSPRNG bits; never sent to the client.
    id              CHAR(36)        NOT NULL,

    -- Opaque session identifier: bin2hex(random_bytes(24)) = 48 hex chars.
    -- Sized to 64 for forward compatibility if the generator is widened.
    session_id      VARCHAR(64)     NOT NULL,

    -- Serialised session payload.  Stored as plaintext JSON, gzip-then-base64,
    -- or AES-256-GCM / Sodium secretbox ciphertext depending on options.
    -- Upgrade to MEDIUMBLOB if sessions regularly exceed ~50 KB.
    session_data    BLOB            DEFAULT NULL,

    -- CSRF double-submit token: hash_hmac('sha512', random_bytes(32), APP_SECRET).
    -- Output is always 128 hex chars.
    session_csrf    VARCHAR(128)    NOT NULL,

    -- SHA-256 of the raw session_data string, used for change-detection in
    -- __destruct so unchanged sessions are never rewritten.
    session_checksum VARCHAR(64)    NOT NULL DEFAULT '',

    -- AES-256-GCM authentication tag (base64-encoded, ~24 chars).
    -- NULL when Sodium secretbox is used (tag is embedded in the ciphertext).
    mac_tag         VARCHAR(64)     DEFAULT NULL,

    -- Encryption nonce (base64-encoded).
    -- Sodium: SODIUM_CRYPTO_SECRETBOX_NONCEBYTES (24 bytes → 32 base64 chars).
    -- OpenSSL AES-256-GCM: 16 bytes → 24 base64 chars.
    nonce           VARCHAR(64)     DEFAULT NULL,

    -- Per-session HKDF salt (base64-encoded 32 random bytes → 44 chars).
    -- Combined with APP_SECRET to derive the symmetric key server-side; never
    -- sent to the client.
    key_salt        VARCHAR(88)     DEFAULT NULL,

    -- Monotonically increasing counter incremented by validate_session() on
    -- every open.  Useful for detecting replay or session sharing.
    access_count    INT UNSIGNED    NOT NULL DEFAULT 0,

    -- Updated to NOW() by storage_interface_upd() whenever session data changes.
    last_modified   DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP
                                    ON UPDATE CURRENT_TIMESTAMP,

    -- Updated to NOW() by validate_session() on every request.
    -- Used by gc() to identify expired sessions.
    last_access     DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP
                                    ON UPDATE CURRENT_TIMESTAMP,

    -- Set once at INSERT time; never updated.
    created         DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP,

    -- -------------------------------------------------------------------------
    -- Constraints
    -- -------------------------------------------------------------------------

    PRIMARY KEY (id),  -- CHAR(36) UUIDv7; time-ordered for InnoDB insert locality

    -- Uniqueness prevents duplicate session IDs from being inserted concurrently.
    UNIQUE KEY uq_session_id (session_id),

    -- Covering index for the hot query path used by validate_session() and
    -- storage_interface_get():
    --   SELECT … WHERE session_id = ? AND session_csrf = ?
    --   UPDATE … WHERE session_id = ? AND session_csrf = ?
    -- The UNIQUE key above already covers single-column session_id lookups.
    INDEX idx_session_id_csrf (session_id, session_csrf),

    -- Range scan used by gc() to locate and DELETE expired rows:
    --   DELETE … WHERE last_access < FROM_UNIXTIME(?)
    INDEX idx_last_access (last_access)

) ENGINE=InnoDB
  DEFAULT CHARSET=utf8mb4
  COLLATE=utf8mb4_unicode_ci
  COMMENT='PHP_Sessions — replace {prefix} with your chosen session prefix';
