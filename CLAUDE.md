# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Commands

```bash
# Run the full test suite
vendor/bin/phpunit

# Run a single test file
vendor/bin/phpunit tests/DatabaseTest.php

# Run a single test method
vendor/bin/phpunit --filter testMethodName

# Run tests with verbose output
vendor/bin/phpunit --testdox

# Install dev dependencies (PHPUnit only)
composer install
```

`APP_SECRET` is injected automatically by `phpunit.xml.dist` — no `.env` file needed.

The `DatabaseTest` suite requires a MariaDB container reachable at `127.0.0.1:3306`. Start it with:

```bash
docker run -d --name ClaudeMariaDB \
  -e MARIADB_ROOT_PASSWORD=Claude \
  -e MARIADB_DATABASE=ClaudeDB \
  -p 127.0.0.1:3306:3306 \
  mariadb:latest
```

Credentials: host `127.0.0.1`, port `3306`, user `root`, password `Claude`, database `ClaudeDB`. On macOS, the Docker bridge network (172.17.x.x) is **not** routable from the host — always use port binding (`-p`), never the container IP.

If MariaDB is not reachable, `DatabaseTest` calls `markTestSkipped()` and the rest of the suite runs normally.

## Architecture

### Single-file library

The entire library is `PHP_Sessions.php` (~1,700 lines). No production Composer packages are required at runtime; the only `require` entries in `composer.json` are PHP extension declarations (`ext-json`, `ext-hash`, `ext-ctype`). Optional extensions (`ext-sodium`, `ext-openssl`, `ext-zlib`, `ext-pdo`, `ext-pdo_mysql`, `ext-posix`) are declared under `suggest`.

### Namespace and class

`Redux\PHP_Sessions` implements `Redux\PHP_Sessions_Interface`. The constructor takes a `$prefix` (table/file name prefix, default `"PHP_Sessions"`) and an `$options` array. Every option can also be supplied via environment variable; the array takes precedence.

`APP_SECRET` (≥ 32 chars) is **required** and must be set as an environment variable — there is no default.

### Dual-backend storage

Sessions can live in a database (MariaDB/MySQL via PDO) **or** the filesystem. The storage path is decided at construction time:

- DB is used when `mysql_credentials` are provided and the connection succeeds.
- FS is the unconditional fallback.
- `redundancy = true` writes to both simultaneously.

All storage operations route through `storage_interface(int $method, ...)`, which dispatches to `storage_interface_put/get/upd/rem()`. Table/file names are `{prefix}_{session_id}` (FS) or `{db_name}.{prefix}` (DB). The DB table is auto-created on first connect when SQLSTATE 42S02 is returned.

### Session lifecycle

1. **Constructor** → `open()` (resume if cookies present, else `create()`)
2. **`create()`** — generates a 48-char hex session ID (`bin2hex(random_bytes(24))`), an HMAC-SHA512 CSRF token, encrypts/compresses an empty payload, and calls `STORAGE_PUT`.
3. **`open()`** — reads cookies, calls `validate_session()` (DB + FS existence check), calls `STORAGE_GET`, decrypts/decompresses, JSON-decodes into `$_SESSION`. On DB read failure, falls back gracefully to a fresh FS session (no exception).
4. **`__destruct()`** — calls `gc()` (probabilistic), then `write()` (only if SHA-256 checksum of `$_SESSION` changed), then nulls the PDO connection.

### Cryptography

When `encrypt = true`:
- Prefers libsodium (`sodium_crypto_secretbox`); falls back to OpenSSL AES-256-GCM.
- Key is derived **per session** via HKDF-SHA256 from `APP_SECRET` + a random 32-byte salt (`key_salt`). The raw key never leaves the server.
- `nonce`, `key_salt`, and (for OpenSSL) `mac_tag` are stored in the session row/file alongside the ciphertext.
- Compression (`gzip -9`) is applied **before** encryption when both are enabled.

### Cookie pair

Every session issues exactly two cookies: `{prefix}` (session ID) and `{prefix}_csrf` (CSRF token). Both are `HttpOnly`, and `Secure`/`SameSite` are configurable (defaults: `SameSite=Lax`, `Secure` auto-detected from `$_SERVER['HTTPS']`).

### Test infrastructure

All test classes extend `Redux\Tests\SessionTestCase`, which provides:
- A unique per-test temp directory (`$this->testDir`) created in `setUp()` and wiped in `tearDown()`.
- `makeSession(string $prefix, array $options)` — factory that suppresses `headers already sent` warnings and drains any output buffers opened during construction.
- `suppressHeaders()` / `restoreHeaders()` — pair for tests that expect a constructor to throw.
- `getPrivate()`, `setPrivate()`, `callPrivate()` — reflection helpers for private/protected members.
- `getSessionFiles()`, `tamperFile()` — FS helpers.

`DatabaseTest` additionally has a `$this->db` PDO handle for direct SQL assertions and a unique `$this->dbPrefix` per test (`DBT_` + 8 hex chars). `tearDown()` drops the table via `DROP TABLE IF EXISTS`.

### Schema

`schema.sql` is the canonical DB schema reference. Placeholders `{db_name}` and `{prefix}` must be substituted before use. It adds three indexes that the runtime auto-CREATE omits: `UNIQUE uq_session_id`, composite `idx_session_id_csrf` (covering index for the hot validate/get path), and `idx_last_access` (GC range scan).

The primary key is a `CHAR(36)` UUIDv7 generated by `generate_uuid_v7()` — time-ordered for InnoDB B-tree insert locality, no `AUTO_INCREMENT`. The session token in the cookie (`bin2hex(random_bytes(24))`) is separate and never embedded in the UUID.

### Known dead code

`authority_sync()` and `recovery_sync()` (DB ↔ FS replication) are defined but never called. The `tick_logger` + `register_tick_function` block is a no-op stub.
