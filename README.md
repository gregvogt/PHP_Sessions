# PHP_Sessions

A drop-in replacement for PHP's built-in session manager with optional encryption, compression, dual-backend storage, and CSRF protection — all in a single file with zero Composer dependencies.

---

## Features

- **Dual storage** — MySQL/MariaDB (PDO) or filesystem, with automatic fallback and optional redundancy (write to both simultaneously)
- **Encryption** — AES-256-GCM via OpenSSL or XSalsa20-Poly1305 via libsodium (preferred when available); keys derived per-session via HKDF-SHA256
- **Compression** — gzip at level 9, skipped when it would increase size
- **CSRF protection** — HMAC-SHA512 token bound to each session, validated on every access
- **Session fixation prevention** — `regenerate_id()` mints a fresh ID while preserving payload
- **Garbage collection** — probabilistic, configurable lifetime/probability/divisor
- **PSR-12 compliant** — `declare(strict_types=1)`, typed properties and return types throughout

## Requirements

- PHP 8.3+
- `ext-json`, `ext-hash` (bundled with PHP)
- **Encryption (optional):** `ext-openssl` or `ext-sodium`
- **Compression (optional):** `ext-zlib`
- **Database storage (optional):** PDO + `ext-pdo_mysql`
- Environment variable `APP_SECRET` — required; must be at least 32 characters

## Installation

Copy `PHP_Sessions.php` into your project and include it:

```php
require_once 'PHP_Sessions.php';
```

No Composer, no autoloader, no further setup.

## Quick Start

```php
putenv('APP_SECRET=your-secret-at-least-32-chars-long!!');

$session = new \Redux\PHP_Sessions();

// Read session data (available via $_SESSION after construction)
$user_id = $_SESSION['user_id'] ?? null;

// Write session data — just assign to $_SESSION; it's flushed on destruct
$_SESSION['user_id'] = 42;
```

PHP_Sessions takes over automatically on construction: it disables PHP's built-in session manager, issues or resumes a session cookie pair, and populates `$_SESSION`. Data is written back when the object goes out of scope or the script ends.

## Configuration

Pass an options array to the constructor, or set environment variables.

```php
$session = new \Redux\PHP_Sessions('MyApp', [
    'encrypt'           => true,
    'compress'          => true,
    'redundancy'        => true,
    'fs_location'       => '/var/lib/myapp/sessions',
    'cookie_expire_day' => 14,
    'cookie_secure'     => true,
    'cookie_samesite'   => 'Strict',
    'cookie_path'       => '/',
    'cookie_domain'     => '',
    'mysql_credentials' => [
        'host'     => '127.0.0.1',   // non-standard port: '127.0.0.1;port=3306'
        'db_name'  => 'myapp',
        'username' => 'session_user',
        'password' => 'secret',
    ],
    'gc_options' => [
        'PROBABILITY'  => 1,     // run GC on PROBABILITY/DIVISOR of requests
        'DIVISOR'      => 100,
        'MAX_LIFETIME' => 1440,  // seconds; 1440 s = 24 min (PHP default)
    ],
    'debug' => 0,   // 0=CRIT 1=WARN 2=INFO 3=DBUG  (or false to silence)
]);
```

### Environment Variables

All options can be supplied via environment instead of the array. The array takes precedence.

| Variable                  | Type    | Default           | Description                         |
|---------------------------|---------|-------------------|-------------------------------------|
| `APP_SECRET`              | string  | —                 | HMAC/HKDF secret (≥ 32 chars, **required**) |
| `SESSIONS_ENCRYPT`        | bool    | `false`           | Enable encryption                   |
| `SESSIONS_COMPRESS`       | bool    | `false`           | Enable gzip compression             |
| `SESSIONS_REDUNDANCY`     | bool    | `false`           | Write to both DB and filesystem     |
| `SESSIONS_FS_LOCATION`    | string  | `sys_get_temp_dir()` | Filesystem session directory     |
| `SESSIONS_COOKIE_EXPIRE_DAY` | int  | `30`              | Cookie lifetime in days (1–3650)    |
| `SESSIONS_DEBUG`          | int     | `false`           | Debug verbosity level               |
| `MYSQL_HOSTNAME`          | string  | —                 | Database host                       |
| `MYSQL_DB_NAME`           | string  | —                 | Database name                       |
| `MYSQL_USERNAME`          | string  | —                 | Database user                       |
| `MYSQL_USER_PASSWORD`     | string  | —                 | Database password                   |

### Storage Backends

| Condition | Storage used |
|-----------|-------------|
| `mysql_credentials` provided and connection succeeds | Database (primary) |
| DB unavailable or not configured | Filesystem (fallback) |
| `redundancy = true` | Both DB and filesystem |

The database table is created automatically on first use.

### Encryption

When `encrypt = true`, PHP_Sessions:

1. Prefers libsodium (`sodium_crypto_secretbox`) if the extension is loaded
2. Falls back to OpenSSL AES-256-GCM
3. Derives a unique key per session via HKDF-SHA256 using `APP_SECRET` and a random 32-byte salt stored alongside the ciphertext
4. Stores nonce, key salt, and (for OpenSSL) the GCM auth tag — the raw key never leaves the server

### Debug Levels

| Constant    | Value | Output |
|-------------|-------|--------|
| `LOG_CRIT`  | 0     | Fatal errors (always shown, throws exception) |
| `LOG_WARN`  | 1     | Recoverable errors and fallbacks |
| `LOG_INFO`  | 2     | Informational messages |
| `LOG_DBUG`  | 3     | Full trace including variable dumps (HTML output) |

## Public API

| Method | Description |
|--------|-------------|
| `__construct(string $prefix, ?array $options)` | Initialize; opens or creates a session |
| `destroy(): bool` | Delete the session and expire cookies |
| `regenerate_id(): string\|false` | Rotate session ID (call after login/privilege change) |
| `validate_session(string $id, string $csrf): array\|false` | Check if a session exists in DB/FS |
| `storage_interface(int $method, ...)` | Low-level storage operations (PUT/GET/UPD/REM) |
| `decrypt(string $data, ...)` | Decrypt a session payload (public for recovery tooling) |

## `$_SESSION['SESSION_INFO']`

After construction, PHP_Sessions injects a reserved `SESSION_INFO` key into `$_SESSION`. Do not overwrite or delete it — the library reads it on every write and `regenerate_id()` call.

| Field | Type | Description |
|-------|------|-------------|
| `ID` | string | Active session ID (48 hex chars) |
| `CSRF` | string | CSRF token for this session |
| `CHECKSUM` | string | SHA-256 of the stored payload (change-detection) |
| `ACCESS_COUNT` | int | How many times this session has been opened |
| `LAST_ACCESS` | string\|null | Timestamp of the most recent open |
| `LAST_MODIFIED` | string\|null | Timestamp of the most recent write |
| `STORAGE` | string | `"DATABASE"`, `"FILESYSTEM"`, or `"NONE"` |
| `MAC_TAG` | string | AES-GCM auth tag; empty when Sodium is used |

## License

PHP_Sessions is free software licensed under the **GNU General Public License v3.0 or later**. See [LICENSE](LICENSE) for the full text.

Copyright (C) 2023, 2024 Greg Vogt
