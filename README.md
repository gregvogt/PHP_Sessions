# PHP_Sessions

Drop-in replacement for PHP's built-in session manager. Optional encryption, compression, dual-backend storage, and CSRF protection. Single file, no production Composer package dependencies.

---

## Features

- **Dual storage:** MySQL/MariaDB (PDO) or filesystem, with automatic fallback and optional redundancy (write to both simultaneously)
- **Encryption:** AES-256-GCM via OpenSSL or XSalsa20-Poly1305 via libsodium (preferred when available); keys derived per-session via HKDF-SHA256
- **Compression:** gzip at level 9, skipped when it would increase size
- **CSRF protection:** HMAC-SHA512 token bound to each session, validated on every access
- **Session fixation prevention:** `regenerate_id()` mints a fresh ID while preserving payload
- **Garbage collection:** probabilistic, configurable lifetime/probability/divisor
- **UUIDv7 primary key:** DB rows use a time-ordered RFC 9562 UUID generated in PHP, giving InnoDB B-tree insert locality without a central sequence coordinator
- **PSR-12 compliant:** `declare(strict_types=1)`, typed properties and return types throughout

## Requirements

- PHP 8.3+
- **Always required** (declare in `composer.json` or verify your build):

  | Extension | Used for |
  |-----------|----------|
  | `ext-json` | Session payload serialization (`json_encode` / `json_decode`) |
  | `ext-hash` | Checksums, HMAC-SHA512 CSRF tokens, HKDF key derivation |
  | `ext-ctype` | Session ID / CSRF cookie format validation (`ctype_xdigit`) |

- **Optional (enables specific features):**

  | Extension | Feature |
  |-----------|---------|
  | `ext-sodium` | Preferred encryption backend (XSalsa20-Poly1305) |
  | `ext-openssl` | Fallback encryption backend (AES-256-GCM); required if `ext-sodium` is absent and `encrypt=true` |
  | `ext-zlib` | gzip compression (`compress=true`) |
  | `ext-pdo` | PDO base class; required for any database storage |
  | `ext-pdo_mysql` | MySQL/MariaDB driver; required alongside `ext-pdo` for database storage |
  | `ext-posix` | Diagnostic messages when filesystem is unwritable (Unix/macOS only) |

- Environment variable `APP_SECRET`: required, at least 32 characters

## Installation

Copy `PHP_Sessions.php` into your project and include it:

```php
require_once 'PHP_Sessions.php';
```

No Composer packages are required at runtime. If you use Composer for your project, add the PHP extensions you need to your own `composer.json` `require` block (e.g. `"ext-sodium": "*"`).

## Quick Start

```php
putenv('APP_SECRET=your-secret-at-least-32-chars-long!!');

$session = new \Redux\PHP_Sessions();

// Read session data (available via $_SESSION after construction)
$user_id = $_SESSION['user_id'] ?? null;

// Write session data: just assign to $_SESSION; it's flushed on destruct
$_SESSION['user_id'] = 42;
```

PHP_Sessions takes over automatically on construction: it disables PHP's built-in session manager, issues or resumes a session cookie pair, and populates `$_SESSION`. Data is written back when the object goes out of scope or the script ends.

An end-to-end runnable example covering all features is in **`example.php`** at the project root. Run it with:

```bash
php example.php
```

or use PhpStorm's **Run 'example.php'** action (right-click the file).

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

| Variable                     | Type   | Default              | Description                                  |
|------------------------------|--------|----------------------|----------------------------------------------|
| `APP_SECRET`                 | string | (none)               | HMAC/HKDF secret (≥ 32 chars, **required**)  |
| `SESSIONS_ENCRYPT`           | bool   | `false`              | Enable encryption                            |
| `SESSIONS_COMPRESS`          | bool   | `false`              | Enable gzip compression                      |
| `SESSIONS_REDUNDANCY`        | bool   | `false`              | Write to both DB and filesystem              |
| `SESSIONS_FS_LOCATION`       | string | `sys_get_temp_dir()` | Filesystem session directory                 |
| `SESSIONS_COOKIE_EXPIRE_DAY` | int    | `30`                 | Cookie lifetime in days (1–3650)             |
| `SESSIONS_DEBUG`             | int    | `false`              | Debug verbosity level                        |
| `MYSQL_HOSTNAME`             | string | (none)               | Database host                                |
| `MYSQL_DB_NAME`              | string | (none)               | Database name                                |
| `MYSQL_USERNAME`             | string | (none)               | Database user                                |
| `MYSQL_USER_PASSWORD`        | string | (none)               | Database password                            |

### Storage Backends

| Condition | Storage used |
|-----------|-------------|
| `mysql_credentials` provided and connection succeeds | Database (primary) |
| DB unavailable or not configured | Filesystem (fallback) |
| `redundancy = true` | Both DB and filesystem |

The database table is created automatically on first use.

#### Database Schema

The session table uses a **UUIDv7 primary key** (`CHAR(36)`) generated by `generate_uuid_v7()` in PHP. No `AUTO_INCREMENT`, no central sequence coordinator. UUIDv7 encodes a 48-bit millisecond timestamp in the most-significant bits so rows sort chronologically, keeping InnoDB B-tree inserts on adjacent pages rather than scattering writes across the index.

The session token stored in the cookie (`bin2hex(random_bytes(24))`, 48 hex chars) is a separate, fully-random value and is never embedded in the UUID.

See `schema.sql` for the canonical column definitions and the additional indexes (`uq_session_id`, `idx_session_id_csrf`, `idx_last_access`) that the runtime auto-creation omits.

### Encryption

When `encrypt = true`, PHP_Sessions:

1. Prefers libsodium (`sodium_crypto_secretbox`) if the extension is loaded
2. Falls back to OpenSSL AES-256-GCM
3. Derives a unique key per session via HKDF-SHA256 using `APP_SECRET` and a random 32-byte salt stored alongside the ciphertext
4. Stores nonce, key salt, and (for OpenSSL) the GCM auth tag. The raw key never leaves the server.

### Debug Levels

| Constant   | Value | Output |
|------------|-------|--------|
| `LOG_CRIT` | 0     | Fatal errors (always shown, throws exception) |
| `LOG_WARN` | 1     | Recoverable errors and fallbacks |
| `LOG_INFO` | 2     | Informational messages |
| `LOG_DBUG` | 3     | Full trace including variable dumps (HTML output) |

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

After construction, PHP_Sessions injects a reserved `SESSION_INFO` key into `$_SESSION`. Do not overwrite or delete it. The library reads it on every write and `regenerate_id()` call.

| Field | Type | Description |
|-------|------|-------------|
| `ID` | string | Active session token (48 hex chars) |
| `CSRF` | string | CSRF token for this session |
| `CHECKSUM` | string | SHA-256 of the stored payload (change-detection) |
| `ACCESS_COUNT` | int | How many times this session has been opened |
| `LAST_ACCESS` | string\|null | Timestamp of the most recent open |
| `LAST_MODIFIED` | string\|null | Timestamp of the most recent write |
| `STORAGE` | string | `"DATABASE"`, `"FILESYSTEM"`, or `"NONE"` |
| `MAC_TAG` | string | AES-GCM auth tag; empty when Sodium is used |

## On AI-Assisted Development

AI tools were used during the development of this project. Every line produced was read, understood, and verified before commit. That process is not optional.

LLM output is a starting point. It is not a reviewed answer, and it is not a secure one by default. Treat it the same way you would treat code from an unfamiliar contributor: read it, test it, understand what it does before trusting it.

## License

PHP_Sessions is free software licensed under the **GNU General Public License v3.0 or later**. See [LICENSE](LICENSE) for the full text.

Copyright (C) 2023–2026 Greg Vogt
