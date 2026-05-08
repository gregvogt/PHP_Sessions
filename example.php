<?php

/**
 * PHP_Sessions — runnable example
 *
 * Run from PhpStorm:  right-click → Run 'example.php'
 * Run from terminal:  php example.php
 *
 * No web server, database, or .env file required.
 * APP_SECRET is set inline below so the script is self-contained.
 */

declare(strict_types=1);

require_once __DIR__ . '/PHP_Sessions.php';

use Redux\PHP_Sessions;

// ─────────────────────────────────────────────────────────────────────────────
// Bootstrap
// ─────────────────────────────────────────────────────────────────────────────

// APP_SECRET must be ≥ 32 chars. Set it before constructing any session.
putenv('APP_SECRET=example_app_secret_32chars_min!!');

// Session files land here; wiped at the end of the script.
$tmpDir = sys_get_temp_dir() . '/php_sessions_example_' . bin2hex(random_bytes(4));
mkdir($tmpDir, 0775, true);

/**
 * Suppress "headers already sent" warnings that fire in CLI (no HTTP layer).
 * The session data is still read/written correctly — only the cookie/header
 * side-effects are no-ops.  Also drains any output buffers the constructor
 * opens when debug = LOG_DBUG.
 */
function suppress_headers(callable $fn): mixed
{
    set_error_handler(static function (int $errno, string $msg): bool {
        return str_contains($msg, 'Cannot modify header information')
            || str_contains($msg, 'headers already sent');
    });
    $lvl = ob_get_level();
    ob_start();
    try {
        return $fn();
    } finally {
        while (ob_get_level() > $lvl) ob_end_clean();
        restore_error_handler();
    }
}

function make_session(string $prefix, array $opts = []): PHP_Sessions
{
    global $tmpDir;
    return suppress_headers(fn() => new PHP_Sessions(
        $prefix,
        array_merge(['fs_location' => $tmpDir], $opts)
    ));
}

function hr(string $title = ''): void
{
    echo "\n" . str_repeat('─', 60) . "\n";
    if ($title !== '') echo "  $title\n" . str_repeat('─', 60) . "\n";
}

function dump_session(string $label): void
{
    $data = $_SESSION;
    unset($data['SESSION_INFO']);   // internal metadata — hide in examples
    echo "  [$label] \$_SESSION = " . json_encode($data, JSON_PRETTY_PRINT) . "\n";
}

// ─────────────────────────────────────────────────────────────────────────────
// 1. Filesystem session — write then re-open
//
// create() populates $_COOKIE directly, so opening a second instance with
// the same prefix will resume the existing session automatically.
// ─────────────────────────────────────────────────────────────────────────────
hr('1. Filesystem session — write then re-open');

$_COOKIE  = [];
$_SESSION = [];

$sess    = make_session('ExFS');
$sess_id = $_SESSION['SESSION_INFO']['ID'] ?? '(unknown)';

$_SESSION['user']    = 'alice';
$_SESSION['counter'] = 1;
echo "  Session ID: $sess_id\n";
dump_session('after write');
unset($sess);   // __destruct → write() persists $_SESSION to disk

// $_COOKIE['ExFS'] is still set from create() — second instance re-opens it.
$sess2 = make_session('ExFS');
dump_session('re-opened');
unset($sess2);

$_COOKIE = [];

// ─────────────────────────────────────────────────────────────────────────────
// 2. Encryption (libsodium preferred, falls back to OpenSSL AES-256-GCM)
// ─────────────────────────────────────────────────────────────────────────────
hr('2. Encrypted session');

$_COOKIE  = [];
$_SESSION = [];

$enc    = make_session('ExEnc', ['encrypt' => true]);
$enc_id = $_SESSION['SESSION_INFO']['ID'] ?? '(unknown)';

$_SESSION['secret'] = 'top-secret value';
echo "  Library: " . (function_exists('sodium_crypto_secretbox') ? 'libsodium' : 'OpenSSL AES-256-GCM') . "\n";
echo "  Session ID: $enc_id\n";
dump_session('written');
unset($enc);

$enc2 = make_session('ExEnc', ['encrypt' => true]);
dump_session('re-opened and decrypted');
unset($enc2);

$_COOKIE = [];

// ─────────────────────────────────────────────────────────────────────────────
// 3. Compression (gzip-9 applied before writing)
// ─────────────────────────────────────────────────────────────────────────────
hr('3. Compressed session');

$_COOKIE  = [];
$_SESSION = [];

$cmp = make_session('ExCmp', ['compress' => true]);

$_SESSION['blob'] = str_repeat('Hello World! ', 200);
echo "  Wrote blob of " . strlen($_SESSION['blob']) . " chars\n";
unset($cmp);

$cmp2 = make_session('ExCmp', ['compress' => true]);
echo "  Restored blob length: " . strlen($_SESSION['blob'] ?? '') . " chars\n";
unset($cmp2);

$_COOKIE = [];

// ─────────────────────────────────────────────────────────────────────────────
// 4. Encrypt + compress together
// ─────────────────────────────────────────────────────────────────────────────
hr('4. Encrypt + compress');

$_COOKIE  = [];
$_SESSION = [];

$both = make_session('ExBoth', ['encrypt' => true, 'compress' => true]);

$_SESSION['data'] = range(1, 100);
echo "  Stored array(1..100) — encrypted then compressed\n";
unset($both);

$both2    = make_session('ExBoth', ['encrypt' => true, 'compress' => true]);
$restored = $_SESSION['data'] ?? [];
echo "  Restored: first=" . ($restored[0] ?? '?')
    . "  last=" . ($restored[array_key_last($restored)] ?? '?')
    . "  count=" . count($restored) . "\n";
unset($both2);

$_COOKIE = [];

// ─────────────────────────────────────────────────────────────────────────────
// 5. destroy()
// ─────────────────────────────────────────────────────────────────────────────
hr('5. destroy()');

$_COOKIE  = [];
$_SESSION = [];

$kill    = make_session('ExKill');
$kill_id = $_SESSION['SESSION_INFO']['ID'] ?? '(unknown)';
echo "  Session created: $kill_id\n";

$ok = suppress_headers(fn() => $kill->destroy());
echo "  destroy() returned: " . ($ok ? 'true' : 'false') . "\n";
echo "  \$_SESSION after destroy: " . json_encode($_SESSION) . "\n";
unset($kill);

$_COOKIE = [];

// ─────────────────────────────────────────────────────────────────────────────
// 6. regenerate_id()  — used after login/privilege change (anti-fixation)
// ─────────────────────────────────────────────────────────────────────────────
hr('6. regenerate_id()');

$_COOKIE  = [];
$_SESSION = [];

$regen  = make_session('ExRegen');
$old_id = $_SESSION['SESSION_INFO']['ID'] ?? '(unknown)';

$_SESSION['role'] = 'admin';
echo "  Old session ID: $old_id\n";

$new_id = suppress_headers(fn() => $regen->regenerate_id());
echo "  New session ID: $new_id\n";
echo "  IDs differ:     " . ($old_id !== $new_id ? 'yes' : 'NO (bug!)') . "\n";
dump_session('payload preserved after regenerate');
unset($regen);

$_COOKIE = [];

// ─────────────────────────────────────────────────────────────────────────────
// 7. Redundancy mode — writes to both DB and filesystem simultaneously
//    (skipped if MariaDB is not reachable)
// ─────────────────────────────────────────────────────────────────────────────
hr('7. Redundancy mode (DB + FS)');

$db_credentials = [
    'host'     => '127.0.0.1',
    'db_name'  => 'ClaudeDB',
    'username' => 'root',
    'password' => 'Claude',
];

$probe = @fsockopen('127.0.0.1', 3306, $errno, $errstr, 1);
if ($probe !== false) {
    fclose($probe);

    $_COOKIE  = [];
    $_SESSION = [];

    $red    = make_session('ExRed', [
        'mysql_credentials' => $db_credentials,
        'redundancy'        => true,
    ]);
    $red_id = $_SESSION['SESSION_INFO']['ID']      ?? '(unknown)';
    $red_st = $_SESSION['SESSION_INFO']['STORAGE'] ?? '(unknown)';

    $_SESSION['origin'] = 'redundancy';
    echo "  Session ID: $red_id  storage=$red_st\n";
    dump_session('written');
    unset($red);

    $red2 = make_session('ExRed', [
        'mysql_credentials' => $db_credentials,
        'redundancy'        => true,
    ]);
    dump_session('re-opened');
    suppress_headers(fn() => $red2->destroy());
    unset($red2);
    $_COOKIE = [];
} else {
    echo "  MariaDB not reachable on 127.0.0.1:3306 — skipping.\n";
    echo "  Start with:\n";
    echo "    docker run -d --name ClaudeMariaDB \\\n";
    echo "      -e MARIADB_ROOT_PASSWORD=Claude -e MARIADB_DATABASE=ClaudeDB \\\n";
    echo "      -p 127.0.0.1:3306:3306 mariadb:latest\n";
}

// ─────────────────────────────────────────────────────────────────────────────
// Cleanup
// ─────────────────────────────────────────────────────────────────────────────
hr();
foreach (glob($tmpDir . '/*') ?: [] as $f) @unlink($f);
@rmdir($tmpDir);
echo "  Temp directory cleaned up.\n  Done.\n\n";