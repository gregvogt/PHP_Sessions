<?php

declare(strict_types=1);

namespace Redux\Tests;

use PHPUnit\Framework\TestCase;
use ReflectionClass;
use Redux\PHP_Sessions;

/**
 * Abstract base class for all PHP_Sessions test cases.
 *
 * Provides:
 *  - Per-test isolated temp directory (created in setUp, wiped in tearDown)
 *  - Superglobal reset between tests
 *  - makeSession() factory that suppresses header/cookie warnings
 *  - Reflection helpers for private properties and methods
 *  - File helpers (list session files, tamper a file)
 */
abstract class SessionTestCase extends TestCase
{
    /** Unique temp dir created fresh for each test. */
    protected string $testDir;

    /** APP_SECRET used throughout; satisfies the ≥32-char minimum. */
    protected string $appSecret = 'test_secret_32chars_minimum_len_ok';

    // -------------------------------------------------------------------------
    // PHPUnit lifecycle
    // -------------------------------------------------------------------------

    protected function setUp(): void
    {
        parent::setUp();

        $this->testDir = sys_get_temp_dir() . '/phpsess_test_' . bin2hex(random_bytes(8));
        mkdir($this->testDir, 0775, true);

        // Clean slate for every test.
        $_COOKIE  = [];
        $_SESSION = [];
        unset($_SERVER['HTTPS']);

        putenv("APP_SECRET={$this->appSecret}");
    }

    protected function tearDown(): void
    {
        parent::tearDown();

        // Wipe all test session/log files.
        foreach (glob($this->testDir . '/*') ?: [] as $file) {
            @unlink($file);
        }
        @rmdir($this->testDir);

        // Restore env so leaked putenv() calls don't bleed across tests.
        putenv('APP_SECRET');
        putenv('SESSIONS_ENCRYPT');
        putenv('SESSIONS_COMPRESS');
        putenv('SESSIONS_REDUNDANCY');
        putenv('SESSIONS_DEBUG');
        putenv('SESSIONS_FS_LOCATION');
        putenv('SESSIONS_COOKIE_EXPIRE_DAY');
    }

    // -------------------------------------------------------------------------
    // Factory
    // -------------------------------------------------------------------------

    /**
     * Instantiate PHP_Sessions with output buffering + header-error suppression.
     *
     * Any exception thrown by the constructor propagates unchanged so tests can
     * still use expectException() — just don't call makeSession() in those tests;
     * build the object inline instead.
     */
    protected function makeSession(string $prefix = 'PHPTest', array $options = []): PHP_Sessions
    {
        $options = array_merge(['fs_location' => $this->testDir], $options);

        set_error_handler(static function (int $errno, string $errstr): bool {
            return str_contains($errstr, 'Cannot modify header information')
                || str_contains($errstr, 'headers already sent');
        });

        $level_before = ob_get_level();
        ob_start();
        try {
            return new PHP_Sessions($prefix, $options);
        } finally {
            // Drain every buffer opened during construction (e.g. debug=LOG_DBUG
            // causes the constructor itself to call ob_start()) so no orphaned
            // buffers are left open after makeSession() returns.
            while (ob_get_level() > $level_before) {
                ob_end_clean();
            }
            restore_error_handler();
        }
    }

    // -------------------------------------------------------------------------
    // Reflection helpers
    // -------------------------------------------------------------------------

    /** Read any private/protected property. */
    protected function getPrivate(object $obj, string $property): mixed
    {
        // setAccessible() is a no-op since PHP 8.1 and deprecated in PHP 8.5.
        return (new ReflectionClass($obj))->getProperty($property)->getValue($obj);
    }

    /** Write any private/protected property. */
    protected function setPrivate(object $obj, string $property, mixed $value): void
    {
        (new ReflectionClass($obj))->getProperty($property)->setValue($obj, $value);
    }

    /** Invoke any private/protected method. */
    protected function callPrivate(object $obj, string $method, array $args = []): mixed
    {
        return (new ReflectionClass($obj))->getMethod($method)->invokeArgs($obj, $args);
    }

    // -------------------------------------------------------------------------
    // File helpers
    // -------------------------------------------------------------------------

    /**
     * Return all session files (hex-suffix only, no .log files) for $prefix.
     */
    protected function getSessionFiles(string $prefix): array
    {
        $pattern = '/^' . preg_quote($prefix, '/') . '_[A-Fa-f0-9]+$/';
        $files   = [];
        foreach (scandir($this->testDir) ?: [] as $entry) {
            if (preg_match($pattern, $entry)) {
                $files[] = $this->testDir . DIRECTORY_SEPARATOR . $entry;
            }
        }
        return $files;
    }

    /**
     * Flip one byte at $offset in a file to simulate on-disk tampering.
     */
    protected function tamperFile(string $path, int $offset = 10): void
    {
        $content = file_get_contents($path);
        if (strlen($content) > $offset) {
            $content[$offset] = ($content[$offset] === 'a') ? 'b' : 'a';
            file_put_contents($path, $content);
        }
    }

    // -------------------------------------------------------------------------
    // Shared helper: suppress headers/cookies for inline object construction
    // -------------------------------------------------------------------------

    /** Call this around any `new PHP_Sessions(...)` that is expected to throw. */
    protected function suppressHeaders(): void
    {
        set_error_handler(static function (int $errno, string $errstr): bool {
            return str_contains($errstr, 'Cannot modify header information')
                || str_contains($errstr, 'headers already sent');
        });
        ob_start();
    }

    /** Pair with suppressHeaders() in a finally block. */
    protected function restoreHeaders(): void
    {
        if (ob_get_level() > 0) {
            ob_end_clean();
        }
        restore_error_handler();
    }
}
