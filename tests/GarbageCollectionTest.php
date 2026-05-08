<?php

declare(strict_types=1);

namespace Redux\Tests;

use PHPUnit\Framework\Attributes\Test;

/**
 * Tests for the private gc() method, called via Reflection.
 *
 * Because __destruct() invokes gc() automatically, the tests below either:
 *  (a) call gc() directly via callPrivate(), or
 *  (b) rely on unset($session) to trigger __destruct → gc().
 *
 * Covers:
 *  - Expired session files are removed
 *  - Recent session files are preserved
 *  - Daily log files (.log suffix) are never removed
 *  - gc() returns 0 (int) when nothing is collected
 *  - gc() returns the correct count of collected files
 *  - gc() returns false when the probability check causes a miss
 *  - Non-session files with valid-looking names are not deleted if they are fresh
 */
class GarbageCollectionTest extends SessionTestCase
{
    // -------------------------------------------------------------------------
    // Helpers
    // -------------------------------------------------------------------------

    /** Write a fake session file and optionally backdate its mtime. */
    private function plantSessionFile(string $prefix, string $sid, int $age = 0): string
    {
        $file = $this->testDir . "/{$prefix}_{$sid}";
        file_put_contents($file, json_encode([
            'session_id'       => $sid,
            'session_csrf'     => bin2hex(random_bytes(64)),
            'session_data'     => json_encode([]),
            'session_checksum' => hash('sha256', json_encode([])),
            'access_count'     => 0,
        ]));
        if ($age > 0) {
            touch($file, time() - $age);
        }
        return $file;
    }

    /** Options that guarantee GC fires every time. */
    private function alwaysGcOptions(int $maxLifetime = 1): array
    {
        return [
            'gc_options' => [
                'PROBABILITY'  => 1,
                'DIVISOR'      => 1,
                'MAX_LIFETIME' => $maxLifetime,
            ],
        ];
    }

    // -------------------------------------------------------------------------
    // Removal of expired sessions
    // -------------------------------------------------------------------------

    #[Test]
    public function gcRemovesExpiredSessionFile(): void
    {
        $prefix  = 'GCTest';
        $old_sid = bin2hex(random_bytes(24));
        $oldFile = $this->plantSessionFile($prefix, $old_sid, age: 60); // 60 s old

        $_COOKIE = [];
        $session = $this->makeSession($prefix, $this->alwaysGcOptions(maxLifetime: 1));
        unset($session); // __destruct → gc()

        self::assertFileDoesNotExist($oldFile, 'Expired session file must be removed by GC');
    }

    #[Test]
    public function gcRemovesMultipleExpiredFiles(): void
    {
        $prefix = 'GCTest';
        $files  = [];
        for ($i = 0; $i < 3; $i++) {
            $files[] = $this->plantSessionFile($prefix, bin2hex(random_bytes(24)), age: 120);
        }

        $_COOKIE = [];
        $session = $this->makeSession($prefix, $this->alwaysGcOptions(maxLifetime: 1));
        unset($session);

        foreach ($files as $file) {
            self::assertFileDoesNotExist($file, 'All expired files should be removed');
        }
    }

    // -------------------------------------------------------------------------
    // Preservation of recent sessions
    // -------------------------------------------------------------------------

    #[Test]
    public function gcPreservesRecentSessionFile(): void
    {
        $prefix  = 'GCTest';
        $new_sid = bin2hex(random_bytes(24));
        $newFile = $this->plantSessionFile($prefix, $new_sid, age: 0); // fresh

        $_COOKIE = [];
        $session = $this->makeSession($prefix, $this->alwaysGcOptions(maxLifetime: 86400));
        unset($session);

        self::assertFileExists($newFile, 'A recent session file must not be removed by GC');
        @unlink($newFile); // manual cleanup (not in standard test dir listing)
    }

    // -------------------------------------------------------------------------
    // Log-file exclusion
    // -------------------------------------------------------------------------

    #[Test]
    public function gcDoesNotRemoveLogFiles(): void
    {
        $prefix  = 'GCTest';
        $today   = date('Y-m-d');
        $logFile = $this->testDir . "/{$prefix}_{$today}.log";

        file_put_contents($logFile, "[test log entry]\n");
        touch($logFile, time() - 99999); // very old, but should never match session pattern

        $_COOKIE = [];
        $session = $this->makeSession($prefix, $this->alwaysGcOptions(maxLifetime: 1));
        unset($session);

        self::assertFileExists($logFile, 'Log files must never be deleted by GC');
        @unlink($logFile);
    }

    // -------------------------------------------------------------------------
    // Return values
    // -------------------------------------------------------------------------

    #[Test]
    public function gcReturnsZeroWhenNothingCollected(): void
    {
        $_COOKIE = [];
        $session = $this->makeSession('GCTest', $this->alwaysGcOptions(maxLifetime: 86400));

        // No expired files exist — should collect 0.
        $collected = $this->callPrivate($session, 'gc');
        self::assertSame(0, $collected);
        unset($session);
    }

    #[Test]
    public function gcReturnsCountOfCollectedFiles(): void
    {
        $prefix = 'GCTest';
        for ($i = 0; $i < 2; $i++) {
            $this->plantSessionFile($prefix, bin2hex(random_bytes(24)), age: 300);
        }

        $_COOKIE = [];
        $session   = $this->makeSession($prefix, $this->alwaysGcOptions(maxLifetime: 1));
        $collected = $this->callPrivate($session, 'gc');

        // At minimum the 2 planted files should have been collected.
        self::assertGreaterThanOrEqual(2, $collected);
        unset($session);
    }

    #[Test]
    public function gcReturnsFalseOnProbabilityMiss(): void
    {
        $session = $this->makeSession('GCTest', [
            'gc_options' => [
                'PROBABILITY'  => 0, // never fires
                'DIVISOR'      => 1,
                'MAX_LIFETIME' => 1,
            ],
        ]);

        $result = $this->callPrivate($session, 'gc');
        self::assertFalse($result);
        unset($session);
    }

    // -------------------------------------------------------------------------
    // Filename-pattern safety
    // -------------------------------------------------------------------------

    #[Test]
    public function gcIgnoresFilesWithNonHexSuffix(): void
    {
        // Files like {prefix}_config.php must not be touched.
        $prefix   = 'GCTest';
        $safeFile = $this->testDir . "/{$prefix}_config.php";
        file_put_contents($safeFile, '<?php // config');
        touch($safeFile, time() - 99999);

        $_COOKIE = [];
        $session = $this->makeSession($prefix, $this->alwaysGcOptions(maxLifetime: 1));
        unset($session);

        self::assertFileExists($safeFile, 'Non-hex-suffix files must never be deleted by GC');
        @unlink($safeFile);
    }
}
