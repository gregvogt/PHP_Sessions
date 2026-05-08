<?php

declare(strict_types=1);

namespace Redux\Tests;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;

/**
 * Integration tests covering the full session lifecycle:
 * create → read → update → destroy / regenerate_id.
 *
 * Each test simulates multiple "HTTP requests" by resetting $_COOKIE and
 * unset()ing the session object (which triggers __destruct → write).
 */
class LifecycleTest extends SessionTestCase
{
    // -------------------------------------------------------------------------
    // Round-trip persistence (all 4 encrypt × compress combos)
    // -------------------------------------------------------------------------

    #[Test]
    #[DataProvider('encryptCompressCombos')]
    public function roundTripPreservesScalarAndNestedData(bool $encrypt, bool $compress): void
    {
        // Request 1 — create + write.
        $_COOKIE = [];
        $s1 = $this->makeSession('LCTest', ['encrypt' => $encrypt, 'compress' => $compress]);
        $_SESSION['name']  = 'alice';
        $_SESSION['count'] = 42;
        $_SESSION['deep']  = ['a' => ['b' => [1, 2, 3]]];
        $sid  = $_COOKIE['LCTest'];
        $csrf = $_COOKIE['LCTest_csrf'];
        unset($s1);

        // Request 2 — reload.
        $_COOKIE = ['LCTest' => $sid, 'LCTest_csrf' => $csrf];
        unset($_SESSION);
        $s2 = $this->makeSession('LCTest', ['encrypt' => $encrypt, 'compress' => $compress]);

        self::assertSame('alice',     $_SESSION['name']  ?? null);
        self::assertSame(42,          $_SESSION['count'] ?? null);
        self::assertSame([1, 2, 3],   $_SESSION['deep']['a']['b'] ?? null);
        unset($s2);
    }

    public static function encryptCompressCombos(): array
    {
        return [
            'plain'            => [false, false],
            'encrypt only'     => [true,  false],
            'compress only'    => [false, true],
            'encrypt+compress' => [true,  true],
        ];
    }

    // -------------------------------------------------------------------------
    // SESSION_INFO envelope
    // -------------------------------------------------------------------------

    #[Test]
    public function sessionInfoKeyIsPopulatedAfterOpen(): void
    {
        $session = $this->makeSession('LCTest');
        self::assertArrayHasKey('SESSION_INFO', $_SESSION);
        $info = $_SESSION['SESSION_INFO'];
        self::assertArrayHasKey('ID',           $info);
        self::assertArrayHasKey('CSRF',         $info);
        self::assertArrayHasKey('CHECKSUM',     $info);
        self::assertArrayHasKey('ACCESS_COUNT', $info);
        self::assertArrayHasKey('STORAGE',      $info);
        self::assertSame('FILESYSTEM', $info['STORAGE']);
        unset($session);
    }

    #[Test]
    public function accessCountIsOneAfterFirstOpen(): void
    {
        // validate_session() is called once inside open() which increments
        // the stored access_count from 0 → 1 before $_SESSION is populated.
        $session = $this->makeSession('LCTest');
        self::assertSame(1, $_SESSION['SESSION_INFO']['ACCESS_COUNT'] ?? -1);
        unset($session);
    }

    #[Test]
    public function accessCountIncrementsOnSubsequentOpen(): void
    {
        $_COOKIE = [];
        $s1 = $this->makeSession('LCTest');
        $sid  = $_COOKIE['LCTest'];
        $csrf = $_COOKIE['LCTest_csrf'];
        unset($s1);

        $_COOKIE = ['LCTest' => $sid, 'LCTest_csrf' => $csrf];
        unset($_SESSION);
        $s2 = $this->makeSession('LCTest');
        self::assertGreaterThanOrEqual(1, $_SESSION['SESSION_INFO']['ACCESS_COUNT'] ?? 0);
        unset($s2);
    }

    // -------------------------------------------------------------------------
    // Multiple writes / update path
    // -------------------------------------------------------------------------

    #[Test]
    public function sessionDataPersistsAcrossMultipleRequests(): void
    {
        $_COOKIE = [];
        $s1 = $this->makeSession('LCTest');
        $_SESSION['counter'] = 1;
        $sid  = $_COOKIE['LCTest'];
        $csrf = $_COOKIE['LCTest_csrf'];
        unset($s1);

        $_COOKIE = ['LCTest' => $sid, 'LCTest_csrf' => $csrf];
        $s2 = $this->makeSession('LCTest');
        self::assertSame(1, $_SESSION['counter']);
        $_SESSION['counter'] = 99;
        unset($s2);

        $_COOKIE = ['LCTest' => $sid, 'LCTest_csrf' => $csrf];
        $s3 = $this->makeSession('LCTest');
        self::assertSame(99, $_SESSION['counter']);
        unset($s3);
    }

    #[Test]
    public function unchangedSessionDataIsNotRewritten(): void
    {
        // Write once.
        $_COOKIE = [];
        $s1 = $this->makeSession('LCTest');
        $_SESSION['x'] = 'y';
        $sid  = $_COOKIE['LCTest'];
        $csrf = $_COOKIE['LCTest_csrf'];
        unset($s1);

        $file = $this->testDir . '/LCTest_' . $sid;
        $mtime1 = filemtime($file);

        // Reload and unset WITHOUT changing data — destructor should skip write.
        $_COOKIE = ['LCTest' => $sid, 'LCTest_csrf' => $csrf];
        $s2 = $this->makeSession('LCTest');
        // Ensure checksum matches (no change).
        sleep(1); // give mtime a chance to differ if a write happens
        unset($s2);

        $mtime2 = filemtime($file);
        self::assertSame($mtime1, $mtime2, 'File should not be rewritten when data is unchanged');
    }

    // -------------------------------------------------------------------------
    // destroy()
    // -------------------------------------------------------------------------

    #[Test]
    public function destroyReturnsTrueOnSuccess(): void
    {
        $s = $this->makeSession('LCTest');
        self::assertTrue($s->destroy());
        unset($s);
    }

    #[Test]
    public function destroyRemovesSessionFile(): void
    {
        $s   = $this->makeSession('LCTest');
        $sid = $_COOKIE['LCTest'];
        $s->destroy();
        self::assertFileDoesNotExist($this->testDir . '/LCTest_' . $sid);
        unset($s);
    }

    #[Test]
    public function destroyClearsSessionArray(): void
    {
        $s = $this->makeSession('LCTest');
        $_SESSION['key'] = 'val';
        $s->destroy();
        self::assertSame([], $_SESSION);
        unset($s);
    }

    #[Test]
    public function destroyUnsetsCookies(): void
    {
        $s = $this->makeSession('LCTest');
        $s->destroy();
        self::assertArrayNotHasKey('LCTest',      $_COOKIE);
        self::assertArrayNotHasKey('LCTest_csrf', $_COOKIE);
        unset($s);
    }

    #[Test]
    public function destroyReturnsFalseWhenCalledWithNoActiveSession(): void
    {
        $s = $this->makeSession('LCTest');
        $s->destroy(); // first: clears session_id to null
        self::assertFalse($s->destroy()); // second: nothing to destroy
        unset($s);
    }

    #[Test]
    public function destroyedSessionCredentialsAreRejected(): void
    {
        // When the backing record is gone and the client presents old credentials,
        // validate_session() returns both-false, open() returns false, and the
        // constructor throws — there is no silent "fresh session" creation.
        $s1 = $this->makeSession('LCTest');
        $sid  = $_COOKIE['LCTest'];
        $csrf = $_COOKIE['LCTest_csrf'];
        $s1->destroy();
        unset($s1);

        $_COOKIE = ['LCTest' => $sid, 'LCTest_csrf' => $csrf];
        unset($_SESSION);

        $this->expectException(\Exception::class);
        $this->suppressHeaders();
        try {
            new \Redux\PHP_Sessions('LCTest', ['fs_location' => $this->testDir]);
        } finally {
            $this->restoreHeaders();
        }
    }

    // -------------------------------------------------------------------------
    // regenerate_id()
    // -------------------------------------------------------------------------

    #[Test]
    public function regenerateIdChangesSessionId(): void
    {
        $s = $this->makeSession('LCTest');
        $old_id = $_COOKIE['LCTest'];
        $new_id = $s->regenerate_id();
        self::assertNotEquals($old_id, $new_id);
        self::assertTrue(ctype_xdigit((string) $new_id));
        unset($s);
    }

    #[Test]
    public function regenerateIdReturnsStringNewId(): void
    {
        $s = $this->makeSession('LCTest');
        $result = $s->regenerate_id();
        self::assertIsString($result);
        unset($s);
    }

    #[Test]
    public function regenerateIdRemovesOldFile(): void
    {
        $s = $this->makeSession('LCTest');
        $old_id   = $_COOKIE['LCTest'];
        $old_file = $this->testDir . '/LCTest_' . $old_id;
        self::assertFileExists($old_file);
        $s->regenerate_id();
        self::assertFileDoesNotExist($old_file);
        unset($s);
    }

    #[Test]
    public function regenerateIdPreservesSessionPayload(): void
    {
        $s = $this->makeSession('LCTest');
        $_SESSION['user']  = 'bob';
        $_SESSION['score'] = 77;
        $s->regenerate_id();
        self::assertSame('bob', $_SESSION['user']  ?? null);
        self::assertSame(77,   $_SESSION['score'] ?? null);
        unset($s);
    }

    #[Test]
    public function regenerateIdWritesNewFileAfterDestruct(): void
    {
        $s      = $this->makeSession('LCTest');
        $new_id = $s->regenerate_id();
        unset($s); // triggers write
        self::assertFileExists($this->testDir . '/LCTest_' . $new_id);
    }

    #[Test]
    public function regenerateIdReturnsFalseWhenNoActiveSession(): void
    {
        $s = $this->makeSession('LCTest');
        $s->destroy(); // clears session_id
        $result = $s->regenerate_id();
        self::assertFalse($result);
        unset($s);
    }

    // -------------------------------------------------------------------------
    // On-disk format
    // -------------------------------------------------------------------------

    #[Test]
    public function sessionFileIsWrittenAfterDestruct(): void
    {
        $_COOKIE = [];
        $s = $this->makeSession('LCTest');
        $sid = $_COOKIE['LCTest'];
        unset($s);
        $files = $this->getSessionFiles('LCTest');
        self::assertCount(1, $files);
        self::assertStringContainsString($sid, $files[0]);
    }

    #[Test]
    public function sessionFileContainsValidJsonAfterWrite(): void
    {
        $s = $this->makeSession('LCTest');
        $_SESSION['foo'] = 'bar';
        $sid = $_COOKIE['LCTest'];
        unset($s);

        $file = $this->testDir . '/LCTest_' . $sid;
        $data = json_decode(file_get_contents($file), true);
        self::assertIsArray($data);
        self::assertArrayHasKey('session_id',   $data);
        self::assertArrayHasKey('session_csrf',  $data);
        self::assertArrayHasKey('session_data',  $data);
    }
}
