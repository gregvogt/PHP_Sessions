<?php

declare(strict_types=1);

namespace Redux\Tests;

use PHPUnit\Framework\Attributes\Test;
use Redux\PHP_Sessions;

/**
 * Tests for the public storage_interface() and validate_session() APIs.
 *
 * All tests run against the filesystem backend (no DB).
 *
 * Covers:
 *  - STORAGE_PUT creates the backing file
 *  - STORAGE_GET retrieves stored data
 *  - STORAGE_UPD updates session data across requests
 *  - STORAGE_REM removes the backing file
 *  - STORAGE_PUT on an already-existing session returns false
 *  - STORAGE_GET / STORAGE_UPD on a non-existent session return false
 *  - Unknown method constant returns false
 *  - validate_session() returns correct DB/FS flags
 *  - validate_session() increments access_count on each call
 */
class StorageTest extends SessionTestCase
{
    // -------------------------------------------------------------------------
    // STORAGE_PUT
    // -------------------------------------------------------------------------

    #[Test]
    public function storagePutCreatesSessionFile(): void
    {
        $_COOKIE = [];
        $session = $this->makeSession('StTest');
        $files   = $this->getSessionFiles('StTest');
        self::assertCount(1, $files, 'Exactly one session file should exist after construction');
        unset($session);
    }

    #[Test]
    public function storagePutReturnsArrayWithSessionInfo(): void
    {
        $_COOKIE = [];
        $session = $this->makeSession('StTest');
        $sid     = $this->getPrivate($session, 'session_id');
        $csrf    = $_COOKIE['StTest_csrf'];

        // Reset the exists cache so storage_interface re-checks.
        $this->setPrivate($session, 'session_exists', null);

        // First remove the existing record so we can PUT fresh.
        $session->storage_interface(PHP_Sessions::STORAGE_REM, $sid, $csrf);
        $this->setPrivate($session, 'session_exists', null);

        $result = $session->storage_interface(
            PHP_Sessions::STORAGE_PUT,
            $sid,
            $csrf,
            [
                'session_id'       => $sid,
                'session_data'     => json_encode(['k' => 'v']),
                'session_csrf'     => $csrf,
                'session_checksum' => hash('sha256', json_encode(['k' => 'v'])),
                'access_count'     => 0,
                'mac_tag'          => '',
                'nonce'            => '',
                'key_salt'         => '',
            ]
        );

        self::assertIsArray($result);
        self::assertArrayHasKey('SESSION_INFO', $result);
        unset($session);
    }

    #[Test]
    public function storagePutOnExistingSessionReturnsFalse(): void
    {
        $_COOKIE = [];
        $session = $this->makeSession('StTest');
        $sid     = $this->getPrivate($session, 'session_id');
        $csrf    = $_COOKIE['StTest_csrf'];

        // The session was already created by the constructor.
        // Reset exists cache so storage_interface sees the real state.
        $this->setPrivate($session, 'session_exists', null);

        $result = $session->storage_interface(
            PHP_Sessions::STORAGE_PUT,
            $sid,
            $csrf,
            ['session_id' => $sid, 'session_data' => '[]', 'session_csrf' => $csrf,
             'session_checksum' => hash('sha256', '[]'), 'access_count' => 0,
             'mac_tag' => '', 'nonce' => '', 'key_salt' => '']
        );

        self::assertFalse($result, 'PUT on an existing session should return false');
        unset($session);
    }

    // -------------------------------------------------------------------------
    // STORAGE_GET
    // -------------------------------------------------------------------------

    #[Test]
    public function storageGetReturnsStoredData(): void
    {
        $_COOKIE = [];
        $s1 = $this->makeSession('StTest');
        $_SESSION['greeting'] = 'hello';
        $sid  = $_COOKIE['StTest'];
        $csrf = $_COOKIE['StTest_csrf'];
        unset($s1);

        $_COOKIE = ['StTest' => $sid, 'StTest_csrf' => $csrf];
        $s2 = $this->makeSession('StTest');
        self::assertSame('hello', $_SESSION['greeting'] ?? null);
        unset($s2);
    }

    #[Test]
    public function storageGetOnNonExistentSessionReturnsFalse(): void
    {
        $session = $this->makeSession('StTest');
        $this->setPrivate($session, 'session_exists', null);

        $result = $session->storage_interface(
            PHP_Sessions::STORAGE_GET,
            bin2hex(random_bytes(24)), // nonexistent ID
            bin2hex(random_bytes(64))
        );

        self::assertFalse($result);
        unset($session);
    }

    // -------------------------------------------------------------------------
    // STORAGE_UPD
    // -------------------------------------------------------------------------

    #[Test]
    public function storageUpdPersistsChangedData(): void
    {
        $_COOKIE = [];
        $s1 = $this->makeSession('StTest');
        $_SESSION['count'] = 1;
        $sid  = $_COOKIE['StTest'];
        $csrf = $_COOKIE['StTest_csrf'];
        unset($s1);

        $_COOKIE = ['StTest' => $sid, 'StTest_csrf' => $csrf];
        $s2 = $this->makeSession('StTest');
        self::assertSame(1, $_SESSION['count']);
        $_SESSION['count'] = 42;
        unset($s2); // writes count=42

        $_COOKIE = ['StTest' => $sid, 'StTest_csrf' => $csrf];
        $s3 = $this->makeSession('StTest');
        self::assertSame(42, $_SESSION['count']);
        unset($s3);
    }

    #[Test]
    public function storageUpdOnNonExistentSessionReturnsFalse(): void
    {
        $session = $this->makeSession('StTest');
        $this->setPrivate($session, 'session_exists', null);

        $result = $session->storage_interface(
            PHP_Sessions::STORAGE_UPD,
            bin2hex(random_bytes(24)),
            bin2hex(random_bytes(64)),
            ['key' => 'value']
        );

        self::assertFalse($result);
        unset($session);
    }

    // -------------------------------------------------------------------------
    // STORAGE_REM
    // -------------------------------------------------------------------------

    #[Test]
    public function storageRemRemovesSessionFile(): void
    {
        $_COOKIE = [];
        $s = $this->makeSession('StTest');
        $sid  = $_COOKIE['StTest'];
        $csrf = $_COOKIE['StTest_csrf'];

        $file = $this->testDir . '/StTest_' . $sid;
        self::assertFileExists($file);

        $s->storage_interface(PHP_Sessions::STORAGE_REM, $sid, $csrf);

        self::assertFileDoesNotExist($file);
        unset($s);
    }

    #[Test]
    public function storageRemReturnsTrueOnSuccess(): void
    {
        $_COOKIE = [];
        $s = $this->makeSession('StTest');
        $sid  = $_COOKIE['StTest'];
        $csrf = $_COOKIE['StTest_csrf'];

        $result = $s->storage_interface(PHP_Sessions::STORAGE_REM, $sid, $csrf);
        self::assertTrue($result);
        unset($s);
    }

    // -------------------------------------------------------------------------
    // Unknown method
    // -------------------------------------------------------------------------

    #[Test]
    public function storageUnknownMethodReturnsFalse(): void
    {
        $session = $this->makeSession('StTest');
        $sid     = $this->getPrivate($session, 'session_id');

        $result = $session->storage_interface(99, $sid, 'csrf_token');
        self::assertFalse($result);
        unset($session);
    }

    // -------------------------------------------------------------------------
    // validate_session()
    // -------------------------------------------------------------------------

    #[Test]
    public function validateSessionReturnsBothFalseForNonexistentSession(): void
    {
        $session = $this->makeSession('StTest');
        $result  = $session->validate_session(
            bin2hex(random_bytes(24)),
            bin2hex(random_bytes(64))
        );
        self::assertIsArray($result);
        self::assertFalse($result['DB']);
        self::assertFalse($result['FS']);
        unset($session);
    }

    #[Test]
    public function validateSessionReturnsTrueForExistingFilesystemSession(): void
    {
        $_COOKIE = [];
        $s1 = $this->makeSession('StTest');
        $sid  = $_COOKIE['StTest'];
        $csrf = $_COOKIE['StTest_csrf'];
        unset($s1); // writes session file

        $_COOKIE = ['StTest' => $sid, 'StTest_csrf' => $csrf];
        $s2     = $this->makeSession('StTest');
        $result = $s2->validate_session($sid, $csrf);

        self::assertIsArray($result);
        self::assertTrue($result['FS'], 'FS flag should be true for a session that exists on disk');
        unset($s2);
    }

    #[Test]
    public function validateSessionReturnsFsfalseForWrongCsrf(): void
    {
        $_COOKIE = [];
        $s1  = $this->makeSession('StTest');
        $sid = $_COOKIE['StTest'];
        unset($s1);

        $s2     = $this->makeSession('StTest');
        $result = $s2->validate_session($sid, str_repeat('0', 128)); // wrong CSRF
        self::assertFalse($result['FS']);
        unset($s2);
    }

    #[Test]
    public function validateSessionIncrementsAccessCountInFile(): void
    {
        $_COOKIE = [];
        $s1 = $this->makeSession('StTest');
        $sid  = $_COOKIE['StTest'];
        $csrf = $_COOKIE['StTest_csrf'];
        unset($s1);

        $file   = $this->testDir . '/StTest_' . $sid;
        $before = json_decode(file_get_contents($file), true)['access_count'] ?? -1;

        // validate_session is already called once inside makeSession below,
        // so access_count must be at least $before + 1 after that call.
        $_COOKIE = ['StTest' => $sid, 'StTest_csrf' => $csrf];
        $s2 = $this->makeSession('StTest');
        unset($s2);

        $after = json_decode(file_get_contents($file), true)['access_count'] ?? -1;
        self::assertGreaterThan($before, $after);
    }
}
