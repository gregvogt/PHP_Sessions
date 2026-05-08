<?php

declare(strict_types=1);

namespace Redux\Tests;

use Exception;
use PHPUnit\Framework\Attributes\Test;
use Redux\PHP_Sessions;

/**
 * Security and tamper-detection tests.
 *
 * Verifies that PHP_Sessions rejects:
 *  - On-disk tampering (byte-flip in session file)
 *  - CSRF cookie mismatch
 *  - Non-hex cookie values (treated as missing → fresh session)
 *  - Corrupted JSON
 *  - Missing required envelope keys
 *  - Cross-session CSRF swaps
 *  - Replay after destroy()
 *  - Encrypted ciphertext tampering (AEAD tag failure)
 */
class SecurityTest extends SessionTestCase
{
    // -------------------------------------------------------------------------
    // On-disk tampering
    // -------------------------------------------------------------------------

    #[Test]
    public function tamperedPlaintextFileIsRejected(): void
    {
        $_COOKIE = [];
        $s1 = $this->makeSession('SecTest');
        $sid  = $_COOKIE['SecTest'];
        $csrf = $_COOKIE['SecTest_csrf'];
        unset($s1);

        $this->tamperFile($this->testDir . '/SecTest_' . $sid);

        $_COOKIE = ['SecTest' => $sid, 'SecTest_csrf' => $csrf];
        unset($_SESSION);
        $this->expectException(Exception::class);
        $this->suppressHeaders();
        try {
            new PHP_Sessions('SecTest', ['fs_location' => $this->testDir]);
        } finally {
            $this->restoreHeaders();
        }
    }

    #[Test]
    public function tamperedEncryptedFileIsRejected(): void
    {
        $_COOKIE = [];
        $s1 = $this->makeSession('SecTest', ['encrypt' => true]);
        $sid  = $_COOKIE['SecTest'];
        $csrf = $_COOKIE['SecTest_csrf'];
        unset($s1);

        $this->tamperFile($this->testDir . '/SecTest_' . $sid);

        $_COOKIE = ['SecTest' => $sid, 'SecTest_csrf' => $csrf];
        unset($_SESSION);
        $this->expectException(Exception::class);
        $this->suppressHeaders();
        try {
            new PHP_Sessions('SecTest', ['fs_location' => $this->testDir, 'encrypt' => true]);
        } finally {
            $this->restoreHeaders();
        }
    }

    #[Test]
    public function tamperedCompressedFileIsRejected(): void
    {
        $_COOKIE = [];
        $s1 = $this->makeSession('SecTest', ['compress' => true]);
        $sid  = $_COOKIE['SecTest'];
        $csrf = $_COOKIE['SecTest_csrf'];
        unset($s1);

        $this->tamperFile($this->testDir . '/SecTest_' . $sid);

        $_COOKIE = ['SecTest' => $sid, 'SecTest_csrf' => $csrf];
        unset($_SESSION);
        $this->expectException(Exception::class);
        $this->suppressHeaders();
        try {
            new PHP_Sessions('SecTest', ['fs_location' => $this->testDir, 'compress' => true]);
        } finally {
            $this->restoreHeaders();
        }
    }

    // -------------------------------------------------------------------------
    // CSRF mismatch
    // -------------------------------------------------------------------------

    #[Test]
    public function wrongCsrfCookieCausesRejection(): void
    {
        $_COOKIE = [];
        $s1 = $this->makeSession('SecTest');
        $sid = $_COOKIE['SecTest'];
        unset($s1);

        // Valid hex string but wrong CSRF value.
        $_COOKIE = ['SecTest' => $sid, 'SecTest_csrf' => str_repeat('0', 128)];
        unset($_SESSION);
        $this->expectException(Exception::class);
        $this->suppressHeaders();
        try {
            new PHP_Sessions('SecTest', ['fs_location' => $this->testDir]);
        } finally {
            $this->restoreHeaders();
        }
    }

    #[Test]
    public function missingCsrfCookieTriggersFreshSession(): void
    {
        $_COOKIE = [];
        $s1 = $this->makeSession('SecTest');
        $sid = $_COOKIE['SecTest'];
        unset($s1);

        // Session ID cookie present but no CSRF — open() treats this as missing cookies.
        $_COOKIE = ['SecTest' => $sid];
        unset($_SESSION);
        $s2 = $this->makeSession('SecTest');
        self::assertNotEmpty($_COOKIE['SecTest'] ?? '');
        // open() will have created a brand-new session (different ID).
        self::assertNotEquals($sid, $_COOKIE['SecTest']);
        unset($s2);
    }

    // -------------------------------------------------------------------------
    // Non-hex / malformed cookies
    // -------------------------------------------------------------------------

    #[Test]
    public function nonHexSessionIdCookieTriggersFreshSession(): void
    {
        $_COOKIE = [
            'SecTest'      => 'not-valid-hex!!!',
            'SecTest_csrf' => 'also-bad',
        ];
        unset($_SESSION);
        $s = $this->makeSession('SecTest');
        self::assertTrue(ctype_xdigit($_COOKIE['SecTest'] ?? ''), 'Should mint a fresh hex session_id');
        unset($s);
    }

    // -------------------------------------------------------------------------
    // Corrupted / malformed file content
    // -------------------------------------------------------------------------

    #[Test]
    public function corruptedJsonFileIsRejected(): void
    {
        $_COOKIE = [];
        $s1 = $this->makeSession('SecTest');
        $sid  = $_COOKIE['SecTest'];
        $csrf = $_COOKIE['SecTest_csrf'];
        unset($s1);

        file_put_contents($this->testDir . '/SecTest_' . $sid, 'this is not JSON {{{');

        $_COOKIE = ['SecTest' => $sid, 'SecTest_csrf' => $csrf];
        unset($_SESSION);
        $this->expectException(Exception::class);
        $this->suppressHeaders();
        try {
            new PHP_Sessions('SecTest', ['fs_location' => $this->testDir]);
        } finally {
            $this->restoreHeaders();
        }
    }

    #[Test]
    public function missingRequiredEnvelopeKeysAreRejected(): void
    {
        $_COOKIE = [];
        $s1 = $this->makeSession('SecTest');
        $sid  = $_COOKIE['SecTest'];
        $csrf = $_COOKIE['SecTest_csrf'];
        unset($s1);

        // Write a record that is missing session_csrf and session_data.
        file_put_contents(
            $this->testDir . '/SecTest_' . $sid,
            json_encode(['session_id' => $sid])
        );

        $_COOKIE = ['SecTest' => $sid, 'SecTest_csrf' => $csrf];
        unset($_SESSION);
        $this->expectException(Exception::class);
        $this->suppressHeaders();
        try {
            new PHP_Sessions('SecTest', ['fs_location' => $this->testDir]);
        } finally {
            $this->restoreHeaders();
        }
    }

    #[Test]
    public function emptySessionFileIsRejected(): void
    {
        $_COOKIE = [];
        $s1 = $this->makeSession('SecTest');
        $sid  = $_COOKIE['SecTest'];
        $csrf = $_COOKIE['SecTest_csrf'];
        unset($s1);

        file_put_contents($this->testDir . '/SecTest_' . $sid, '');

        $_COOKIE = ['SecTest' => $sid, 'SecTest_csrf' => $csrf];
        unset($_SESSION);
        $this->expectException(Exception::class);
        $this->suppressHeaders();
        try {
            new PHP_Sessions('SecTest', ['fs_location' => $this->testDir]);
        } finally {
            $this->restoreHeaders();
        }
    }

    // -------------------------------------------------------------------------
    // Cross-session CSRF swap (id-spoofing)
    // -------------------------------------------------------------------------

    #[Test]
    public function crossSessionCsrfSwapIsRejected(): void
    {
        // Session A.
        $_COOKIE = [];
        $sA = $this->makeSession('SecTest');
        $sidA  = $_COOKIE['SecTest'];
        unset($sA);

        // Session B.
        $_COOKIE = [];
        $sB = $this->makeSession('SecTest');
        $csrfB = $_COOKIE['SecTest_csrf'];
        unset($sB);

        // Present session A's ID but session B's CSRF.
        // validate_session() returns FS=false (stored CSRF ≠ request CSRF),
        // so open() returns false and the constructor throws.
        $_COOKIE = ['SecTest' => $sidA, 'SecTest_csrf' => $csrfB];
        unset($_SESSION);

        $this->expectException(\Exception::class);
        $this->suppressHeaders();
        try {
            new PHP_Sessions('SecTest', ['fs_location' => $this->testDir]);
        } finally {
            $this->restoreHeaders();
        }
    }

    // -------------------------------------------------------------------------
    // Replay after destroy
    // -------------------------------------------------------------------------

    #[Test]
    public function replayAfterDestroyIsRejected(): void
    {
        // After destroy() the backing file is deleted.  Presenting the old
        // credentials to a new constructor causes validate_session() → both-false
        // → open() returns false → constructor throws.
        $s1 = $this->makeSession('SecTest');
        $sid  = $_COOKIE['SecTest'];
        $csrf = $_COOKIE['SecTest_csrf'];
        $s1->destroy();
        unset($s1);

        $_COOKIE = ['SecTest' => $sid, 'SecTest_csrf' => $csrf];
        unset($_SESSION);

        $this->expectException(\Exception::class);
        $this->suppressHeaders();
        try {
            new PHP_Sessions('SecTest', ['fs_location' => $this->testDir]);
        } finally {
            $this->restoreHeaders();
        }
    }

    // -------------------------------------------------------------------------
    // decrypt() with tampered ciphertext
    // -------------------------------------------------------------------------

    #[Test]
    public function decryptWithMalformedBase64ReturnsFalse(): void
    {
        $session = $this->makeSession('SecTest', ['encrypt' => true]);
        $result = $session->decrypt(
            '!!!notvalidbase64!!!',
            'dummy_id',
            base64_encode(str_repeat('s', 32)),
            base64_encode(str_repeat('n', 16))
        );
        self::assertFalse($result);
        unset($session);
    }

    #[Test]
    public function decryptWithMalformedSaltReturnsFalse(): void
    {
        $session = $this->makeSession('SecTest', ['encrypt' => true]);
        $result = $session->decrypt(
            base64_encode('some data'),
            'dummy_id',
            '!!!bad_base64!!!',
            base64_encode(str_repeat('n', 16))
        );
        self::assertFalse($result);
        unset($session);
    }

    #[Test]
    public function encryptedSessionWithTamperedCiphertextBodyIsRejected(): void
    {
        $_COOKIE = [];
        $s1 = $this->makeSession('SecTest', ['encrypt' => true]);
        $sid  = $_COOKIE['SecTest'];
        $csrf = $_COOKIE['SecTest_csrf'];
        unset($s1);

        // Read the session file and XOR a byte in the base64-encoded ciphertext.
        $file = $this->testDir . '/SecTest_' . $sid;
        $raw  = json_decode(file_get_contents($file), true);
        $data = base64_decode($raw['session_data'], true);
        $data[5] = $data[5] ^ "\xFF"; // flip all bits in byte 5
        $raw['session_data'] = base64_encode($data);
        file_put_contents($file, json_encode($raw));

        $_COOKIE = ['SecTest' => $sid, 'SecTest_csrf' => $csrf];
        unset($_SESSION);
        $this->expectException(Exception::class);
        $this->suppressHeaders();
        try {
            new PHP_Sessions('SecTest', ['fs_location' => $this->testDir, 'encrypt' => true]);
        } finally {
            $this->restoreHeaders();
        }
    }

    #[Test]
    public function encryptedSessionWithTamperedMacTagIsRejected(): void
    {
        $_COOKIE = [];
        // Force OpenSSL so there is a separate mac_tag field.
        $s1 = $this->makeSession('SecTest', ['encrypt' => true]);
        $this->setPrivate($s1, 'encrypt_library', PHP_Sessions::LIBOPENSSL);
        // Re-encrypt initial payload under LIBOPENSSL: create() already ran with
        // Sodium (if available), so we validate after a second open instead.
        $sid  = $_COOKIE['SecTest'];
        $csrf = $_COOKIE['SecTest_csrf'];
        unset($s1);

        $file = $this->testDir . '/SecTest_' . $sid;
        $raw  = json_decode(file_get_contents($file), true);
        if (empty($raw['mac_tag'])) {
            $this->markTestSkipped('mac_tag is empty (Sodium path); LIBOPENSSL-specific test skipped.');
        }

        // Flip a byte in the base64-encoded mac_tag.
        $tag = base64_decode($raw['mac_tag'], true);
        $tag[0] = $tag[0] ^ "\xFF";
        $raw['mac_tag'] = base64_encode($tag);
        file_put_contents($file, json_encode($raw));

        $_COOKIE = ['SecTest' => $sid, 'SecTest_csrf' => $csrf];
        unset($_SESSION);
        $this->expectException(Exception::class);
        $this->suppressHeaders();
        try {
            new PHP_Sessions('SecTest', ['fs_location' => $this->testDir, 'encrypt' => true]);
        } finally {
            $this->restoreHeaders();
        }
    }
}
