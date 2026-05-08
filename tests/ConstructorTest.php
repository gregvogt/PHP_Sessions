<?php

declare(strict_types=1);

namespace Redux\Tests;

use Exception;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use Redux\PHP_Sessions;

/**
 * Tests for PHP_Sessions::__construct().
 *
 * Covers: prefix validation, option defaults, clamping, env-var resolution,
 * session-id/cookie minting, and constructor-level exception paths.
 */
class ConstructorTest extends SessionTestCase
{
    // -------------------------------------------------------------------------
    // Prefix validation
    // -------------------------------------------------------------------------

    #[Test]
    public function validPrefixIsAccepted(): void
    {
        $session = $this->makeSession('MyApp');
        self::assertSame('MyApp', $this->getPrivate($session, 'session_prefix'));
        unset($session);
    }

    #[Test]
    public function prefixWithUnderscoreIsAccepted(): void
    {
        $session = $this->makeSession('My_App_v2');
        self::assertSame('My_App_v2', $this->getPrivate($session, 'session_prefix'));
        unset($session);
    }

    #[Test]
    #[DataProvider('invalidPrefixes')]
    public function invalidPrefixRevertsToPhpSessions(string $prefix): void
    {
        $session = $this->makeSession($prefix);
        self::assertSame(
            'PHP_Sessions',
            $this->getPrivate($session, 'session_prefix'),
            "Prefix '{$prefix}' should have been rejected and defaulted to PHP_Sessions"
        );
        unset($session);
    }

    public static function invalidPrefixes(): array
    {
        return [
            'starts with digit'    => ['123invalid'],
            'contains dash'        => ['has-dash'],
            'contains space'       => ['has space'],
            'too long (65 chars)'  => [str_repeat('a', 65)],
        ];
    }

    // Note: empty-string prefix is a special case — PHP type coercion makes ''
    // an empty string; the constructor reverts to 'PHP_Sessions'.
    #[Test]
    public function emptyPrefixRevertsToPhpSessions(): void
    {
        // We have to bypass makeSession's default since it injects 'PHPTest'.
        $options = ['fs_location' => $this->testDir];
        $this->suppressHeaders();
        try {
            $session = new PHP_Sessions('', $options);
        } finally {
            $this->restoreHeaders();
        }
        self::assertSame('PHP_Sessions', $this->getPrivate($session, 'session_prefix'));
        unset($session);
    }

    // -------------------------------------------------------------------------
    // Filesystem location
    // -------------------------------------------------------------------------

    #[Test]
    public function validFsLocationIsUsed(): void
    {
        $session = $this->makeSession('PHPTest');
        self::assertSame(
            realpath($this->testDir),
            $this->getPrivate($session, 'session_location')
        );
        unset($session);
    }

    #[Test]
    public function invalidFsLocationFallsBackToSysTempDir(): void
    {
        $bad = '/nonexistent_' . bin2hex(random_bytes(8));
        $session = $this->makeSession('PHPTest', ['fs_location' => $bad]);
        $location = $this->getPrivate($session, 'session_location');
        self::assertNotEquals($bad, $location);
        self::assertDirectoryExists($location);
        unset($session);
    }

    // -------------------------------------------------------------------------
    // Cookie-expire clamping
    // -------------------------------------------------------------------------

    #[Test]
    public function cookieExpireDayClampedToMinimumOne(): void
    {
        $session = $this->makeSession('PHPTest', ['cookie_expire_day' => -5]);
        $options  = $this->getPrivate($session, 'options');
        self::assertSame(1, $options['cookie_expire_day']);
        unset($session);
    }

    #[Test]
    public function cookieExpireDayClampedToMaximum3650(): void
    {
        $session = $this->makeSession('PHPTest', ['cookie_expire_day' => 9999]);
        $options  = $this->getPrivate($session, 'options');
        self::assertSame(3650, $options['cookie_expire_day']);
        unset($session);
    }

    #[Test]
    public function cookieExpireDayAcceptsValidValue(): void
    {
        $session = $this->makeSession('PHPTest', ['cookie_expire_day' => 7]);
        $options  = $this->getPrivate($session, 'options');
        self::assertSame(7, $options['cookie_expire_day']);
        unset($session);
    }

    // -------------------------------------------------------------------------
    // Exception paths
    // -------------------------------------------------------------------------

    #[Test]
    public function missingAppSecretThrowsException(): void
    {
        putenv('APP_SECRET'); // unset
        $_COOKIE = [];
        unset($_SESSION);

        $this->expectException(Exception::class);
        $this->suppressHeaders();
        try {
            new PHP_Sessions('PHPTest', ['fs_location' => $this->testDir]);
        } finally {
            $this->restoreHeaders();
            putenv("APP_SECRET={$this->appSecret}"); // restore for tearDown
        }
    }

    #[Test]
    public function unwritableFilesystemAndNoDbThrowsException1001(): void
    {
        if (posix_geteuid() === 0) {
            $this->markTestSkipped('Running as root — chmod 000 is always writable for root.');
        }

        // Create a real directory then strip all permissions so is_writable() → false
        // while realpath() / is_dir() still succeed (stat from parent works fine).
        $unwritable = $this->testDir . '/noaccess';
        mkdir($unwritable, 0000);

        $_COOKIE = [];
        unset($_SESSION);

        $this->expectException(Exception::class);
        $this->expectExceptionCode(1001);
        $this->suppressHeaders();
        try {
            new PHP_Sessions('PHPTest', ['fs_location' => $unwritable]);
        } finally {
            $this->restoreHeaders();
            // Restore perms so tearDown can rmdir the parent.
            chmod($unwritable, 0755);
            rmdir($unwritable);
        }
    }

    // -------------------------------------------------------------------------
    // Post-construction state
    // -------------------------------------------------------------------------

    #[Test]
    public function sessionIdIsHexStringAfterConstruction(): void
    {
        $session = $this->makeSession('PHPTest');
        $id = $this->getPrivate($session, 'session_id');
        self::assertNotNull($id);
        self::assertTrue(ctype_xdigit($id), "session_id should be a hex string");
        unset($session);
    }

    #[Test]
    public function sessionAndCsrfCookiesAreSetAfterConstruction(): void
    {
        $session = $this->makeSession('PHPTest');
        self::assertArrayHasKey('PHPTest', $_COOKIE);
        self::assertArrayHasKey('PHPTest_csrf', $_COOKIE);
        self::assertTrue(ctype_xdigit($_COOKIE['PHPTest']));
        unset($session);
    }

    #[Test]
    public function encryptionFlagIsSetFromOption(): void
    {
        $session = $this->makeSession('PHPTest', ['encrypt' => true]);
        self::assertTrue($this->getPrivate($session, 'encrypt'));
        unset($session);
    }

    #[Test]
    public function compressionFlagIsSetFromOption(): void
    {
        // The class never copies options['compress'] into the private $compress
        // property — it always reads $this->options['compress'] directly.
        $session = $this->makeSession('PHPTest', ['compress' => true]);
        $options = $this->getPrivate($session, 'options');
        self::assertTrue($options['compress']);
        unset($session);
    }

    #[Test]
    public function redundancyFlagIsSetFromOption(): void
    {
        $session = $this->makeSession('PHPTest', ['redundancy' => true]);
        self::assertTrue($this->getPrivate($session, 'session_redundancy'));
        unset($session);
    }

    #[Test]
    public function debugLevelIsStoredFromOption(): void
    {
        $session = $this->makeSession('PHPTest', ['debug' => PHP_Sessions::LOG_WARN]);
        self::assertSame(PHP_Sessions::LOG_WARN, $this->getPrivate($session, 'debug'));
        unset($session);
    }

    #[Test]
    public function gcOptionsDefaultsAreCorrect(): void
    {
        $session = $this->makeSession('PHPTest');
        $gc = $this->getPrivate($session, 'gc_options');
        self::assertSame(1,    $gc['PROBABILITY']);
        self::assertSame(100,  $gc['DIVISOR']);
        self::assertSame(1440, $gc['MAX_LIFETIME']);
        unset($session);
    }

    #[Test]
    public function gcOptionsCanBeOverridden(): void
    {
        $session = $this->makeSession('PHPTest', [
            'gc_options' => ['PROBABILITY' => 5, 'DIVISOR' => 200, 'MAX_LIFETIME' => 3600],
        ]);
        $gc = $this->getPrivate($session, 'gc_options');
        self::assertSame(5,    $gc['PROBABILITY']);
        self::assertSame(200,  $gc['DIVISOR']);
        self::assertSame(3600, $gc['MAX_LIFETIME']);
        unset($session);
    }

    #[Test]
    public function sessionFileIsCreatedOnDisk(): void
    {
        $session = $this->makeSession('PHPTest');
        $sid     = $_COOKIE['PHPTest'] ?? null;
        $file    = $this->testDir . '/PHPTest_' . $sid;
        self::assertFileExists($file);
        unset($session);
    }

    #[Test]
    public function sessionFileContainsValidJson(): void
    {
        $session = $this->makeSession('PHPTest');
        $sid     = $_COOKIE['PHPTest'];
        $file    = $this->testDir . '/PHPTest_' . $sid;
        $data    = json_decode(file_get_contents($file), true);
        self::assertIsArray($data);
        self::assertArrayHasKey('session_id', $data);
        self::assertArrayHasKey('session_csrf', $data);
        self::assertArrayHasKey('session_data', $data);
        unset($session);
    }

    #[Test]
    public function constructorWithExistingCookiesReloadsSession(): void
    {
        // Phase 1 — create.
        $s1 = $this->makeSession('PHPTest');
        $_SESSION['marker'] = 'hello';
        $sid  = $_COOKIE['PHPTest'];
        $csrf = $_COOKIE['PHPTest_csrf'];
        unset($s1); // writes $_SESSION to disk

        // Phase 2 — reload.
        $_COOKIE = ['PHPTest' => $sid, 'PHPTest_csrf' => $csrf];
        unset($_SESSION);
        $s2 = $this->makeSession('PHPTest');
        self::assertSame('hello', $_SESSION['marker'] ?? null);
        unset($s2);
    }

    #[Test]
    public function sodiumIsPreferredOverOpensslWhenAvailable(): void
    {
        if (!function_exists('sodium_crypto_secretbox')) {
            $this->markTestSkipped('Sodium extension not available.');
        }
        $session = $this->makeSession('PHPTest', ['encrypt' => true]);
        self::assertSame(
            PHP_Sessions::LIBSODIUM,
            $this->getPrivate($session, 'encrypt_library')
        );
        unset($session);
    }
}
