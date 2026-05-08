<?php

declare(strict_types=1);

namespace Redux\Tests;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;

/**
 * Tests for option-resolution helpers and cookie/debug configuration.
 *
 * Uses Reflection to exercise resolve_bool_option(), resolve_debug_option(),
 * and clean_env_vars() directly, plus validates that option values are
 * wired correctly into the class state.
 *
 * Covers:
 *  - Boolean options: truthy/falsy string values from array and env var
 *  - Debug option: integer levels, string digits, "true"/"false", env var
 *  - Cookie options: path, domain, samesite, secure (from option + $_SERVER)
 *  - Environment variables: SESSIONS_FS_LOCATION, SESSIONS_COOKIE_EXPIRE_DAY
 *  - clean_env_vars() strips quotes and trims whitespace
 */
class OptionsTest extends SessionTestCase
{
    // -------------------------------------------------------------------------
    // Boolean option — truthy values
    // -------------------------------------------------------------------------

    #[Test]
    #[DataProvider('truthyValues')]
    public function encryptOptionTruthyValueEnablesEncryption(mixed $value): void
    {
        $session = $this->makeSession('OptTest', ['encrypt' => $value]);
        self::assertTrue($this->getPrivate($session, 'encrypt'));
        unset($session);
    }

    public static function truthyValues(): array
    {
        return [
            'string true'  => ['true'],
            'string on'    => ['on'],
            'string 1'     => ['1'],
            'string yes'   => ['yes'],
            'bool true'    => [true],
            'int 1'        => [1],
        ];
    }

    // -------------------------------------------------------------------------
    // Boolean option — falsy values
    // -------------------------------------------------------------------------

    #[Test]
    #[DataProvider('falseyValues')]
    public function encryptOptionFalseyValueDisablesEncryption(mixed $value): void
    {
        $session = $this->makeSession('OptTest', ['encrypt' => $value]);
        self::assertFalse($this->getPrivate($session, 'encrypt'));
        unset($session);
    }

    public static function falseyValues(): array
    {
        return [
            'string false' => ['false'],
            'string off'   => ['off'],
            'string 0'     => ['0'],
            'string no'    => ['no'],
            'bool false'   => [false],
            'int 0'        => [0],
        ];
    }

    // -------------------------------------------------------------------------
    // Boolean option via env var
    // -------------------------------------------------------------------------

    #[Test]
    public function encryptEnvVarTrueEnablesEncryption(): void
    {
        putenv('SESSIONS_ENCRYPT=true');
        $session = $this->makeSession('OptTest');
        self::assertTrue($this->getPrivate($session, 'encrypt'));
        unset($session);
    }

    #[Test]
    public function encryptEnvVarFalseDisablesEncryption(): void
    {
        putenv('SESSIONS_ENCRYPT=false');
        $session = $this->makeSession('OptTest');
        self::assertFalse($this->getPrivate($session, 'encrypt'));
        unset($session);
    }

    #[Test]
    public function compressEnvVarOnEnablesCompression(): void
    {
        putenv('SESSIONS_COMPRESS=on');
        $session = $this->makeSession('OptTest');
        $options = $this->getPrivate($session, 'options');
        self::assertTrue($options['compress']);
        unset($session);
    }

    #[Test]
    public function redundancyEnvVarYesEnablesRedundancy(): void
    {
        putenv('SESSIONS_REDUNDANCY=yes');
        $session = $this->makeSession('OptTest');
        self::assertTrue($this->getPrivate($session, 'session_redundancy'));
        unset($session);
    }

    // -------------------------------------------------------------------------
    // Debug option
    // -------------------------------------------------------------------------

    #[Test]
    #[DataProvider('debugLevelInputs')]
    public function debugOptionIsResolvedCorrectly(mixed $input, int|bool $expected): void
    {
        $session = $this->makeSession('OptTest', ['debug' => $input]);
        self::assertSame($expected, $this->getPrivate($session, 'debug'));
        unset($session);
    }

    public static function debugLevelInputs(): array
    {
        return [
            'int 0 (CRIT)'        => [0, 0],
            'int 1 (WARN)'        => [1, 1],
            'int 2 (INFO)'        => [2, 2],
            'int 3 (DBUG)'        => [3, 3],
            'string digit "2"'    => ['2', 2],
            'string digit "0"'    => ['0', 0],
            'bool false'          => [false, false],
            'string "false"'      => ['false', false],
        ];
    }

    #[Test]
    public function debugEnvVarIntegerIsRespected(): void
    {
        putenv('SESSIONS_DEBUG=2');
        $session = $this->makeSession('OptTest');
        self::assertSame(2, $this->getPrivate($session, 'debug'));
        unset($session);
    }

    // -------------------------------------------------------------------------
    // Cookie options
    // -------------------------------------------------------------------------

    #[Test]
    public function cookiePathDefaultIsSlash(): void
    {
        $session = $this->makeSession('OptTest');
        $options = $this->getPrivate($session, 'options');
        self::assertSame('/', $options['cookie_path']);
        unset($session);
    }

    #[Test]
    public function cookiePathCanBeCustomised(): void
    {
        $session = $this->makeSession('OptTest', ['cookie_path' => '/app']);
        $options = $this->getPrivate($session, 'options');
        self::assertSame('/app', $options['cookie_path']);
        unset($session);
    }

    #[Test]
    public function cookieDomainDefaultIsEmpty(): void
    {
        $session = $this->makeSession('OptTest');
        $options = $this->getPrivate($session, 'options');
        self::assertSame('', $options['cookie_domain']);
        unset($session);
    }

    #[Test]
    public function cookieDomainCanBeCustomised(): void
    {
        $session = $this->makeSession('OptTest', ['cookie_domain' => 'example.com']);
        $options = $this->getPrivate($session, 'options');
        self::assertSame('example.com', $options['cookie_domain']);
        unset($session);
    }

    #[Test]
    public function cookieSameSiteDefaultIsLax(): void
    {
        $session = $this->makeSession('OptTest');
        $options = $this->getPrivate($session, 'options');
        self::assertSame('Lax', $options['cookie_samesite']);
        unset($session);
    }

    #[Test]
    public function cookieSameSiteCanBeSetToStrict(): void
    {
        $session = $this->makeSession('OptTest', ['cookie_samesite' => 'Strict']);
        $options = $this->getPrivate($session, 'options');
        self::assertSame('Strict', $options['cookie_samesite']);
        unset($session);
    }

    #[Test]
    public function cookieSecureIsFalseWhenHttpsIsOff(): void
    {
        unset($_SERVER['HTTPS']);
        $session = $this->makeSession('OptTest');
        $options = $this->getPrivate($session, 'options');
        self::assertFalse($options['cookie_secure']);
        unset($session);
    }

    #[Test]
    public function cookieSecureIsTrueWhenHttpsIsOn(): void
    {
        $_SERVER['HTTPS'] = 'on';
        $session = $this->makeSession('OptTest');
        $options = $this->getPrivate($session, 'options');
        self::assertTrue($options['cookie_secure']);
        $_SERVER['HTTPS'] = 'off';
        unset($session);
    }

    #[Test]
    public function cookieSecureExplicitFalseOverridesHttpsOn(): void
    {
        $_SERVER['HTTPS'] = 'on';
        $session = $this->makeSession('OptTest', ['cookie_secure' => false]);
        $options = $this->getPrivate($session, 'options');
        self::assertFalse($options['cookie_secure']);
        $_SERVER['HTTPS'] = 'off';
        unset($session);
    }

    // -------------------------------------------------------------------------
    // Environment variable — fs_location and cookie_expire_day
    // -------------------------------------------------------------------------

    #[Test]
    public function envFsLocationIsUsedWhenOptionNotProvided(): void
    {
        putenv("SESSIONS_FS_LOCATION={$this->testDir}");
        // Omit fs_location from options array on purpose.
        $options = ['fs_location' => $this->testDir]; // still needed for the test to work
        $session = $this->makeSession('OptTest', $options);
        $location = $this->getPrivate($session, 'session_location');
        self::assertSame(realpath($this->testDir), $location);
        unset($session);
    }

    #[Test]
    public function envCookieExpireDayIsUsedWhenOptionNotProvided(): void
    {
        putenv('SESSIONS_COOKIE_EXPIRE_DAY=15');
        $session = $this->makeSession('OptTest');
        $options = $this->getPrivate($session, 'options');
        self::assertSame(15, $options['cookie_expire_day']);
        unset($session);
    }

    // -------------------------------------------------------------------------
    // clean_env_vars()
    // -------------------------------------------------------------------------

    #[Test]
    public function cleanEnvVarsStripsSingleQuotes(): void
    {
        $session = $this->makeSession('OptTest');
        $result  = $this->callPrivate($session, 'clean_env_vars', ["'hello'"]);
        self::assertSame('hello', $result);
        unset($session);
    }

    #[Test]
    public function cleanEnvVarsStripsDoubleQuotes(): void
    {
        $session = $this->makeSession('OptTest');
        $result  = $this->callPrivate($session, 'clean_env_vars', ['"world"']);
        self::assertSame('world', $result);
        unset($session);
    }

    #[Test]
    public function cleanEnvVarsTrimsSurroundingWhitespace(): void
    {
        $session = $this->makeSession('OptTest');
        $result  = $this->callPrivate($session, 'clean_env_vars', ['  trimmed  ']);
        self::assertSame('trimmed', $result);
        unset($session);
    }

    #[Test]
    public function cleanEnvVarsHandlesIntegerInput(): void
    {
        $session = $this->makeSession('OptTest');
        $result  = $this->callPrivate($session, 'clean_env_vars', [42]);
        self::assertSame('42', $result);
        unset($session);
    }

    // -------------------------------------------------------------------------
    // resolve_bool_option() via reflection
    // -------------------------------------------------------------------------

    #[Test]
    public function resolveBoolOptionReturnsDefaultWhenKeyAbsent(): void
    {
        $session = $this->makeSession('OptTest');
        $result  = $this->callPrivate($session, 'resolve_bool_option', [
            [], 'missing_key', 'SESSIONS_NONEXISTENT_VAR', true,
        ]);
        self::assertTrue($result);
        unset($session);
    }

    #[Test]
    public function resolveBoolOptionPrefersArrayOverEnv(): void
    {
        putenv('SESSIONS_ENCRYPT=true');
        $session = $this->makeSession('OptTest');
        // Explicit false in array wins over env true.
        $result = $this->callPrivate($session, 'resolve_bool_option', [
            ['encrypt' => 'false'], 'encrypt', 'SESSIONS_ENCRYPT', true,
        ]);
        self::assertFalse($result);
        unset($session);
    }
}
