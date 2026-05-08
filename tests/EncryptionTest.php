<?php

declare(strict_types=1);

namespace Redux\Tests;

use Exception;
use PHPUnit\Framework\Attributes\Test;
use Redux\PHP_Sessions;

/**
 * Unit-level tests for the encrypt() / decrypt() / derive_session_key() internals.
 *
 * Because encrypt() is private, it is exercised via Reflection.
 * decrypt() is public and called directly.
 *
 * Tests cover:
 *  - OpenSSL AES-256-GCM round-trip
 *  - Sodium secretbox round-trip (skipped when extension absent)
 *  - Output is base64-encoded
 *  - Fresh random salt + nonce on every call (no deterministic output)
 *  - Tampered ciphertext returns false
 *  - Malformed base64 inputs return false
 *  - Short APP_SECRET throws exception from derive_session_key()
 */
class EncryptionTest extends SessionTestCase
{
    // -------------------------------------------------------------------------
    // Round-trips
    // -------------------------------------------------------------------------

    #[Test]
    public function opensslRoundTripDecryptsToOriginalPlaintext(): void
    {
        $session = $this->makeSession('EncTest', ['encrypt' => true]);
        $this->setPrivate($session, 'encrypt_library', PHP_Sessions::LIBOPENSSL);

        $plaintext = json_encode(['hello' => 'world', 'n' => 42]);
        $sid       = $this->getPrivate($session, 'session_id');

        $encrypted = $this->callPrivate($session, 'encrypt', [$plaintext, $sid]);

        self::assertIsArray($encrypted);
        self::assertArrayHasKey('data',     $encrypted);
        self::assertArrayHasKey('tag',      $encrypted);
        self::assertArrayHasKey('nonce',    $encrypted);
        self::assertArrayHasKey('key_salt', $encrypted);

        $decrypted = $session->decrypt(
            $encrypted['data'],
            $sid,
            $encrypted['key_salt'],
            $encrypted['nonce'],
            $encrypted['tag']
        );

        self::assertSame($plaintext, $decrypted);
        unset($session);
    }

    #[Test]
    public function sodiumRoundTripDecryptsToOriginalPlaintext(): void
    {
        if (!function_exists('sodium_crypto_secretbox')) {
            $this->markTestSkipped('Sodium extension not available.');
        }

        $session = $this->makeSession('EncTest', ['encrypt' => true]);
        $this->setPrivate($session, 'encrypt_library', PHP_Sessions::LIBSODIUM);

        $plaintext = json_encode(['sodium' => 'test', 'val' => 99]);
        $sid       = $this->getPrivate($session, 'session_id');

        $encrypted = $this->callPrivate($session, 'encrypt', [$plaintext, $sid]);

        self::assertIsArray($encrypted);
        self::assertSame('', $encrypted['tag'], 'Sodium has no separate mac_tag');

        $decrypted = $session->decrypt(
            $encrypted['data'],
            $sid,
            $encrypted['key_salt'],
            $encrypted['nonce'],
            null // no tag for Sodium
        );

        self::assertSame($plaintext, $decrypted);
        unset($session);
    }

    // -------------------------------------------------------------------------
    // Output format
    // -------------------------------------------------------------------------

    #[Test]
    public function encryptOutputFieldsAreValidBase64(): void
    {
        $session = $this->makeSession('EncTest', ['encrypt' => true]);
        $sid     = $this->getPrivate($session, 'session_id');
        $enc     = $this->callPrivate($session, 'encrypt', ['test data', $sid]);

        self::assertNotFalse(base64_decode($enc['data'],     true), 'data must be valid base64');
        self::assertNotFalse(base64_decode($enc['nonce'],    true), 'nonce must be valid base64');
        self::assertNotFalse(base64_decode($enc['key_salt'], true), 'key_salt must be valid base64');
        unset($session);
    }

    #[Test]
    public function encryptProducesDifferentCiphertextOnEachCall(): void
    {
        $session   = $this->makeSession('EncTest', ['encrypt' => true]);
        $sid       = $this->getPrivate($session, 'session_id');
        $plaintext = json_encode(['x' => 1]);

        $enc1 = $this->callPrivate($session, 'encrypt', [$plaintext, $sid]);
        $enc2 = $this->callPrivate($session, 'encrypt', [$plaintext, $sid]);

        self::assertNotSame($enc1['data'],     $enc2['data'],     'Ciphertext differs due to random nonce');
        self::assertNotSame($enc1['nonce'],    $enc2['nonce'],    'Nonce is fresh each call');
        self::assertNotSame($enc1['key_salt'], $enc2['key_salt'], 'Salt is fresh each call');
        unset($session);
    }

    // -------------------------------------------------------------------------
    // decrypt() with invalid inputs
    // -------------------------------------------------------------------------

    #[Test]
    public function decryptWithMalformedDataBase64ReturnsFalse(): void
    {
        $session = $this->makeSession('EncTest', ['encrypt' => true]);
        $result  = $session->decrypt(
            '!!!notbase64!!!',
            'dummy_session_id',
            base64_encode(str_repeat('s', 32)),
            base64_encode(str_repeat('n', 16))
        );
        self::assertFalse($result);
        unset($session);
    }

    #[Test]
    public function decryptWithMalformedSaltBase64ReturnsFalse(): void
    {
        $session = $this->makeSession('EncTest', ['encrypt' => true]);
        $result  = $session->decrypt(
            base64_encode('some data'),
            'dummy_session_id',
            '!!!bad_base64!!!',
            base64_encode(str_repeat('n', 16))
        );
        self::assertFalse($result);
        unset($session);
    }

    #[Test]
    public function decryptWithMalformedNonceBase64ReturnsFalse(): void
    {
        $session = $this->makeSession('EncTest', ['encrypt' => true]);
        $result  = $session->decrypt(
            base64_encode('some data'),
            'dummy_session_id',
            base64_encode(str_repeat('s', 32)),
            '!!!bad_nonce!!!'
        );
        self::assertFalse($result);
        unset($session);
    }

    #[Test]
    public function decryptWithTamperedOpensslCiphertextReturnsFalse(): void
    {
        $session = $this->makeSession('EncTest', ['encrypt' => true]);
        $this->setPrivate($session, 'encrypt_library', PHP_Sessions::LIBOPENSSL);
        $sid = $this->getPrivate($session, 'session_id');

        $enc  = $this->callPrivate($session, 'encrypt', [json_encode(['x' => 1]), $sid]);
        $data = base64_decode($enc['data'], true);
        $data[0] = $data[0] ^ "\xFF"; // flip all bits in first byte

        $result = $session->decrypt(
            base64_encode($data),
            $sid,
            $enc['key_salt'],
            $enc['nonce'],
            $enc['tag']
        );

        self::assertFalse($result);
        unset($session);
    }

    #[Test]
    public function decryptWithTamperedSodiumCiphertextReturnsFalse(): void
    {
        if (!function_exists('sodium_crypto_secretbox')) {
            $this->markTestSkipped('Sodium extension not available.');
        }

        $session = $this->makeSession('EncTest', ['encrypt' => true]);
        $this->setPrivate($session, 'encrypt_library', PHP_Sessions::LIBSODIUM);
        $sid = $this->getPrivate($session, 'session_id');

        $enc  = $this->callPrivate($session, 'encrypt', [json_encode(['y' => 2]), $sid]);
        $data = base64_decode($enc['data'], true);
        $data[0] = $data[0] ^ "\xFF";

        $result = $session->decrypt(
            base64_encode($data),
            $sid,
            $enc['key_salt'],
            $enc['nonce'],
            null
        );

        self::assertFalse($result);
        unset($session);
    }

    // -------------------------------------------------------------------------
    // Key derivation
    // -------------------------------------------------------------------------

    #[Test]
    public function deriveSessionKeyThrowsWhenSecretIsTooShort(): void
    {
        $session = $this->makeSession('EncTest', ['encrypt' => true]);
        $this->setPrivate($session, 'app_secret', 'short'); // < 32 chars

        $this->expectException(Exception::class);
        $this->expectExceptionCode(5);

        $this->callPrivate($session, 'derive_session_key', [
            'test_session_id',
            str_repeat('x', 32),
        ]);
        unset($session);
    }

    #[Test]
    public function deriveSessionKeyProducesDifferentKeysForDifferentSalts(): void
    {
        $session = $this->makeSession('EncTest', ['encrypt' => true]);
        $salt1   = random_bytes(32);
        $salt2   = random_bytes(32);
        $sid     = 'test_id';

        $key1 = $this->callPrivate($session, 'derive_session_key', [$sid, $salt1]);
        $key2 = $this->callPrivate($session, 'derive_session_key', [$sid, $salt2]);

        self::assertNotSame($key1, $key2);
        unset($session);
    }

    #[Test]
    public function deriveSessionKeyIsDeterministicForSameInputs(): void
    {
        $session = $this->makeSession('EncTest', ['encrypt' => true]);
        $salt    = random_bytes(32);
        $sid     = 'deterministic_test';

        $key1 = $this->callPrivate($session, 'derive_session_key', [$sid, $salt]);
        $key2 = $this->callPrivate($session, 'derive_session_key', [$sid, $salt]);

        self::assertSame($key1, $key2);
        unset($session);
    }
}
