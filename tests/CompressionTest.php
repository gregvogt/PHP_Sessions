<?php

declare(strict_types=1);

namespace Redux\Tests;

use PHPUnit\Framework\Attributes\Test;

/**
 * Unit-level tests for the compress() / decompress() internals.
 *
 * Both methods are private and accessed via Reflection.
 *
 * Tests cover:
 *  - Compress → decompress round-trip for compressible data
 *  - Incompressible data returned unchanged (compress() falls through)
 *  - decompress() falls back to valid-JSON pass-through
 *  - decompress() returns false on genuinely unprocessable input
 *  - Compress+Encrypt interaction (no base64 wrapper when encrypt is on)
 *  - End-to-end session round-trip with compress=true
 */
class CompressionTest extends SessionTestCase
{
    // -------------------------------------------------------------------------
    // compress() / decompress() round-trip
    // -------------------------------------------------------------------------

    #[Test]
    public function compressDecompressRoundTripForRepetitiveData(): void
    {
        $session = $this->makeSession('CmpTest', ['compress' => true]);
        // Highly repetitive data compresses well.
        $data = json_encode(['x' => str_repeat('abcdefgh', 200)]);

        $compressed   = $this->callPrivate($session, 'compress',   [$data]);
        $decompressed = $this->callPrivate($session, 'decompress', [$compressed]);

        self::assertSame($data, $decompressed);
        unset($session);
    }

    #[Test]
    public function compressReturnsSmallerOutputForRepetitiveData(): void
    {
        $session = $this->makeSession('CmpTest', ['compress' => true]);
        $data    = json_encode(['z' => str_repeat('aaaa', 500)]);

        $compressed = $this->callPrivate($session, 'compress', [$data]);

        // When compress is ON and encryption is OFF, output is base64-encoded gzip.
        // The raw gzip bytes are smaller; base64 adds ~33 % overhead, but for
        // 2 000+ identical bytes the net result is still smaller.
        self::assertIsString($compressed);
        self::assertLessThan(strlen($data), strlen($compressed));
        unset($session);
    }

    #[Test]
    public function compressIncompressibleDataReturnsOriginal(): void
    {
        // Very small payloads don't compress — compress() returns input unchanged.
        $session = $this->makeSession('CmpTest', ['compress' => true]);
        $data    = json_encode(['a' => 1]);

        $compressed   = $this->callPrivate($session, 'compress',   [$data]);
        $decompressed = $this->callPrivate($session, 'decompress', [$compressed]);

        self::assertSame($data, $decompressed);
        unset($session);
    }

    // -------------------------------------------------------------------------
    // decompress() fallbacks
    // -------------------------------------------------------------------------

    #[Test]
    public function decompressPassesThroughValidJsonUnchanged(): void
    {
        // When compress() found no benefit it returns the original JSON string.
        // decompress() must handle this gracefully via the json_validate() path.
        $session  = $this->makeSession('CmpTest', ['compress' => true]);
        $jsonData = json_encode(['key' => 'value', 'num' => 99]);

        $result = $this->callPrivate($session, 'decompress', [$jsonData]);

        self::assertSame($jsonData, $result);
        unset($session);
    }

    #[Test]
    public function decompressReturnsFalseForUnprocessableInput(): void
    {
        // Not valid base64, not valid gzip, not valid JSON — decompress() returns false.
        $session = $this->makeSession('CmpTest', ['compress' => true]);

        $result = $this->callPrivate($session, 'decompress', ['!!!not_base64_or_json!!!']);

        self::assertFalse($result);
        unset($session);
    }

    // -------------------------------------------------------------------------
    // compress() + encrypt() interaction
    // -------------------------------------------------------------------------

    #[Test]
    public function compressWithEncryptionSkipsBase64Wrapping(): void
    {
        // When encrypt is ON, compress() returns raw gzip bytes (not base64-wrapped)
        // so that the encrypt layer can consume them directly.
        $session = $this->makeSession('CmpTest', ['compress' => true, 'encrypt' => true]);
        $this->setPrivate($session, 'encrypt', true); // ensure flag is set

        $data       = json_encode(['z' => str_repeat('b', 500)]);
        $compressed = $this->callPrivate($session, 'compress', [$data]);

        // The result should be raw bytes — base64_decode on a base64 string gives
        // a shorter valid string; raw gzip bytes are usually not valid base64.
        // The simplest assertion: gzdecode of the result restores the original.
        $decoded = @gzdecode($compressed);
        if ($decoded !== false) {
            self::assertSame($data, $decoded);
        } else {
            // Incompressible small payloads: compress() returned the original.
            self::assertSame($data, $compressed);
        }
        unset($session);
    }

    // -------------------------------------------------------------------------
    // End-to-end session round-trip with compress=true
    // -------------------------------------------------------------------------

    #[Test]
    public function compressedSessionRoundTripPreservesData(): void
    {
        $_COOKIE = [];
        $s1 = $this->makeSession('CmpTest', ['compress' => true]);
        $_SESSION['payload'] = str_repeat('hello world ', 50);
        $sid  = $_COOKIE['CmpTest'];
        $csrf = $_COOKIE['CmpTest_csrf'];
        unset($s1);

        $_COOKIE = ['CmpTest' => $sid, 'CmpTest_csrf' => $csrf];
        unset($_SESSION);
        $s2 = $this->makeSession('CmpTest', ['compress' => true]);

        self::assertSame(str_repeat('hello world ', 50), $_SESSION['payload'] ?? null);
        unset($s2);
    }
}
