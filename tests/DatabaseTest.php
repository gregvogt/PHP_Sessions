<?php

declare(strict_types=1);

namespace Redux\Tests;

use PDO;
use PDOException;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use Redux\PHP_Sessions;

/**
 * Integration tests for the MySQL/MariaDB storage backend.
 *
 * Requirements:
 *   MariaDB at 127.0.0.1:3306
 *   Database  : ClaudeDB
 *   User/Pass : root / Claude
 *
 * Each test works against a uniquely-named table (DBT_<8-hex-chars>) that is
 * dropped in tearDown, leaving no artefacts behind between runs.
 *
 * If the database is unreachable the entire suite is skipped — not failed.
 *
 * Covers:
 *  - Table auto-creation on first connection
 *  - Fallback to filesystem on bad credentials
 *  - Session row inserted into DB on create()
 *  - SESSION_INFO.STORAGE reports DATABASE
 *  - No FS file written when DB is primary (no redundancy)
 *  - Round-trip persistence across all 4 encrypt × compress combos
 *  - SESSION_INFO envelope population on DB path
 *  - access_count incremented in DB on each open
 *  - Multiple-request update path (STORAGE_UPD)
 *  - destroy() removes DB row; destroyed credentials rejected
 *  - regenerate_id() swaps old row for new on DB path
 *  - Redundancy mode: DB + FS both written; DB remains primary
 *  - Garbage collection deletes expired DB rows
 *  - Wrong CSRF causes exception on DB path
 *  - Encrypted session_data stored as opaque ciphertext (nonce + key_salt set)
 *  - Corrupted DB session_data triggers graceful fallback to new FS session
 *  - Tampered encrypted ciphertext triggers graceful fallback to new FS session
 */
class DatabaseTest extends SessionTestCase
{
    // -------------------------------------------------------------------------
    // Connection details — update here if the container moves
    // -------------------------------------------------------------------------

    private const DB_HOST = '127.0.0.1';
    private const DB_PORT = 3306;
    private const DB_NAME = 'ClaudeDB';
    private const DB_USER = 'root';
    private const DB_PASS = 'Claude';

    // -------------------------------------------------------------------------
    // Per-test state
    // -------------------------------------------------------------------------

    /** Unique table-prefix; satisfies /^[A-Za-z_][A-Za-z0-9_]*$/, max 64 chars. */
    protected string $dbPrefix;

    /** Direct PDO handle for assertions — bypasses PHP_Sessions entirely. */
    private ?PDO $db = null;

    // -------------------------------------------------------------------------
    // PHPUnit lifecycle
    // -------------------------------------------------------------------------

    protected function setUp(): void
    {
        parent::setUp();

        // "DBT_" + 8 lower-hex chars = "DBT_a1b2c3d4" (12 chars, well within 64).
        $this->dbPrefix = 'DBT_' . bin2hex(random_bytes(4));

        try {
            $dsn      = sprintf(
                'mysql:host=%s;port=%d;dbname=%s;charset=utf8mb4;connect_timeout=3',
                self::DB_HOST,
                self::DB_PORT,
                self::DB_NAME
            );
            $this->db = new PDO($dsn, self::DB_USER, self::DB_PASS, [
                PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
            ]);
        } catch (PDOException $e) {
            $this->markTestSkipped(sprintf(
                'MariaDB not reachable at %s:%d — skipping DB tests. (%s)',
                self::DB_HOST,
                self::DB_PORT,
                $e->getMessage()
            ));
        }
    }

    protected function tearDown(): void
    {
        if ($this->db instanceof PDO) {
            // Drop the auto-created session table so nothing leaks between tests.
            $this->db->exec(sprintf(
                'DROP TABLE IF EXISTS `%s`.`%s`',
                self::DB_NAME,
                $this->dbPrefix
            ));
            $this->db = null;
        }
        parent::tearDown();
    }

    // -------------------------------------------------------------------------
    // Private helpers
    // -------------------------------------------------------------------------

    /** MySQL credentials array for the PHP_Sessions $options parameter. */
    private function dbCredentials(): array
    {
        return [
            'host'     => self::DB_HOST,
            'db_name'  => self::DB_NAME,
            'username' => self::DB_USER,
            'password' => self::DB_PASS,
        ];
    }

    /**
     * Create a PHP_Sessions instance wired to the DB.
     * $extraOptions are merged on top of mysql_credentials (and fs_location
     * is always provided by the parent makeSession() call).
     */
    private function makeDbSession(array $extraOptions = []): PHP_Sessions
    {
        return $this->makeSession(
            $this->dbPrefix,
            array_merge(['mysql_credentials' => $this->dbCredentials()], $extraOptions)
        );
    }

    /** Fetch one DB row by session_id, or false if the row does not exist. */
    private function findRow(string $session_id): array|false
    {
        $stmt = $this->db->prepare(sprintf(
            'SELECT * FROM `%s`.`%s` WHERE session_id = :sid',
            self::DB_NAME,
            $this->dbPrefix
        ));
        $stmt->execute([':sid' => $session_id]);
        return $stmt->fetch(PDO::FETCH_ASSOC);
    }

    /** Return true when the test table exists in the database. */
    private function tableExists(): bool
    {
        $stmt = $this->db->prepare(
            "SELECT COUNT(*) FROM information_schema.tables
             WHERE table_schema = :schema AND table_name = :name"
        );
        $stmt->execute([':schema' => self::DB_NAME, ':name' => $this->dbPrefix]);
        return (bool) $stmt->fetchColumn();
    }

    /** Backdate a row's last_access by $seconds seconds via direct SQL. */
    private function backdateRow(string $session_id, int $seconds): void
    {
        $stmt = $this->db->prepare(sprintf(
            'UPDATE `%s`.`%s`
             SET last_access = DATE_SUB(NOW(), INTERVAL :secs SECOND)
             WHERE session_id = :sid',
            self::DB_NAME,
            $this->dbPrefix
        ));
        $stmt->execute([':secs' => $seconds, ':sid' => $session_id]);
    }

    // -------------------------------------------------------------------------
    // Connection & table auto-creation
    // -------------------------------------------------------------------------

    #[Test]
    public function tableIsAutoCreatedOnFirstConnection(): void
    {
        $s = $this->makeDbSession();
        unset($s);
        self::assertTrue(
            $this->tableExists(),
            "Expected table {$this->dbPrefix} to be created automatically on first connection"
        );
    }

    #[Test]
    public function badCredentialsFallBackToFilesystem(): void
    {
        // Wrong password → PDO throws → connection = false → FS fallback.
        $s = $this->makeSession($this->dbPrefix, [
            'mysql_credentials' => [
                'host'     => self::DB_HOST,
                'db_name'  => self::DB_NAME,
                'username' => self::DB_USER,
                'password' => 'definitely_wrong_password_xyz',
            ],
        ]);
        self::assertSame('FILESYSTEM', $_SESSION['SESSION_INFO']['STORAGE'] ?? 'NONE');
        unset($s);
    }

    // -------------------------------------------------------------------------
    // Session creation on the DB path
    // -------------------------------------------------------------------------

    #[Test]
    public function sessionRowIsInsertedIntoDatabase(): void
    {
        $_COOKIE = [];
        $s   = $this->makeDbSession();
        $sid = $_COOKIE[$this->dbPrefix];
        unset($s);

        $row = $this->findRow($sid);
        self::assertNotFalse($row, 'Expected a row for the newly created session');
        self::assertSame($sid, $row['session_id']);
    }

    #[Test]
    public function storageInfoReportsDatabaseWhenDbIsConnected(): void
    {
        $s = $this->makeDbSession();
        self::assertSame('DATABASE', $_SESSION['SESSION_INFO']['STORAGE'] ?? 'NONE');
        unset($s);
    }

    #[Test]
    public function noFilesystemFileWrittenWhenDbIsPrimary(): void
    {
        // Without redundancy, PUT and UPD skip the FS write; the temp dir must be empty.
        $_COOKIE = [];
        $s = $this->makeDbSession();
        unset($s);

        $files = $this->getSessionFiles($this->dbPrefix);
        self::assertCount(0, $files, 'No FS file should be written when DB is primary (no redundancy)');
    }

    // -------------------------------------------------------------------------
    // Round-trip persistence — all 4 encrypt × compress combos
    // -------------------------------------------------------------------------

    #[Test]
    #[DataProvider('encryptCompressCombos')]
    public function roundTripPreservesDataOnDbPath(bool $encrypt, bool $compress): void
    {
        $_COOKIE = [];
        $opts = ['encrypt' => $encrypt, 'compress' => $compress];

        $s1 = $this->makeDbSession($opts);
        $_SESSION['name']   = 'alice';
        $_SESSION['score']  = 99;
        $_SESSION['nested'] = ['x' => [1, 2, 3]];
        $sid  = $_COOKIE[$this->dbPrefix];
        $csrf = $_COOKIE[$this->dbPrefix . '_csrf'];
        unset($s1);

        $_COOKIE = [$this->dbPrefix => $sid, $this->dbPrefix . '_csrf' => $csrf];
        unset($_SESSION);
        $s2 = $this->makeDbSession($opts);

        self::assertSame('alice',     $_SESSION['name']        ?? null);
        self::assertSame(99,          $_SESSION['score']       ?? null);
        self::assertSame([1, 2, 3],   $_SESSION['nested']['x'] ?? null);
        self::assertSame('DATABASE',  $_SESSION['SESSION_INFO']['STORAGE'] ?? 'NONE');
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
    // SESSION_INFO envelope on the DB path
    // -------------------------------------------------------------------------

    #[Test]
    public function sessionInfoEnvelopeIsFullyPopulatedOnDbPath(): void
    {
        $s = $this->makeDbSession();
        self::assertArrayHasKey('SESSION_INFO', $_SESSION);
        $info = $_SESSION['SESSION_INFO'];
        self::assertArrayHasKey('ID',           $info);
        self::assertArrayHasKey('CSRF',         $info);
        self::assertArrayHasKey('ACCESS_COUNT', $info);
        self::assertArrayHasKey('LAST_ACCESS',  $info);
        self::assertSame('DATABASE', $info['STORAGE']);
        unset($s);
    }

    #[Test]
    public function accessCountIncrementsInDatabaseOnEachOpen(): void
    {
        $_COOKIE = [];
        $s1 = $this->makeDbSession();
        $sid  = $_COOKIE[$this->dbPrefix];
        $csrf = $_COOKIE[$this->dbPrefix . '_csrf'];
        unset($s1);

        $_COOKIE = [$this->dbPrefix => $sid, $this->dbPrefix . '_csrf' => $csrf];
        unset($_SESSION);
        $s2 = $this->makeDbSession();
        unset($s2);

        // validate_session bumps access_count on each open: create=0, open1→1, open2→2.
        $row = $this->findRow($sid);
        self::assertGreaterThanOrEqual(2, (int) ($row['access_count'] ?? 0));
    }

    // -------------------------------------------------------------------------
    // Update path (STORAGE_UPD across multiple requests)
    // -------------------------------------------------------------------------

    #[Test]
    public function sessionDataUpdatedInDbOnSubsequentRequests(): void
    {
        $_COOKIE = [];
        $s1 = $this->makeDbSession();
        $_SESSION['counter'] = 1;
        $sid  = $_COOKIE[$this->dbPrefix];
        $csrf = $_COOKIE[$this->dbPrefix . '_csrf'];
        unset($s1);

        $_COOKIE = [$this->dbPrefix => $sid, $this->dbPrefix . '_csrf' => $csrf];
        unset($_SESSION);
        $s2 = $this->makeDbSession();
        self::assertSame(1, $_SESSION['counter'] ?? null, 'First write must survive round-trip');
        $_SESSION['counter'] = 99;
        unset($s2);

        $_COOKIE = [$this->dbPrefix => $sid, $this->dbPrefix . '_csrf' => $csrf];
        unset($_SESSION);
        $s3 = $this->makeDbSession();
        self::assertSame(99, $_SESSION['counter'] ?? null, 'Updated value must survive round-trip');
        unset($s3);
    }

    // -------------------------------------------------------------------------
    // destroy() on the DB path
    // -------------------------------------------------------------------------

    #[Test]
    public function destroyRemovesDatabaseRow(): void
    {
        $_COOKIE = [];
        $s   = $this->makeDbSession();
        $sid = $_COOKIE[$this->dbPrefix];
        $s->destroy();
        unset($s);

        self::assertFalse($this->findRow($sid), 'destroy() must delete the DB row');
    }

    #[Test]
    public function destroyedDbSessionCredentialsAreRejected(): void
    {
        $s    = $this->makeDbSession();
        $sid  = $_COOKIE[$this->dbPrefix];
        $csrf = $_COOKIE[$this->dbPrefix . '_csrf'];
        $s->destroy();
        unset($s);

        // Re-present the now-deleted credentials — both DB and FS checks fail.
        $_COOKIE = [$this->dbPrefix => $sid, $this->dbPrefix . '_csrf' => $csrf];
        unset($_SESSION);

        $this->expectException(\Exception::class);
        $this->suppressHeaders();
        try {
            new PHP_Sessions($this->dbPrefix, [
                'fs_location'       => $this->testDir,
                'mysql_credentials' => $this->dbCredentials(),
            ]);
        } finally {
            $this->restoreHeaders();
        }
    }

    // -------------------------------------------------------------------------
    // regenerate_id() on the DB path
    // -------------------------------------------------------------------------

    #[Test]
    public function regenerateIdRemovesOldRowAndCreatesNewOnDbPath(): void
    {
        $_COOKIE = [];
        $s     = $this->makeDbSession();
        $oldId = $_COOKIE[$this->dbPrefix];
        $newId = $s->regenerate_id();
        self::assertIsString($newId);
        unset($s); // __destruct writes new session to DB

        self::assertFalse(
            $this->findRow($oldId),
            'Old DB row must be removed after regenerate_id()'
        );
        self::assertNotFalse(
            $this->findRow($newId),
            'New DB row must exist after regenerate_id() + __destruct write'
        );
    }

    #[Test]
    public function regenerateIdPreservesPayloadOnDbPath(): void
    {
        $s = $this->makeDbSession();
        $_SESSION['user'] = 'carol';
        $_SESSION['role'] = 'admin';
        $s->regenerate_id();
        self::assertSame('carol', $_SESSION['user'] ?? null);
        self::assertSame('admin', $_SESSION['role'] ?? null);
        unset($s);
    }

    // -------------------------------------------------------------------------
    // Redundancy mode (DB primary + FS mirror)
    // -------------------------------------------------------------------------

    #[Test]
    public function redundancyModeWritesBothDbAndFilesystem(): void
    {
        $_COOKIE = [];
        $s   = $this->makeDbSession(['redundancy' => true]);
        $sid = $_COOKIE[$this->dbPrefix];

        // storage_interface_put() writes FS even when DB succeeds, because
        // $this->session_redundancy is true.
        $fsFile = $this->testDir . DIRECTORY_SEPARATOR . $this->dbPrefix . '_' . $sid;
        self::assertFileExists($fsFile, 'FS file must exist in redundancy mode after create()');
        self::assertNotFalse($this->findRow($sid), 'DB row must also exist in redundancy mode');
        unset($s);
    }

    #[Test]
    public function redundancyModeStorageIsDatabaseNotFilesystem(): void
    {
        // DB remains the primary read source even with redundancy enabled.
        $s = $this->makeDbSession(['redundancy' => true]);
        self::assertSame('DATABASE', $_SESSION['SESSION_INFO']['STORAGE'] ?? 'NONE');
        unset($s);
    }

    // -------------------------------------------------------------------------
    // Garbage collection on the DB path
    // -------------------------------------------------------------------------

    #[Test]
    public function gcDeletesExpiredDbRows(): void
    {
        // 100 % GC probability; MAX_LIFETIME = 1 second.
        $gcOpts = ['gc_options' => ['PROBABILITY' => 1, 'DIVISOR' => 1, 'MAX_LIFETIME' => 1]];

        // Request 1 — create the "old" session that will be expired.
        $_COOKIE = [];
        $s1  = $this->makeDbSession($gcOpts);
        $sid = $_COOKIE[$this->dbPrefix];
        unset($s1);

        // Wind the clock back 10 s so the row appears expired to gc().
        $this->backdateRow($sid, 10);

        // Request 2 — create a fresh session on the same table, then call gc()
        // directly so we can capture the result without waiting for __destruct.
        $_COOKIE = [];
        $s2     = $this->makeDbSession($gcOpts);
        $result = $this->callPrivate($s2, 'gc', [1]);
        unset($s2);

        self::assertFalse($this->findRow($sid), 'Expired DB row must be deleted by gc()');
        self::assertGreaterThanOrEqual(1, $result, 'gc() must report ≥ 1 collected row');
    }

    // -------------------------------------------------------------------------
    // CSRF mismatch on the DB path
    // -------------------------------------------------------------------------

    #[Test]
    public function wrongCsrfOnDbPathCausesException(): void
    {
        $_COOKIE = [];
        $s   = $this->makeDbSession();
        $sid = $_COOKIE[$this->dbPrefix];
        unset($s);

        // Hex-valid but wrong CSRF — DB WHERE-clause rejects it; FS file absent.
        $_COOKIE = [$this->dbPrefix => $sid, $this->dbPrefix . '_csrf' => str_repeat('0', 128)];
        unset($_SESSION);

        $this->expectException(\Exception::class);
        $this->suppressHeaders();
        try {
            new PHP_Sessions($this->dbPrefix, [
                'fs_location'       => $this->testDir,
                'mysql_credentials' => $this->dbCredentials(),
            ]);
        } finally {
            $this->restoreHeaders();
        }
    }

    // -------------------------------------------------------------------------
    // Encrypted sessions on the DB path
    // -------------------------------------------------------------------------

    #[Test]
    public function encryptedDbSessionDataIsStoredAsCiphertext(): void
    {
        $_COOKIE = [];
        $s   = $this->makeDbSession(['encrypt' => true]);
        $sid = $_COOKIE[$this->dbPrefix];

        // The row is inserted during create() — readable immediately, before __destruct.
        $row = $this->findRow($sid);
        self::assertNotFalse($row);

        // session_data must be opaque base64-encoded ciphertext, not plaintext JSON.
        self::assertFalse(
            json_validate((string) $row['session_data']),
            'Encrypted session_data must not be readable JSON'
        );
        self::assertNotEmpty($row['nonce'],    'nonce must be stored for encrypted sessions');
        self::assertNotEmpty($row['key_salt'], 'key_salt must be stored for encrypted sessions');
        unset($s);
    }

    // -------------------------------------------------------------------------
    // Graceful fallback when DB data is corrupt
    // -------------------------------------------------------------------------

    #[Test]
    public function corruptedDbSessionDataFallsBackToFreshFilesystemSession(): void
    {
        // When session_data in the DB is unreadable, open() falls back to
        // creating a brand-new session on the filesystem.  No exception is thrown;
        // the old session ID is simply abandoned.
        $_COOKIE = [];
        $s1  = $this->makeDbSession();
        $sid  = $_COOKIE[$this->dbPrefix];
        $csrf = $_COOKIE[$this->dbPrefix . '_csrf'];
        unset($s1);

        // Overwrite session_data with garbage that cannot be JSON-decoded.
        $stmt = $this->db->prepare(sprintf(
            "UPDATE `%s`.`%s` SET session_data = 'not{{valid{{json' WHERE session_id = :sid",
            self::DB_NAME,
            $this->dbPrefix
        ));
        $stmt->execute([':sid' => $sid]);

        $_COOKIE = [$this->dbPrefix => $sid, $this->dbPrefix . '_csrf' => $csrf];
        unset($_SESSION);
        // Must NOT throw — the system degrades to a fresh FS session.
        $s2     = $this->makeDbSession();
        $newSid = $_COOKIE[$this->dbPrefix];

        self::assertNotEquals($sid, $newSid, 'Corrupt DB data must result in a new session ID');
        self::assertSame(
            'FILESYSTEM',
            $_SESSION['SESSION_INFO']['STORAGE'] ?? 'NONE',
            'Fallback session must be stored on the filesystem'
        );
        unset($s2);
    }

    #[Test]
    public function tamperedEncryptedDbCiphertextFallsBackToFreshFilesystemSession(): void
    {
        // Flipping a byte in the ciphertext breaks Sodium/GCM AEAD authentication.
        // The decrypt() call returns false, and open() degrades identically to the
        // plaintext-corruption case above.
        $_COOKIE = [];
        $s1  = $this->makeDbSession(['encrypt' => true]);
        $sid  = $_COOKIE[$this->dbPrefix];
        $csrf = $_COOKIE[$this->dbPrefix . '_csrf'];
        unset($s1);

        $row  = $this->findRow($sid);
        $data = base64_decode((string) $row['session_data'], true);
        // XOR byte 5 to corrupt the AEAD-protected body.
        $data[5] = $data[5] ^ "\xFF";

        $stmt = $this->db->prepare(sprintf(
            'UPDATE `%s`.`%s` SET session_data = :data WHERE session_id = :sid',
            self::DB_NAME,
            $this->dbPrefix
        ));
        $stmt->execute([':data' => base64_encode($data), ':sid' => $sid]);

        $_COOKIE = [$this->dbPrefix => $sid, $this->dbPrefix . '_csrf' => $csrf];
        unset($_SESSION);
        $s2     = $this->makeDbSession(['encrypt' => true]);
        $newSid = $_COOKIE[$this->dbPrefix];

        self::assertNotEquals($sid, $newSid, 'Tampered ciphertext must result in a new session ID');
        self::assertSame(
            'FILESYSTEM',
            $_SESSION['SESSION_INFO']['STORAGE'] ?? 'NONE',
            'Fallback from tampered ciphertext must land on the filesystem'
        );
        unset($s2);
    }
}
