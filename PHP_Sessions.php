<?php

declare(strict_types=1);

/*
Copyright (C) 2023, 2024 Greg Vogt

This file is derived from Redux. Specifically rebuilt to be a standalone
drop-in for any PHP based project. Thus, the following license will remain
the same.

Sessions is free software: you can redistribute it and/or modify it under
the terms of the GNU General Public License as published by the
Free Software Foundation, either version 3 of the License,
or (at your option) any later version.

Sessions is distributed in the hope that it will be useful, but
WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
GNU General Public License for more details.

You should have received a copy of the GNU General Public License
along with Sessions. If not, see <https://www.gnu.org/licenses/>.
*/

namespace Redux;

use Exception;
use PDO;

interface PHP_Sessions_Interface
{
}

class PHP_Sessions implements PHP_Sessions_Interface
{
    // PSR-12: constants before properties, grouped by visibility.

    public const LIBOPENSSL = 0;
    public const LIBSODIUM  = 1;

    public const STORAGE_PUT = 0;
    public const STORAGE_GET = 1;
    public const STORAGE_REM = 2;
    public const STORAGE_UPD = 3;

    public const LOG_CRIT = 0;
    public const LOG_WARN = 1;
    public const LOG_INFO = 2;
    public const LOG_DBUG = 3;

    public const AUTHORITY_DB = 0;
    public const AUTHORITY_FS = 1;

    public const PHP_STDOUT = 'php://stdout';
    public const PHP_STDERR = 'php://stderr';

    // Database connection parameters.
    private string $host     = '';
    private string $db_name  = '';
    private string $username = '';
    private string $password = '';
    /** @var PDO|false|null */
    private mixed $connection = null;

    private bool $filesystem = true;

    private bool   $encrypt               = false;
    private int    $encrypt_library       = self::LIBOPENSSL;
    private string $encrypt_cipher_method = 'AES-256-GCM';

    private bool        $compress             = false;
    private ?array      $session              = null;
    private ?string     $session_id           = null;
    private string      $session_location     = '';
    private string      $session_prefix       = 'PHP_Sessions';
    private string      $session_data_checksum = '';
    private bool        $session_redundancy   = false;
    private ?array      $session_exists       = null;

    private static int $days_valid   = 30;
    private int        $cookie_expire = 0;

    private array $options    = [];
    private array $gc_options = [];

    private int|bool  $debug      = false;
    private ?string   $app_secret = null;

    // Track ob_start level so destructor only flushes the buffer it pushed.
    private ?int  $ob_level_at_start = null;
    private ?bool $stdoutValid       = null;
    private ?bool $stderrValid       = null;

    /**
     * @throws Exception
     */
    public function __construct(string $prefix = "PHP_Sessions", ?array $options = null)
    {
        // Make sure PHP's built-in manager is off.
        if (PHP_SESSION_ACTIVE === session_status())
            @session_destroy();

        // Check if we have options from __construct or environment; if neither set default.
        // Booleans go through filter_var so env strings like "false", "0", "off", "no"
        // resolve correctly — plain (bool) casts on a non-empty string yield true.
        $options = $options ?? [];

        $this->options = [
            'encrypt'           => $this->resolve_bool_option($options, 'encrypt',    'SESSIONS_ENCRYPT',    false),
            'debug'             => $this->resolve_debug_option($options,              'SESSIONS_DEBUG',      false),
            'compress'          => $this->resolve_bool_option($options, 'compress',   'SESSIONS_COMPRESS',   false),
            'redundancy'        => $this->resolve_bool_option($options, 'redundancy', 'SESSIONS_REDUNDANCY', false),
            'fs_location'       => (!empty($options['fs_location']))
                ? $options['fs_location']
                : (getenv('SESSIONS_FS_LOCATION')
                    ? $this->clean_env_vars((string) getenv('SESSIONS_FS_LOCATION'))
                    : sys_get_temp_dir()),
            'cookie_expire_day' => (!empty($options['cookie_expire_day']))
                ? (int) $options['cookie_expire_day']
                : (getenv('SESSIONS_COOKIE_EXPIRE_DAY')
                    ? (int) $this->clean_env_vars((string) getenv('SESSIONS_COOKIE_EXPIRE_DAY'))
                    : self::$days_valid),
            'mysql_credentials' => (!empty($options['mysql_credentials']))
                ? $options['mysql_credentials']
                : (getenv('MYSQL_HOSTNAME') ? [
                    'host'     => $this->clean_env_vars((string) getenv('MYSQL_HOSTNAME')),
                    'db_name'  => $this->clean_env_vars((string) getenv('MYSQL_DB_NAME')),
                    'username' => $this->clean_env_vars((string) getenv('MYSQL_USERNAME')),
                    'password' => $this->clean_env_vars((string) getenv('MYSQL_USER_PASSWORD')),
                ] : false),
            'gc_options'        => (!empty($options['gc_options'])) ? $options['gc_options'] : [
                'PROBABILITY'  => 1,
                'DIVISOR'      => 100,
                'MAX_LIFETIME' => 1440,
            ],
            'cookie_secure'     => array_key_exists('cookie_secure', $options)
                ? (bool) $options['cookie_secure']
                : (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off'),
            'cookie_samesite'   => (!empty($options['cookie_samesite'])) ? $options['cookie_samesite'] : 'Lax',
            'cookie_path'       => (!empty($options['cookie_path']))     ? $options['cookie_path']     : '/',
            'cookie_domain'     => (!empty($options['cookie_domain']))   ? $options['cookie_domain']   : '',
        ];

        // Clamp cookie lifetime to something reasonable (1 day .. ~10 years).
        $this->options['cookie_expire_day'] = max(1, min(3650, (int) $this->options['cookie_expire_day']));

        if ($this::LOG_DBUG === $this->options['debug']) {
            // Buffer early debug output so it doesn't land before cookies/headers.
            $this->ob_level_at_start = ob_get_level();
            ob_start();
        }

        // Default is PHP_Sessions, but can be changed when invoked.
        $this->session_prefix = $prefix;

        // Default is likely the host system's temp folder.
        // Windows: C:\Windows\Temp
        // Linux and MacOS: /tmp
        // Canonicalize to prevent ambiguous/user-writable paths from bleeding into
        // session file operations; fall back to sys_get_temp_dir() on failure.
        $resolved_fs_location = realpath($this->options['fs_location']);
        if ($resolved_fs_location === false || !is_dir($resolved_fs_location)) {
            $this->logger($this::LOG_WARN, sprintf(
                "fs_location %s could not be resolved to a valid directory; falling back to %s",
                $this->options['fs_location'],
                sys_get_temp_dir()
            ));
            $resolved_fs_location = sys_get_temp_dir();
        }
        $this->session_location = $resolved_fs_location;

        // Make sure no funny business is happening; also length-bound to satisfy
        // table-name validation on the DB path (see $this->session_prefix use in
        // prepared-but-interpolated queries below).
        if (
            empty($prefix)
            || strlen($prefix) > 64
            || !preg_match('/^[A-Za-z_][A-Za-z0-9_]*$/', $prefix)
        ) {
            $this->session_prefix = "PHP_Sessions";
            $this->logger($this::LOG_WARN, "Session Prefix must match [A-Za-z_][A-Za-z0-9_]{0,63}; got {$prefix}, defaulting to PHP_Sessions");
        }

        $this->debug = $this->options['debug'];

        // Cache once; getenv is not free and APP_SECRET is immutable for the process.
        $fetched_secret = getenv('APP_SECRET');
        if ($fetched_secret !== false) $this->app_secret = $fetched_secret;

        if ($this->debug)
            $this->logger($this::LOG_INFO, "==== DEBUG ENABLED ====");

        if ($this->options['encrypt']) {
            $this->encrypt = $this->options['encrypt'];

            // Prefer LIBSODIUM if its present
            if (function_exists("sodium_crypto_secretbox")) {
                $this->encrypt_library = $this::LIBSODIUM;
                $this->logger($this::LOG_INFO, "SODIUM is being used as encryption library");
            } else {
                $this->logger($this::LOG_INFO, "OPENSSL is being used as encryption library");
            }
        }

        // Sets cookie expire time for 30 days by default.
        // TODO: Possibly implement option for developer to choose length
        $this->cookie_expire = time() + (86400 * $this->options['cookie_expire_day']);

        if ($this->debug)
            $this->logger($this::LOG_INFO, "Cookie expire set to: {$this->cookie_expire} ({$this::$days_valid} days)");

        // If no credentials have been provided its assumed we want filesystem storage.
        if (!empty($this->options['mysql_credentials']) && is_array($this->options['mysql_credentials'])) {
            $db_name = $this->options['mysql_credentials']['db_name'] ?? "";

            // Database identifiers cannot be parameterized in PDO, so validate
            // strictly before ever interpolating into SQL below.
            if (!is_string($db_name) || !preg_match('/^[A-Za-z_][A-Za-z0-9_]{0,63}$/', $db_name)) {
                $this->logger($this::LOG_WARN, "mysql_credentials.db_name failed identifier validation; disabling database backend");
                $this->connection = false;
            } else {
                $this->db_name = $db_name;

                try {
                    $this->connection = new PDO(
                        vsprintf(
                            'mysql:host=%s;dbname=%s',
                            [
                                $this->options['mysql_credentials']['host'],
                                $this->db_name,
                            ]
                        ),
                        $this->options['mysql_credentials']['username'],
                        $this->options['mysql_credentials']['password']
                    );

                    $this->connection->setAttribute(PDO::ATTR_EMULATE_PREPARES, 1);
                    $this->connection->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
                } catch (\PDOException $e) {
                    $this->logger($this::LOG_WARN, "Building database connection failed with exception: {$e->getCode()}: {$e->getMessage()} on line {$e->getLine()}");
                    // If database connection fails we'll use $connection's status
                    // to force filesystem use later.
                    $this->connection = false;
                }
            }
        }

        $this->session_redundancy = $this->options['redundancy'];

        $this->gc_options = $this->options['gc_options'];

        // If filesystem isnt writable flag $filesystem to false. Use the resolved
        // path so fallbacks to sys_get_temp_dir() are respected.
        if (!is_writable($this->session_location))
            $this->filesystem = false;

        // If database and filesystem have failed we have no path for recovery, so
        // throw an Exception with code 1001 entailing critical failure.
        // $connection is null when no credentials were provided, false when a
        // connection was attempted but failed — both mean "no working database".
        if (false === $this->filesystem && !$this->connection)
            throw new \Exception("All storage methods are unavailable.", 1001);

        // If filesystem is unavailable and session_redundancy is expected, throw 
        // CRIT error.
        if (!$this->filesystem && $this->session_redundancy)
            $this->logger($this::LOG_CRIT, sprintf(
                "Filesystem is not writable but session redundancy is on, please check that %s:%s has write permissions for %s.",
                posix_getpwuid(posix_geteuid())['name'],
                posix_getgrgid(posix_getegid())['name'],
                $this->session_location
            ));

        if ($this->connection) {
            // There's no portable way to check for a table's existence, so we're relying on
            // an error code to create a new table.
            try {
                $this->connection->query("SELECT * FROM {$this->db_name}.{$this->session_prefix} LIMIT 1");
            } catch (\PDOException $e) {
                // If it pops SQLSTATE 42S02 we can create the table; otherwise handle
                // the exception.
                if ("42S02" === $e->errorInfo[0]) {
                    try {
                        $table_created = $this->connection->query("
                            CREATE TABLE {$this->db_name}.{$this->session_prefix}
                            
                            (
                                id CHAR(36) NOT NULL,
                                session_id VARCHAR(64) NOT NULL,
                                session_data BLOB,
                                session_csrf VARCHAR(128) NOT NULL,
                                session_checksum VARCHAR(64) NOT NULL,
                                mac_tag VARCHAR(64) DEFAULT NULL,
                                nonce VARCHAR(64) DEFAULT NULL,
                                key_salt VARCHAR(88) DEFAULT NULL,
                                access_count INT(24) DEFAULT NULL,
                                last_modified DATETIME DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP NOT NULL,
                                last_access DATETIME DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP NOT NULL,
                                created DATETIME DEFAULT CURRENT_TIMESTAMP NOT NULL,
                                PRIMARY KEY (id)
                            );
                        ");

                        if (!$table_created) {
                            $this->logger($this::LOG_WARN, "Table creation failed for unknown reason, falling back to filesystem.");
                            $this->connection = false;
                        }
                    } catch (\PDOException $e) {
                        $this->logger($this::LOG_WARN, "PDOException caught when creating {$this->session_prefix} table: {$e->getCode()}: {$e->getMessage()} on line {$e->getLine()}");

                        // No table no connection
                        $this->connection = false;
                    }
                } else {
                    // TODO: handle exception data
                    $this->logger($this::LOG_WARN, "PDOException caught when creating {$this->session_prefix} table: {$e->getCode()}: {$e->getMessage()} on line {$e->getLine()}");
                    // If table creation failed for any reason we want to fallback to the
                    // filesystem. 
                    $this->connection = false;
                }
            }
        }

        // Make sure our logger has a valid out stream
        if (!is_resource(fopen($this::PHP_STDOUT, "w")))
            $this->stdoutValid = false;

        if (!is_resource(fopen($this::PHP_STDERR, "w")))
            $this->stderrValid = false;

        try {
            if (!$this->open())
                throw new Exception("[{$this->session_prefix}]: Session open failed, likely an access or storage error.");
        } catch (\Exception $e) {
            $this->logger($this::LOG_WARN, sprintf("open() threw: %s on line %d", $e->getMessage(), $e->getLine()));
            throw new Exception("[{$this->session_prefix}]: Session open failed, please enable debug to level 3 for further information.");
        }
    }

    public function validate_session(string $session_id, string $session_csrf): array|false
    {
        $this->trace_entry();

        $session_exist_db = false;

        // Validate ID and update last_access everytime we're called. Update should
        // silently fail if no entry exists
        if ($this->connection) {
            $session_exist_check = $this->connection->prepare("
                SELECT last_modified FROM {$this->db_name}.{$this->session_prefix}
                WHERE session_id = :session_id
                AND session_csrf = :session_csrf;
            ");

            $session_exist_check->bindValue(":session_id", $session_id);
            $session_exist_check->bindValue(":session_csrf", $session_csrf);
            $this->db_execute($session_exist_check, sprintf("%s() session existence check", __FUNCTION__));

            // We only want the SELECT success/failure since UPDATE can return
            // false-y when called in the same second.
            $session_exist_db = $this->connection ? $session_exist_check->fetch(PDO::FETCH_ASSOC) : false;
        }

        // Because we can fallback the filesystem should always be checked in case
        // database comes back 
        $session_file = $this->session_location . DIRECTORY_SEPARATOR . $this->session_prefix . "_" . $session_id;

        $session_exist_fs = (file_exists($session_file) && filesize($session_file) > 0) ? filemtime($session_file) : false;

        // CSRF Check — decode once and retain for the access_count update below.
        $session_fs_data = null;
        if ($session_exist_fs) {
            $session_fs_data = json_decode(file_get_contents($session_file), true);
            $session_fs_csrf = is_array($session_fs_data) ? ($session_fs_data['session_csrf'] ?? "") : "";

            // Constant-time comparison to avoid token-timing oracle.
            if (!is_string($session_fs_csrf) || !hash_equals((string) $session_fs_csrf, $session_csrf)) {
                $session_exist_fs = false;
                $session_fs_data  = null;
            }
        }

        if ($this->connection && $session_exist_db) {
            $update_access_db = $this->connection->prepare("
                UPDATE {$this->db_name}.{$this->session_prefix}
                SET access_count = access_count + 1, last_access = NOW()
                WHERE session_id = :session_id
                AND session_csrf = :session_csrf;
            ");

            $update_access_db->bindValue(":session_id", $session_id);
            $update_access_db->bindValue(":session_csrf", $session_csrf);

            if (!$this->db_execute($update_access_db, sprintf("%s() access count update", __FUNCTION__)))
                $session_exist_db = false;
        }

        if ($this->filesystem && $session_exist_fs) {
            // Reuse the already-decoded data from the CSRF check (no second read).
            $update_access_fs = $session_fs_data;

            if ($update_access_fs) {
                $update_access_fs['access_count'] = $update_access_fs['access_count'] + 1;
                if (!file_put_contents($session_file, json_encode($update_access_fs))) {
                    $this->logger($this::LOG_WARN, sprintf("%s() unable to update access on filesystem.", __FUNCTION__));

                    // Like database, we don't want to introduce further complications
                    $session_exist_fs = false;
                }
            }
        }

        return [
            'DB' => (bool) $session_exist_db,
            'FS' => (bool) $session_exist_fs,
        ];
    }

    // Please note this function DOES NOT check for validity currently, 
    // that should be taken care of elsewhere
    private function authority_sync(int $authority, string $session_id): bool
    {
        $this->trace_entry();

        $session_file = $this->session_location . DIRECTORY_SEPARATOR . $this->session_prefix . "_" . $session_id;

        // If we dont have a database this entire function is useless.
        if (!$this->connection)
            return false;

        // Defer FS read to AUTHORITY_FS only; AUTHORITY_DB doesn't need it and
        // the file may legitimately be missing on a DB-primary session.
        $session_file_contents = null;
        if ($authority === $this::AUTHORITY_FS) {
            if (!is_file($session_file)) {
                $this->logger($this::LOG_WARN, sprintf(
                    "%s() AUTHORITY_FS: no file for session %s, cannot sync.",
                    __FUNCTION__,
                    $session_id
                ));
                return false;
            }
            $session_file_contents = json_decode((string) file_get_contents($session_file), true);
            if (!is_array($session_file_contents)) {
                $this->logger($this::LOG_WARN, sprintf(
                    "%s() AUTHORITY_FS: session file for %s is malformed JSON.",
                    __FUNCTION__,
                    $session_id
                ));
                return false;
            }
        }

        switch ($authority) {
            case $this::AUTHORITY_DB:
                $this->logger($this::LOG_DBUG, "AUTHORITY_DB Called.");

                $session_db_query = $this->connection->prepare("
                        SELECT * FROM {$this->db_name}.{$this->session_prefix}
                        WHERE session_id = :session_id
                    ");

                $session_db_query->bindValue(":session_id", $session_id);
                if (!$this->db_execute($session_db_query, sprintf("%s() AUTHORITY_DB SELECT", __FUNCTION__)))
                    return false;

                $session_db_contents = $session_db_query->fetch(PDO::FETCH_ASSOC);

                if (!is_array($session_db_contents)) {
                    $this->logger($this::LOG_WARN, sprintf(
                        "%s() AUTHORITY_DB: no row for session %s, skipping sync.",
                        __FUNCTION__,
                        $session_id
                    ));
                    return false;
                }

                $data_encode = json_encode([
                    'session_id'       => $session_db_contents['session_id'],
                    'session_csrf'     => $session_db_contents['session_csrf'],
                    'session_data'     => $session_db_contents['session_data'],
                    'session_checksum' => $session_db_contents['session_checksum'] ?? '',
                    'mac_tag'          => $session_db_contents['mac_tag'] ?? '',
                    'nonce'            => $session_db_contents['nonce'] ?? '',
                    'key_salt'         => $session_db_contents['key_salt'] ?? '',
                    'access_count'     => $session_db_contents['access_count'],
                ]);

                $session_file_contents = file_put_contents($session_file, $data_encode);

                if (!$session_file_contents) {
                    $this->logger($this::LOG_WARN, sprintf("%s() was unable to sync database to filesystem. Exiting with failure.", __FUNCTION__));
                    return false;
                }

                return true;
                break;

            case $this::AUTHORITY_FS:
                $this->logger($this::LOG_DBUG, "AUTHORITY_FS Called.");

                // Since ON UPDATE only works if the data is changed we'll need
                // to update it ourselves.
                $session_db_query = $this->connection->prepare("
                        UPDATE {$this->db_name}.{$this->session_prefix}
                        SET session_data = :session_data,
                                session_csrf = :session_csrf,
                                mac_tag = :mac_tag,
                                nonce = :nonce,
                                key_salt = :key_salt,
                                last_modified = NOW()
                        WHERE session_id = :session_id
                    ");

                $session_db_query->bindValue(":session_id", $session_id);
                $session_db_query->bindValue(":session_data", $session_file_contents['session_data']);
                $session_db_query->bindValue(":session_csrf", $session_file_contents['session_csrf']);
                $session_db_query->bindValue(":mac_tag", $session_file_contents['mac_tag'] ?? "");
                $session_db_query->bindValue(":nonce", $session_file_contents['nonce'] ?? "");
                $session_db_query->bindValue(":key_salt", $session_file_contents['key_salt'] ?? "");
                if (!$this->db_execute($session_db_query, sprintf("%s() AUTHORITY_FS UPDATE", __FUNCTION__)))
                    return false;

                return true;
                break;
        }

        // If we get here something went wrong
        return false;
    }

    private function recovery_sync(int $authority, string $session_id): bool
    {
        $this->trace_entry();
        $session_file = $this->session_location . DIRECTORY_SEPARATOR . $this->session_prefix . "_" . $session_id;

        // If we dont have a database this entire function is useless.
        if (!$this->connection)
            return false;

        switch ($authority) {
            case $this::AUTHORITY_DB:
                $session_db_query = $this->connection->prepare("
                    SELECT * FROM {$this->db_name}.{$this->session_prefix}
                    WHERE session_id = :session_id
                ");

                $session_db_query->bindValue(":session_id", $session_id);
                if (!$this->db_execute($session_db_query, sprintf("%s() AUTHORITY_DB SELECT", __FUNCTION__)))
                    return false;

                $session_db_row = $session_db_query->fetch(PDO::FETCH_ASSOC);

                if (!is_array($session_db_row)) {
                    $this->logger($this::LOG_WARN, sprintf(
                        "%s() AUTHORITY_DB: no row for session %s, nothing to recover.",
                        __FUNCTION__,
                        $session_id
                    ));
                    return false;
                }

                // Unset the things we dont really need here
                unset($session_db_row['id']);
                unset($session_db_row['last_modified']);
                unset($session_db_row['last_access']);

                if (!file_put_contents($session_file, json_encode($session_db_row))) {
                    $this->logger($this::LOG_WARN, sprintf(
                        "%s() was unable to create filesystem entry for session: %s",
                        __FUNCTION__,
                        $session_id
                    ));
                    return false;
                }

                break;

            case $this::AUTHORITY_FS:

                break;
        }

        return true;
    }

    public function storage_interface(int $method, string $session_id, ?string $session_csrf = "", ?array $session_data = []): bool|array
    {
        $this->trace_entry();

        // We only really need to call valid_session once per script
        if (!$this->session_exists)
            $this->session_exists = $this->validate_session($session_id, $session_csrf);

        $session_file = $this->session_location . DIRECTORY_SEPARATOR . $this->session_prefix . "_" . $session_id;

        // To avoid an overloaded function, we'll just send off to individual functions
        switch ($method) {
            case $this::STORAGE_PUT:
                if ($this->session_exists['DB'] || $this->session_exists['FS']) {
                    $this->logger($this::LOG_WARN, sprintf("STORAGE_PUT failed, session: %s already exists.", $session_id));
                    return false;
                }

                $session_data_result = $this->storage_interface_put($session_id, $session_file, $session_csrf, $session_data);
                break;

            case $this::STORAGE_GET:
                if (!$this->session_exists['DB'] && !$this->session_exists['FS']) {
                    $this->logger($this::LOG_WARN, sprintf("STORAGE_GET failed, session: %s does not exist.", $session_id));
                    return false;
                }


                $session_data_result = $this->storage_interface_get($session_id, $session_csrf, $session_file);
                break;
            case $this::STORAGE_UPD:
                if (!$this->session_exists['DB'] && !$this->session_exists['FS']) {
                    $this->logger($this::LOG_WARN, sprintf("STORAGE_UPD failed, session %s does not exist.", $session_id));
                    return false;
                }

                $session_data_result = $this->storage_interface_upd($session_id, $session_file, $session_csrf, $session_data);
                break;
            case $this::STORAGE_REM:
                $session_data_result = $this->storage_interface_rem($session_id, $session_file);
                break;
            default:
                $this->logger($this::LOG_WARN, sprintf("%s() received unknown storage method: %d", __FUNCTION__, $method));
                return false;
        }

        // Ensure we're returning an expected value, either array or bool.
        return (!empty($session_data_result) && (is_array($session_data_result) || is_bool($session_data_result))) ? $session_data_result : false;
    }

    private function storage_interface_put(string $session_id, string $session_file, string $session_csrf, array $session_data): bool|array
    {
        $this->trace_entry();

        if (empty($session_data)) {
            $this->logger($this::LOG_CRIT, sprintf(
                "%s\%s() cannot accept empty \$session_data, throwing exception from line %d",
                __CLASS__,
                __FUNCTION__,
                __LINE__
            ), 1002);
        }

        if ($this->connection) {
            $session_data_put = $this->connection->prepare("
                INSERT INTO {$this->db_name}.{$this->session_prefix}
                (id, session_id, session_data, session_csrf, session_checksum, access_count, mac_tag, nonce, key_salt, last_modified, last_access, created) VALUES
                (:id, :session_id, :session_data, :session_csrf, :session_checksum, :access_count, :mac_tag, :nonce, :key_salt, NOW(), NOW(), NOW())
                ");

            $session_data_put->bindValue(':id', $this->generate_uuid_v7());
            $bind_columns = ['session_id', 'session_data', 'session_csrf', 'session_checksum', 'access_count', 'mac_tag', 'nonce', 'key_salt'];
            foreach ($bind_columns as $key) {
                $value = $session_data[$key] ?? "";
                $session_data_put->bindValue(":" . $key, $value, (is_numeric($value) ? PDO::PARAM_INT : PDO::PARAM_STR));
            }

            $this->db_execute($session_data_put, sprintf("%s\\%s() INSERT session %s", __CLASS__, __FUNCTION__, $session_id));
        }

        // If connection is broken fallback to filesystem, or if redundancy is enabled make copy
        if (!$this->connection || $this->session_redundancy) {
            $session_data_put = file_put_contents(
                $session_file,
                json_encode($session_data),
                LOCK_EX
            );
        }

        // To avoid a mess of similar code, we'll just allow get to do our work for us
        return $this->storage_interface_get($session_id, $session_csrf, $session_file);
    }

    private function storage_interface_get(string $session_id, string $session_csrf, string $session_file): array|false
    {
        $this->trace_entry();

        $session_data_result_db = false;
        $session_data_result_fs = false;

        if ($this->connection) {
            $session_data_get = $this->connection->prepare("
                SELECT * FROM {$this->db_name}.{$this->session_prefix}
                WHERE session_id = :session_id
                AND session_csrf = :session_csrf
            ");

            $session_data_get->bindValue(":session_id", $session_id);
            $session_data_get->bindValue(":session_csrf", $session_csrf);

            $this->db_execute($session_data_get, sprintf("%s\\%s() SELECT session %s", __CLASS__, __FUNCTION__, $session_id));

            if ($this->connection) {
                $session_data_result_db = $session_data_get->fetch(PDO::FETCH_ASSOC);

                if (!$session_data_result_db) {
                    $this->logger($this::LOG_WARN, sprintf(
                        "%s\%s() database query for session: %s returned false, falling back to filesystem.",
                        __CLASS__,
                        __FUNCTION__,
                        $session_id
                    ));

                    $this->connection = false;
                }
            }
        }

        if (!$this->connection || empty($session_data_result_db)) {
            if (!is_file($session_file)) {
                $this->logger($this::LOG_WARN, sprintf("%s() no session file on disk for session: %s", __FUNCTION__, $session_id));
                return false;
            }

            $session_data_result_fs = json_decode((string) file_get_contents($session_file), true);

            if (!is_array($session_data_result_fs)) {
                $this->logger($this::LOG_WARN, sprintf("%s() could not decode session file for session: %s", __FUNCTION__, $session_id));
                return false;
            }

            $session_data_result_fs['last_access']   = fileatime($session_file);
            $session_data_result_fs['last_modified'] = filemtime($session_file);
        }

        $session_data_result = !empty($session_data_result_db) ? $session_data_result_db : $session_data_result_fs;

        // Reject records missing any of the mandatory envelope keys. This catches
        // tampered FS JSON where the outer object parses but key names are mangled.
        $required_keys = ['session_id', 'session_csrf', 'session_data'];
        foreach ($required_keys as $required) {
            if (!isset($session_data_result[$required])) {
                $this->logger($this::LOG_WARN, sprintf(
                    "%s\%s() record for %s is missing required key '%s' — treating as corrupt. Encryption: %s",
                    __CLASS__,
                    __FUNCTION__,
                    $session_id,
                    $required,
                    $this->encrypt ? "On" : "Off"
                ));
                return false;
            }
        }

        // Defend against id/csrf mismatch: the filesystem record isn't bound to
        // the request's CSRF the way DB's prepared WHERE-clause is.
        if (!hash_equals((string) $session_data_result['session_id'], $session_id)
            || !hash_equals((string) $session_data_result['session_csrf'], $session_csrf)) {
            $this->logger($this::LOG_WARN, sprintf(
                "%s() id/csrf on stored record does not match request — rejecting.",
                __FUNCTION__
            ));
            return false;
        }

        if ($this->options['encrypt']) {
            $session_data_result['session_data'] = $this->decrypt(
                $session_data_result['session_data'],
                $session_id,
                $session_data_result['key_salt'] ?? "",
                $session_data_result['nonce'] ?? "",
                ($this::LIBOPENSSL == $this->encrypt_library) ? ($session_data_result['mac_tag'] ?? "") : null
            );
        }

        if ($session_data_result['session_data'] && $this->options['compress'])
            $session_data_result['session_data'] = $this->decompress($session_data_result['session_data']);

        // Catch our issue before we start falling through the script
        if (!$session_data_result['session_data']) {
            $this->logger($this::LOG_WARN, sprintf("%s() session data returned false, check logs to identify problem.", __FUNCTION__));
            return false;
        }

        $session_data_decode = json_decode($session_data_result['session_data'], true);

        // An empty array ("[]") is legitimate for a freshly created session, so we
        // only reject outright malformed JSON — is_array + no json error.
        if (!is_array($session_data_decode) || json_last_error() !== JSON_ERROR_NONE) {
            $this->logger($this::LOG_WARN, sprintf(
                "%s() session payload for %s is not valid JSON (code %d); treating as tampered/corrupt.",
                __FUNCTION__,
                $session_id,
                json_last_error()
            ));
            return false;
        }

        $this->logger($this::LOG_DBUG, [
            "FUNC"         => __FUNCTION__,
            "SESSION_ID"   => $session_id,
            "HAS_DATA"     => !empty($session_data_result['session_data']) ? "TRUE" : "FALSE",
            "DECODED_KEYS" => array_keys($session_data_decode),
            "STORAGE"      => (!empty($session_data_result_db) ? "DATABASE" : "FILESYSTEM")
        ]);

        return [
            'SESSION_INFO' => [
                'ID'            => $session_data_result['session_id'],
                'CSRF'          => $session_data_result['session_csrf'],
                'MAC_TAG'       => $session_data_result['mac_tag'] ?? '',
                'CHECKSUM'      => hash('sha256', $session_data_result['session_data']),
                'ACCESS_COUNT'  => (int) ($session_data_result['access_count'] ?? 0),
                'LAST_ACCESS'   => $session_data_result['last_access']   ?? null,
                'LAST_MODIFIED' => $session_data_result['last_modified'] ?? null,
                'STORAGE'       => !empty($session_data_result_db) ? 'DATABASE'
                    : (!empty($session_data_result_fs) ? 'FILESYSTEM' : 'NONE'),
            ],
        ] + $session_data_decode;
    }

    private function storage_interface_rem(string $session_id, string $session_file): bool
    {
        $this->trace_entry();

        $db_ok = true;
        $fs_ok = true;

        if ($this->connection) {
            $stmt = $this->connection->prepare("
                DELETE FROM {$this->db_name}.{$this->session_prefix}
                WHERE session_id = :session_id
            ");
            $stmt->bindValue(":session_id", $session_id);

            $db_ok = $this->db_execute($stmt, sprintf("%s() DELETE session %s", __FUNCTION__, $session_id));
        }

        if (is_file($session_file)) {
            $fs_ok = @unlink($session_file);
            if (!$fs_ok)
                $this->logger($this::LOG_WARN, sprintf("%s() could not unlink %s", __FUNCTION__, $session_file));
        }

        return $db_ok && $fs_ok;
    }

    private function storage_interface_upd(string $session_id, string $session_file, string $session_csrf, array $session_data): bool
    {
        $this->trace_entry();

        if (empty($session_data)) {
            $this->logger($this::LOG_WARN, sprintf("%s got an empty \$session_data array, initializing new array for session: %s", __FUNCTION__, $session_id));
        }

        $session_data = json_encode($session_data);

        $session_checksum = hash("sha256", $session_data);

        if ($this->options['compress'])
            $session_data = $this->compress($session_data);

        if ($this->options['encrypt']) {
            $session_data = $this->encrypt($session_data, $session_id);
            if (false === $session_data) {
                $this->logger($this::LOG_WARN, sprintf("%s() encryption failed for session: %s", __FUNCTION__, $session_id));
                return false;
            }
        }

        $stored_data  = ($this->options['encrypt']) ? $session_data['data']     : $session_data;
        $stored_tag   = ($this->options['encrypt'] && $this::LIBOPENSSL == $this->encrypt_library) ? $session_data['tag'] : "";
        $stored_nonce = ($this->options['encrypt']) ? $session_data['nonce']    : "";
        $stored_salt  = ($this->options['encrypt']) ? $session_data['key_salt'] : "";

        $db_ok = false;
        if ($this->connection) {
            $session_data_upd_db = $this->connection->prepare("
                UPDATE {$this->db_name}.{$this->session_prefix}
                SET session_data = :session_data,
                        session_checksum = :session_checksum,
                        mac_tag = :mac_tag,
                        nonce = :nonce,
                        key_salt = :key_salt,
                        last_modified = NOW()
                WHERE session_id = :session_id
            ");

            $session_data_upd_db->bindValue(":session_id", $session_id);
            $session_data_upd_db->bindValue(":session_data", $stored_data);
            $session_data_upd_db->bindValue(":session_checksum", $session_checksum);
            $session_data_upd_db->bindValue(":mac_tag", $stored_tag);
            $session_data_upd_db->bindValue(":nonce", $stored_nonce);
            $session_data_upd_db->bindValue(":key_salt", $stored_salt);

            $db_ok = $this->db_execute($session_data_upd_db, sprintf("%s() UPDATE session %s", __FUNCTION__, $session_id));
        }

        $fs_ok = false;
        $session_data_json = null;

        if (!$this->connection || $this->session_redundancy) {

            $session_data_json = json_encode([
                'session_id'       => $session_id,
                'session_data'     => $stored_data,
                'session_checksum' => $session_checksum,
                'session_csrf'     => $session_csrf,
                'access_count'     => !empty($this->session) ? $this->session['ACCESS_COUNT'] : 0,
                'mac_tag'          => $stored_tag,
                'nonce'            => $stored_nonce,
                'key_salt'         => $stored_salt,
            ]);

            $fs_ok = (bool) file_put_contents($session_file, $session_data_json, LOCK_EX);

            if (!$fs_ok) {
                $this->logger($this::LOG_WARN, vsprintf(
                    'Write to file failed for session: %s in %s on line %d, unknown error.',
                    [$session_id, __FUNCTION__, __LINE__]
                ));
            }
        }

        $this->logger($this::LOG_DBUG, [
            "FUNC"        => __FUNCTION__,
            "DB_CONN"     => (bool) $this->connection,
            "FS_STAT"     => $this->filesystem,
            "REDUNDANCY"  => $this->session_redundancy,
            "UPDATE_DB"   => $db_ok ? "OK" : "FAIL/SKIP",
            "UPDATE_FS"   => $fs_ok ? "OK" : "FAIL/SKIP",
            "JSON_BYTES"  => is_string($session_data_json) ? strlen($session_data_json) : 0
        ]);

        return $db_ok || $fs_ok;
    }

    private function create(): bool|array
    {
        $this->trace_entry();

        // Make sure we aren't competing with a stale session.
        $this->session = $this->session_exists = null;

        // Easier to run the check here instead of calling the storage interface
        // Even though a collosion occuring is legitimately astronomical I'd feel
        // like an idiot for not catching it
        do {

            $session_id = bin2hex(random_bytes(24));

            if ($this->connection) {
                $check_id = $this->connection->prepare("
                SELECT id FROM {$this->db_name}.{$this->session_prefix}
                WHERE session_id = :session_id
                ");

                $check_id->bindValue(":session_id", $session_id);

                if (!$this->db_execute($check_id, sprintf("%s() ID collision SELECT", __FUNCTION__))) {
                    // Database is gone; no need to continue the loop.
                    break;
                }

                $check_result = $check_id->rowCount();
            } else {
                $check_result = (file_exists($this->session_location . DIRECTORY_SEPARATOR . $this->session_prefix . "_" . $session_id));
            }
        } while ($check_result >= 1);

        // So we can use it in __destruct
        $this->session_id = $session_id;

        $csrf_token = $this->generate_csrf_token();

        $encrypted_data = null;
        if ($this->encrypt) {
            $encrypted_data = $this->encrypt(json_encode([]), $session_id);
            if (false === $encrypted_data) {
                $this->logger($this::LOG_CRIT, sprintf("%s() failed to encrypt empty initial payload.", __FUNCTION__));
                return false;
            }
        }

        $data = ($this->encrypt) ? $encrypted_data['data'] : json_encode([]); // Initialize empty JSON array
        $this->session_data_checksum = hash("sha256", $data);

        $this->send_cookie($this->session_prefix, $session_id);
        $this->send_cookie($this->session_prefix . "_csrf", $csrf_token);

        $_COOKIE[$this->session_prefix] = $session_id;
        $_COOKIE[$this->session_prefix . "_csrf"] = $csrf_token;

        try {
            $session_create = $this->storage_interface($this::STORAGE_PUT, $session_id, $csrf_token, [
                "session_id"       => $session_id,
                "session_data"     => $data,
                "session_checksum" => hash("sha256", $data),
                "session_csrf"     => $csrf_token,
                "access_count"     => 0,
                "mac_tag"          => ($this->encrypt && ($this::LIBOPENSSL == $this->encrypt_library)) ? $encrypted_data['tag'] : "",
                "nonce"            => ($this->encrypt) ? $encrypted_data['nonce'] : "",
                "key_salt"         => ($this->encrypt) ? $encrypted_data['key_salt'] : ""
            ]);

            if (!$session_create) {
                $this->logger($this::LOG_CRIT, sprintf("Function %s\%s failed to create session: %s, database or filesystem inaccessible. Line: %d", __CLASS__, __FUNCTION__, $session_id, __LINE__));
                return false;
            }
        } catch (\PDOException $e) {
            $this->logger($this::LOG_WARN, sprintf(
                "create() caught PDOException inserting session: %s on line %d",
                $e->getMessage(),
                $e->getLine()
            ));
            return false;
        }

        return (!empty($session_create) && $session_create) ? $session_create : false;
    }

    private function open(): bool
    {
        $this->trace_entry();

        // Encryption key is derived server-side now; no companion cookie to
        // validate. The session_id + stored key_salt + stored nonce are enough.
        if (
            empty($_COOKIE[$this->session_prefix]) ||
            empty($_COOKIE[$this->session_prefix . "_csrf"]) ||
            !ctype_xdigit($_COOKIE[$this->session_prefix]) ||
            !ctype_xdigit($_COOKIE[$this->session_prefix . "_csrf"])
        ) {
            if (!$this->create()) {
                $this->logger($this::LOG_WARN, sprintf(
                    "Function: create() in %s\%s returned false; attempting fallback to filesystem.",
                    __CLASS__,
                    __FUNCTION__
                ));

                $this->connection = false;

                if (!$this->create()) {
                    $this->logger($this::LOG_CRIT, "Fallback to filesystem create() failed; throwing exception.");
                    throw new \Exception("Filesystem fallback failed, did filesystem become inaccessible?", 0003);
                }
            }
        }

        try {
            $this->session_exists = $this->validate_session($_COOKIE[$this->session_prefix], $_COOKIE[$this->session_prefix . "_csrf"]);

            // validate_session always returns ['DB'=>bool,'FS'=>bool] — test the
            // keys, not the outer array (which is always truthy).
            if (empty($this->session_exists['DB']) && empty($this->session_exists['FS'])) {
                $this->logger($this::LOG_WARN, sprintf(
                    "%s() cookies present but no backing record in DB or FS; treating as expired.",
                    __FUNCTION__
                ));
                return false;
            }

            $session_data = $this->storage_interface($this::STORAGE_GET, $_COOKIE[$this->session_prefix], $_COOKIE[$this->session_prefix . "_csrf"]);
        } catch (\Exception $e) {
            $this->logger($this::LOG_CRIT, sprintf(
                "Function: %s() in %s caught exception %d: %s from line %d.",
                __FUNCTION__,
                __CLASS__,
                $e->getCode(),
                $e->getMessage(),
                $e->getLine()
            ));
            return false;
        }

        if (!$session_data) {
            $this->logger($this::LOG_WARN, sprintf("%s() failed to get usable session data, checking if database is still primary.", __FUNCTION__));

            if (!$this->connection)
                return false;

            $this->connection = false;

            $session_data = $this->create();

            if (!$session_data) {
                $this->logger($this::LOG_WARN, sprintf("%s\%s() failed to create session with filesystem fallback, no path for recovery.", __CLASS__, __FUNCTION__));
                return false;
            }
        }

        // If the data is the same we dont want to push to the database
        $this->session_data_checksum = $session_data['SESSION_INFO']['CHECKSUM'];

        // So we can use in __destruct
        $this->session_id = $session_data['SESSION_INFO']['ID'];

        // We want a version of the session_info that isn't available to the end user
        $this->session = $session_data['SESSION_INFO'];

        $_SESSION = $session_data;

        return true;
    }

    /**
      * Destroy the current session: purge the backing row/file, expire cookies,
      * and clear $_SESSION. After this returns the class is no longer bound to a
      * session — use with care; typically caller should exit() or redirect.
      */
    public function destroy(): bool
    {
        $this->trace_entry();

        if (empty($this->session_id))
            return false;

        $session_file = $this->session_location . DIRECTORY_SEPARATOR . $this->session_prefix . "_" . $this->session_id;
        $removed      = $this->storage_interface_rem($this->session_id, $session_file);

        // Expire both cookies on the client.
        $this->send_cookie($this->session_prefix,           "");
        $this->send_cookie($this->session_prefix . "_csrf", "");
        unset($_COOKIE[$this->session_prefix], $_COOKIE[$this->session_prefix . "_csrf"]);

        $_SESSION              = [];
        $this->session         = null;
        $this->session_exists  = null;
        $this->session_id      = null;
        // Ensure __destruct doesn't try to re-write a dead session.
        $this->session_data_checksum = hash("sha256", json_encode([]));

        return $removed;
    }

    /**
      * Mint a fresh session_id for the current session while preserving $_SESSION
      * payload (anti-fixation after privilege changes — login, role upgrade, etc).
      * Returns the new session_id, or false on failure.
      */
    public function regenerate_id(): string|false
    {
        $this->trace_entry();

        if (empty($this->session_id)) {
            $this->logger($this::LOG_WARN, sprintf("%s() called with no active session.", __FUNCTION__));
            return false;
        }

        $old_id   = $this->session_id;
        $old_file = $this->session_location . DIRECTORY_SEPARATOR . $this->session_prefix . "_" . $old_id;

        // Preserve the in-memory payload (minus internal info) through the swap.
        $preserved = $_SESSION ?? [];
        unset($preserved['SESSION_INFO']);

        // Remove the old row/file first so create()'s collision check never sees it.
        $this->storage_interface_rem($old_id, $old_file);

        // Clear state so create() takes the fresh path.
        $this->session_exists = null;
        $this->session        = null;
        $this->session_id     = null;

        // Force open() to re-bootstrap via create() by clearing cookies.
        unset($_COOKIE[$this->session_prefix], $_COOKIE[$this->session_prefix . "_csrf"]);

        try {
            if (!$this->open()) {
                $this->logger($this::LOG_WARN, sprintf("%s() failed to bootstrap a replacement session after destroying %s.", __FUNCTION__, $old_id));
                return false;
            }
        } catch (\Exception $e) {
            $this->logger($this::LOG_WARN, sprintf("%s() open() threw during regenerate: %s", __FUNCTION__, $e->getMessage()));
            return false;
        }

        // Splice preserved payload back on top of the fresh session.
        // $_SESSION['SESSION_INFO'] is the authoritative new identity.
        $fresh_info = $_SESSION['SESSION_INFO'] ?? null;
        $_SESSION   = $preserved;
        if (is_array($fresh_info))
            $_SESSION['SESSION_INFO'] = $fresh_info;

        // Recompute checksum against the payload shape write() actually hashes.
        $checksum_input = $_SESSION;
        unset($checksum_input['SESSION_INFO']);
        $this->session_data_checksum = hash("sha256", json_encode($checksum_input));

        return (string) $this->session_id;
    }

    private function write(array $session): bool
    {
        $this->trace_entry();

        // We only want to checksum data that will be stored
        unset($session['SESSION_INFO']);

        // We only want to push data if theres something new.
        if (hash_equals($this->session_data_checksum, hash("sha256", json_encode($session))))
            return true;

        try {
            $session_write = $this->storage_interface(
                $this::STORAGE_UPD,
                $this->session['ID'],
                $this->session['CSRF'],
                $session
            );
        } catch (\Exception $e) {
            $this->logger($this::LOG_WARN, sprintf(
                "%s() caught exception on storage_interface UPD: %s",
                __FUNCTION__,
                $e->getMessage()
            ));
            return false;
        }

        return ($session_write) ? true : false;
    }

    private function generate_uuid_v7(): string
    {
        // RFC 9562 §5.7 — UUIDv7: time-ordered, CSPRNG-filled.
        // Used as the DB primary key so InnoDB B-tree inserts land on adjacent
        // pages rather than scattering writes across the entire index.
        $ms   = (int) floor(microtime(true) * 1000);
        $rand = random_bytes(10);

        // Byte layout:
        //   [0-5]  unix_ts_ms  48-bit big-endian millisecond timestamp
        //   [6]    ver(4=0111) | rand_a[11-8]
        //   [7]    rand_a[7-0]
        //   [8]    var(2=10)   | rand_b[61-56]
        //   [9-15] rand_b[55-0]
        $b    = [];
        $b[0] = ($ms >> 40) & 0xFF;
        $b[1] = ($ms >> 32) & 0xFF;
        $b[2] = ($ms >> 24) & 0xFF;
        $b[3] = ($ms >> 16) & 0xFF;
        $b[4] = ($ms >>  8) & 0xFF;
        $b[5] =  $ms        & 0xFF;
        $b[6] = 0x70 | (ord($rand[0]) & 0x0F);
        $b[7] = ord($rand[1]);
        $b[8] = 0x80 | (ord($rand[2]) & 0x3F);
        for ($i = 9; $i <= 15; $i++) {
            $b[$i] = ord($rand[$i - 6]);
        }

        return sprintf(
            '%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x',
            ...$b
        );
    }

    private function generate_csrf_token(): string
    {
        $this->trace_entry();

        $secret = $this->app_secret;

        if (empty($secret))
            throw new \Exception("\$secret cannot be empty if APP_SECRET is not set in environment!", 0004);

        // HMAC over fresh randomness; the cookie pair (id, csrf) is already bound
        // by storage lookup so session_id adds no entropy here.
        return hash_hmac("sha512", random_bytes(32), $secret);
    }

    private function compress(string $session_data): string|false
    {
        $this->trace_entry();

        $session_data_comp = gzencode($session_data, 9);

        $uncompressed_len = strlen($session_data);
        $compressed_len   = strlen($session_data_comp);

        $this->logger($this::LOG_INFO, vsprintf(
            '%s() ratio for session %s is %d/%d or %f',
            [__FUNCTION__, $this->session_id, $uncompressed_len, $compressed_len, $compressed_len / $uncompressed_len]
        ));

        $this->logger($this::LOG_DBUG, [
            "FUNC" => __FUNCTION__,
            "IS_COMPRESSED" => ($session_data_comp) ? "TRUE" : "FALSE",
            "RATIO" => ($compressed_len / $uncompressed_len)
        ]);

        // We only want to compress if its worth it
        if ($compressed_len >= $uncompressed_len)
            return $session_data;

        // Encrypt can handle byte strings
        if (!$this->encrypt)
            return base64_encode($session_data_comp);

        return $session_data_comp;
    }

    private function decompress(string $session_data): string|false
    {
        $this->trace_entry();

        // compress() only base64-encodes gzipped output when encryption is OFF.
        // With encryption ON, compressed bytes pass straight through encrypt(),
        // so what we receive here is raw gzip.
        $candidate = $this->encrypt ? $session_data : (base64_decode($session_data, true) ?: null);

        if ($candidate !== null) {
            $decoded = @gzdecode($candidate);
            if ($decoded !== false) {
                $this->logger($this::LOG_DBUG, [
                    "FUNC" => __FUNCTION__,
                    "IS_DECOMPRESSED" => "TRUE"
                ]);
                return $decoded;
            }
        }

        // compress() returns input unchanged when compression wouldn't save space,
        // so $session_data may already be plain JSON. Validate before returning.
        if (json_validate($session_data)) {
            $this->logger($this::LOG_DBUG, [
                "FUNC" => __FUNCTION__,
                "IS_DECOMPRESSED" => "FALSE",
                "VALID_JSON" => "TRUE"
            ]);
            return $session_data;
        }

        $this->logger($this::LOG_WARN, sprintf("%s() could not decompress or validate session data.", __FUNCTION__));
        return false;
    }
    // Derive a per-session symmetric key via HKDF-SHA256 from the process-wide
    // APP_SECRET and a per-session random salt. The key never leaves the server
    // and is reconstructed on demand, so the client only ever sees the opaque
    // session_id cookie.
    private function derive_session_key(string $session_id, string $salt_binary): string
    {
        $app_secret = $this->app_secret;
        if (null === $app_secret || strlen($app_secret) < 32)
            throw new \Exception("APP_SECRET must be set and at least 32 chars long when encryption is enabled.", 0005);

        $key_len = ($this->encrypt_library === $this::LIBSODIUM)
            ? SODIUM_CRYPTO_SECRETBOX_KEYBYTES
            : 32;

        return hash_hkdf('sha256', $app_secret, $key_len, 'session-key:' . $session_id, $salt_binary);
    }

    // TODO: Stress encrypt function for failure scenarios
    private function encrypt(string $data, string $session_id): bool|array
    {
        $this->trace_entry();

        $salt_binary  = random_bytes(32);
        try {
            $passphrase = $this->derive_session_key($session_id, $salt_binary);
        } catch (\Exception $e) {
            $this->logger($this::LOG_WARN, sprintf("%s() could not derive key: %s", __FUNCTION__, $e->getMessage()));
            return false;
        }
        $nonce_binary = $this->create_encryption_nonce();
        $tag          = null;

        if ($this->encrypt_library === $this::LIBSODIUM) {
            $encrypted_binary = sodium_crypto_secretbox($data, $nonce_binary, $passphrase);
        } else {
            $encrypted_binary = openssl_encrypt($data, $this->encrypt_cipher_method, $passphrase, OPENSSL_RAW_DATA, $nonce_binary, $tag);
        }

        // Zero the derived key ASAP; PHP can't guarantee full scrubbing, but we can
        // at least not hold onto it for the rest of the request.
        if (function_exists('sodium_memzero'))
            sodium_memzero($passphrase);

        if (false === $encrypted_binary) {
            $this->logger($this::LOG_WARN, "Encrypting data failed.");
            return false;
        }

        $this->logger($this::LOG_DBUG, [
            "FUNC"       => __FUNCTION__,
            "NONCE"      => "SET",
            "PASSPHRASE" => "DERIVED",
            "KEY_SALT"   => "SET",
            "TAG"        => (!empty($tag)) ? "SET" : "UNSET"
        ]);

        return [
            'data'     => base64_encode($encrypted_binary),
            'tag'      => !empty($tag) ? base64_encode($tag) : '',
            'nonce'    => base64_encode($nonce_binary),
            'key_salt' => base64_encode($salt_binary),
        ];
    }

    public function decrypt(string $data, string $session_id, string $key_salt, string $nonce, ?string $tag = null): bool|string
    {
        $this->trace_entry();

        $data_decode  = base64_decode($data, true);
        $salt_decode  = base64_decode($key_salt, true);
        $nonce_decode = base64_decode($nonce, true);
        $tag_decode   = ($this->encrypt_library !== $this::LIBSODIUM && $tag !== null && $tag !== "")
            ? base64_decode($tag, true)
            : "";

        if (false === $data_decode || false === $salt_decode || false === $nonce_decode || $tag_decode === false) {
            $this->logger($this::LOG_WARN, sprintf("%s() received malformed base64 input, returning false.", __FUNCTION__));
            return false;
        }

        try {
            $passphrase = $this->derive_session_key($session_id, $salt_decode);
        } catch (\Exception $e) {
            $this->logger($this::LOG_WARN, sprintf("%s() could not derive key: %s", __FUNCTION__, $e->getMessage()));
            return false;
        }

        if ($this->encrypt_library === $this::LIBSODIUM) {
            $data_decrypted = sodium_crypto_secretbox_open($data_decode, $nonce_decode, $passphrase);
        } else {
            $data_decrypted = openssl_decrypt($data_decode, $this->encrypt_cipher_method, $passphrase, OPENSSL_RAW_DATA, $nonce_decode, $tag_decode);
        }

        if (function_exists('sodium_memzero'))
            sodium_memzero($passphrase);

        if (false === $data_decrypted) {
            $this->logger($this::LOG_WARN, sprintf("%s() AEAD open failed (tampered ciphertext, wrong key, or bad nonce).", __FUNCTION__));
            return false;
        }

        $this->logger($this::LOG_DBUG, [
            "FUNC"         => __FUNCTION__,
            "DATA_DECRYPT" => "OK"
        ]);

        return $data_decrypted;
    }

    // PHP's default is 24 minutes but should likely be increased
    private function gc(int $max_lifetime = 1440): int|false
    {
        $this->trace_entry();

        // Probability check: fire ~PROBABILITY/DIVISOR of the time.
        $divisor     = max(1, (int) $this->gc_options['DIVISOR']);
        $probability = max(0, (int) $this->gc_options['PROBABILITY']);

        if (mt_rand(1, $divisor) > $probability) {
            $this->logger($this::LOG_INFO, sprintf("GC Miss (%d/%d), nothing done", $probability, $divisor));
            return false;
        }

        $cutoff = time() - ((int) $this->gc_options['MAX_LIFETIME']);

        if ($this->connection) {
            $gc_result = $this->connection->prepare(
                "
                DELETE FROM {$this->db_name}.{$this->session_prefix}
                WHERE last_access < FROM_UNIXTIME(:gc_max_lifetime)
                "
            );

            $gc_result->bindValue(":gc_max_lifetime", $cutoff);

            if (!$this->db_execute($gc_result, sprintf("%s() GC DELETE", __FUNCTION__)))
                return false;

            $collected = $gc_result->rowCount();
        } else {
            $collected = 0;

            // Match {prefix}_{hex session id} only — explicitly exclude daily log
            // files ({prefix}_YYYY-MM-DD.log) that logger() co-locates here.
            $session_pattern = '/^' . preg_quote($this->session_prefix, '/') . '_[A-Fa-f0-9]+$/';

            $entries = @scandir($this->session_location);
            if ($entries === false) {
                $this->logger($this::LOG_WARN, sprintf("%s() scandir failed for %s", __FUNCTION__, $this->session_location));
                return 0;
            }

            foreach ($entries as $value) {
                if (!preg_match($session_pattern, $value))
                    continue;

                $matched_file = $this->session_location . DIRECTORY_SEPARATOR . $value;

                if (is_file($matched_file) && filemtime($matched_file) <= $cutoff) {
                    if (!@unlink($matched_file)) {
                        $this->logger($this::LOG_WARN, sprintf("%s() could not unlink %s", __FUNCTION__, $matched_file));
                        continue;
                    }
                    $collected++;
                }
            }
        }

        return $collected;
    }

    private function create_encryption_nonce(): string
    {
        $this->trace_entry();

        // SODIUM has a preferred max of 24 bytes
        if ($this->encrypt_library === $this::LIBSODIUM)
            return random_bytes(SODIUM_CRYPTO_SECRETBOX_NONCEBYTES);

        // OPENSSL wants a max of 16 random bytes
        return random_bytes(16);
    }

    // Removes any quotations that may exist in the environment variable.
    private function clean_env_vars(string|int $variable): string
    {
        return str_replace(["'", "\""], "", trim((string) $variable));
    }

    // Resolve a boolean option from (in order) $options[$key], env var, default.
    // Uses FILTER_VALIDATE_BOOLEAN so "false"/"off"/"0"/"no" resolve to false.
    private function resolve_bool_option(array $options, string $key, string $env_name, bool $default): bool
    {
        if (array_key_exists($key, $options))
            return filter_var($options[$key], FILTER_VALIDATE_BOOLEAN);

        $env = getenv($env_name);
        if ($env === false || $env === '')
            return $default;

        return filter_var($this->clean_env_vars($env), FILTER_VALIDATE_BOOLEAN);
    }

    // Debug is tri-state: one of the LOG_* constants (0..3) or false/"off".
    // Accept integers, decimal strings ("2"), and bool-ish strings ("true" → LOG_DBUG).
    private function resolve_debug_option(array $options, string $env_name, int|bool $default): int|bool
    {
        $raw = $options['debug'] ?? null;
        if ($raw === null) {
            $env = getenv($env_name);
            $raw = ($env === false || $env === '') ? null : $this->clean_env_vars($env);
        }
        if ($raw === null) return $default;

        if (is_int($raw)) return max(0, min($this::LOG_DBUG, $raw));

        if (is_string($raw) && ctype_digit(ltrim($raw, '-')))
            return max(0, min($this::LOG_DBUG, (int) $raw));

        $as_bool = filter_var($raw, FILTER_VALIDATE_BOOLEAN, FILTER_NULL_ON_FAILURE);
        if ($as_bool === true)  return $this::LOG_DBUG;
        if ($as_bool === false) return false;

        return $default;
    }

    // Centralized cookie emit: applies HttpOnly + SameSite + configurable Secure.
    private function send_cookie(string $name, string $value): bool
    {
        return setcookie($name, $value, [
            'expires'  => $this->cookie_expire,
            'path'     => $this->options['cookie_path'],
            'domain'   => $this->options['cookie_domain'],
            'secure'   => (bool) $this->options['cookie_secure'],
            'httponly' => true,
            'samesite' => $this->options['cookie_samesite'],
        ]);
    }

    /**
      * Execute a bound PDOStatement, catch any PDOException, log it, and kill the
      * connection so callers transparently fall through to the filesystem path.
      * Returns true on success, false on any failure (exception or execute error).
      *
      * Note: because PDO::ATTR_ERRMODE_EXCEPTION is set at connect time, execute()
      * never returns false — it either returns true or throws. The return-value check
      * is kept as defence-in-depth only.
      */
    private function db_execute(\PDOStatement $stmt, string $context): bool
    {
        try {
            if (!$stmt->execute()) {
                $this->logger($this::LOG_WARN, sprintf("%s returned false (unexpected with ERRMODE_EXCEPTION).", $context));
                $this->connection = false;
                return false;
            }
        } catch (\PDOException $e) {
            $this->logger($this::LOG_WARN, sprintf("%s PDOException [%s]: %s", $context, $e->getCode(), $e->getMessage()));
            $this->connection = false;
            return false;
        }
        return true;
    }

    // Cheap per-method entry banner for LOG_DBUG traces.
    // Avoids calling debug_backtrace() at all when debug is off.
    private function trace_entry(): void
    {
        if ($this->debug !== $this::LOG_DBUG) return;
        $trace   = debug_backtrace(DEBUG_BACKTRACE_IGNORE_ARGS, 3);
        $caller  = $trace[2]['function'] ?? '?';
        $current = $trace[1]['function'] ?? '?';
        $this->logger($this::LOG_DBUG, "----{$caller} called {$current}.----");
    }

    // PHP's default loggers have some draw backs that I don't like
    // so here, have a new one
    private function logger(int $type, array|string $message, ?int $code = 0000): bool
    {
        if ($this->options['debug'] < $type)
            return true;

        static $log_type = [
            self::LOG_INFO => ["\033[39m", "INFO"],
            self::LOG_WARN => ["\033[93m", "WARN"],
            self::LOG_CRIT => ["\033[31m", "CRIT"],
            self::LOG_DBUG => ["\033[34m", "DBUG"]
        ];

        if (!array_key_exists($type, $log_type)) {
            error_log("\033[31m[{$this->session_prefix}]: Invalid type passed to logger; falling back to WARN.\033[39m");
            $type = $this::LOG_WARN;
        }

        $date = new \DateTimeImmutable();
        $timestamp = $date->format("Y-m-d H:i:s T");

        // Only pull backtrace when we actually need caller info for the output.
        // DEBUG_BACKTRACE_IGNORE_ARGS + depth 2 avoids holding refs to caller args.
        $backtrace = debug_backtrace(DEBUG_BACKTRACE_IGNORE_ARGS, 2);
        $caller_fn   = $backtrace[1]['function'] ?? 'global';
        $caller_line = $backtrace[1]['line']     ?? 0;

        // When PHP is talking to an SMTP server on windows
        // full stops can be truncated when on a new line
        // this mitigates that
        if (strtoupper(substr(PHP_OS, 0, 3)) === "WIN" && !is_array($message))
            $message = str_replace("\n.", "\n..", $message);

        $message_out = is_array($message) ? "Variable output:" : $message;

        if ($this::LOG_DBUG === $this->debug) {
            vprintf("<br/><b>[%s][%s][%s](%s:%d):</b> %s <br/>", [
                $timestamp, $this->session_prefix, $log_type[$type][1], $caller_fn, $caller_line, $message_out
            ]);

            if (is_array($message)) {
                var_dump($message);

                // We dont want cli or file output
                return true;
            }
        }

        // PHP recommends lines be no longer than 70 characters
        // and terminate with CRLF
        $message_scalar = is_array($message) ? json_encode($message) : $message;
        $message_cli    = wordwrap("[{$timestamp}][{$this->session_prefix}]{$log_type[$type][0]}[{$log_type[$type][1]}]({$caller_fn}:{$caller_line}): {$message_scalar} \r\n", 65, "\r\n" . $log_type[$type][0]);

        // We dont need line splits or color codes for files
        $message_file = "[{$timestamp}][{$this->session_prefix}][{$log_type[$type][1]}]({$caller_fn}:{$caller_line}): {$message_scalar} \r\n";

        if ($this::LOG_CRIT === $type) {
            // Route to standard error
            file_put_contents("php://stderr", $message_cli);
            throw new \Exception(is_string($message) ? $message : "logger CRIT", $code);
        }

        file_put_contents("php://stdout", $message_cli);
        @file_put_contents($this->session_location . DIRECTORY_SEPARATOR . $this->session_prefix . "_" . date("Y-m-d") . ".log", $message_file, FILE_APPEND | LOCK_EX);

        return true;
    }
    // We'll use __destruct as an equal to PHP's close function for sessions
    // There are rare cases where destruct wont be called properly, but those
    // are edge cases we can't support anyway
    public function __destruct()
    {
        if (empty($_SESSION))
            return;

        // Just in case we get an exception from the SQL server
        try {
            $this->gc();
        } catch (\Exception $e) {
            error_log("[{$this->session_prefix}]: Call to garbage collection on class destruct caught an exception: {$e->getCode()}: {$e->getMessage()} on line {$e->getLine()}");
        }

        // While we can catch exceptions we cant display or recover so we'll
        // log to PHP's stdout.
        // TODO:Add function to email admin
        try {
            if (!$this->write($_SESSION))
                error_log("[{$this->session_prefix}]: Session Write on class destruct failed. ID: {$this->session_id}");
        } catch (\Exception $e) {
            error_log("[{$this->session_prefix}]: Call to write on class destruct caught an exception: {$e->getCode()}: {$e->getMessage()} on line {$e->getLine()}");
        }

        $this->connection = null;

        // Only flush the buffer we pushed; guard against user handlers having
        // already closed it.
        if ($this->ob_level_at_start !== null && ob_get_level() > $this->ob_level_at_start)
            @ob_end_flush();
    }
}
