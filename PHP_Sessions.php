<?php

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

declare(ticks=1);

namespace Redux;

use Exception;
use PDOException;

interface PHP_Sessions_Interface
{
}

class PHP_Sessions implements PHP_Sessions_Interface
{
  // Database Parameters
  private $host;
  private $db_name;
  private $username;
  private $password;
  private $connection;

  private $filesystem = true;

  private $encrypt = false;
  private $encrypt_library = 0; // DEFAULT LIBOPENSSL
  private $encrypt_cipher_method = "AES-256-GCM";

  public const LIBOPENSSL = 0;
  public const LIBSODIUM = 1;

  private $compress;
  private $session;
  private $session_id;
  private $session_location;
  private $session_prefix;
  private $session_data_checksum;
  private $session_redundancy;
  private $session_exists;

  private static $days_valid = 30;
  private $cookie_expire;

  private $options;
  private $gc_options;

  private $debug;
  private $this_prev;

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

  private $STDOUT_VALID;
  private $STDERR_VALID;

  public const PHP_STDOUT = "php://stdout";
  public const PHP_STDERR = "php://stderr";

  public function __construct(string $prefix = "PHP_Sessions", ?array $options)
  {
    // Make sure PHP's built in manager is off. 
    if (PHP_SESSION_ACTIVE === session_status())
      @session_destroy();

    //$this->tick_logger();
    // Check if we have options from __construct or environment; if neither set default
    $this->options = array(
      "encrypt"             => (!empty($options['encrypt'])) ? $options['encrypt'] : ((getenv("SESSIONS_ENCRYPT")) ? $this->clean_env_vars(getenv("SESSIONS_ENCRYPT")) : false),
      "debug"               => (!empty($options['debug'])) ? $options['debug'] : ((getenv("SESSIONS_DEBUG")) ? $this->clean_env_vars(getenv("SESSIONS_DEBUG")) : false),
      "compress"            => (!empty($options['compress'])) ? $options['compress'] : ((getenv("SESSIONS_COMPRESS")) ? $this->clean_env_vars(getenv("SESSIONS_COMPRESS")) : false),
      "redundancy"          => (!empty($options['redundancy']) ? $options['redundancy'] : (getenv("SESSIONS_REDUNDANCY") ? $this->clean_env_vars(getenv("SESSIONS_REDUNDANCY")) : false)),
      "fs_location"         => (!empty($options['fs_location'])) ? $options['fs_location'] : ((getenv("SESSIONS_FS_LOCATION")) ? $this->clean_env_vars(getenv("SESSIONS_FS_LOCATION")) : sys_get_temp_dir()),
      "cookie_expire_day"   => (!empty($options['cookie_expire_day'])) ? $options['cookie_expire_day'] : ((getenv("SESSIONS_COOKIE_EXPIRE_DAY")) ? $this->clean_env_vars(getenv("SESSIONS_COOKIE_EXPIRE_DAY")) : $this::$days_valid),
      "mysql_credentials"   => (!empty($options['mysql_credentials'])) ? $options['mysql_credentials'] : ((getenv("MYSQL_HOSTNAME")) ? array(
        "host"          => $this->clean_env_vars(getenv("MYSQL_HOSTNAME")),
        "db_name"       => $this->clean_env_vars(getenv("MYSQL_DB_NAME")),
        "username"      => $this->clean_env_vars(getenv("MYSQL_USERNAME")),
        "password"      => $this->clean_env_vars(getenv("MYSQL_USER_PASSWORD"))
      ) : false),
      "gc_options"          => (!empty($options['gc_options'])) ? $options['gc_options'] : array(
        "PROBABILITY"   => 1,
        "DIVISOR"       => 100,
        "MAX_LIFETIME"  => 1440
      )
    );

    if ($this::LOG_DBUG === $this->options['debug']) {
      // To avoid sending headers early
      ob_start();

      register_tick_function(array($this, 'tick_logger'), true);
    }

    // Default is PHP_Sessions, but can be changed when invoked.
    $this->session_prefix = $prefix;

    // Default is likely the host system's temp folder. 
    // Windows: C:\Windows\Temp 
    // Linux and MacOS: /tmp 
    $this->session_location = $this->options['fs_location'];

    // Make sure no funny business is happening
    if (empty($prefix) || !ctype_alnum(str_replace("_", "", $prefix))) {
      $this->session_prefix = "PHP_Sessions";
      $this->logger($this::LOG_WARN, "Session Prefix cannot be empty or non-alphanumeric {$prefix} provided; defaulting to PHP_Sessions");
    }

    $this->debug = $this->options['debug'];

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
    if (getenv("MYSQL_HOSTNAME") || isset($mysql_credentials[0])) {
      // Database connection info
      //$this->host     = ($this->options['mysql_credentials']) ? $this->options['mysql_credentials']['host'] : $this->clean_env_vars(getenv("MYSQL_HOSTNAME"));
      //$this->db_name  = ($this->options['mysql_credentials']) ? $this->options['mysql_credentials']['db_name'] : $this->clean_env_vars(getenv("MYSQL_DB_NAME"));
      //$this->username = ($this->options['mysql_credentials']) ? $this->options['mysql_credentials']['username'] : $this->clean_env_vars(getenv("MYSQL_USERNAME"));
      //$this->password = ($this->options['mysql_credentials']) ? $this->options['mysql_credentials']['password'] : $this->clean_env_vars(getenv("MYSQL_USER_PASSWORD"));

      try {
        $this->connection = new \PDO(
          vsprintf(
            "mysql:host=%s;dbname=%s",
            array(
              $this->options['mysql_credentials']['host'],
              $this->options['mysql_credentials']['db_name']
            )
          ),
          $this->options['mysql_credentials']['username'],
          $this->options['mysql_credentials']['password']
        );
        //"mysql:host=" . $this->host . ";dbname=" . $this->options['mysql_credentials']['db_name'], $this->username, $this->password);

        $this->connection->setAttribute(\PDO::ATTR_EMULATE_PREPARES, 1);
        $this->connection->setAttribute(\PDO::ATTR_ERRMODE, \PDO::ERRMODE_EXCEPTION);
      } catch (\PDOException $e) {
        $this->logger($this::LOG_WARN, "Building database connection failed with exception: {$e->getCode()}: {$e->getMessage()} on line {$e->getLine()}");
        // If database connection fails we'll use $connection's status
        // to force filesystem use later.
        $this->connection = false;
      }
    }

    $this->session_redundancy = $this->options['redundancy'];

    $this->gc_options = $this->options['gc_options'];

    // If filesystem isnt writable flag $filesystem to false.
    if (!is_writable($this->options['fs_location']))
      $this->filesystem = false;

    // If database and filesystem have failed we have no path for recovery, so
    // throw an Exception with code 1001 entailing critical failure. 
    if (false === $this->filesystem && false === $this->connection)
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
              CREATE TABLE {$this->db_name}.{$this->session_prefix} (
                id INT(24) UNSIGNED AUTO_INCREMENT PRIMARY KEY,
                session_id VARCHAR(64) NOT NULL,
                session_data BLOB,
                session_csrf VARCHAR(128) NOT NULL,
                session_checksum VARCHAR(64) NOT NULL,
                mac_tag VARCHAR(48) DEFAULT NULL,
                access_count INT(24) DEFAULT NULL,
                last_modified NOT NULL DATETIME DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
                last_access NOT NULL DATETIME DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
                created DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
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
      $this->STDOUT_VALID = false;

    if (!is_resource(fopen($this::PHP_STDERR, "w")))
      $this->STDERR_VALID = false;

    //$session_id_test = "dbd710bfa9194fe7ad236a3f8f62614330b7d97a32531f45";
    //bin2hex(random_bytes(24));

    //$session_csrf_test = "5fb0b14f3a9acffdbfc90fa619385653ea5f7140dd22b61617b2a75d4e4adba75f12e4b0aad4609aae27466e96e2a56e0cf62a9d264c4af7448522d67117901f";
    //$valid_sessions = array();
    ////var_dump(
    //  array(
    //   "VALIDATE_SESSION",
    //   $this->validate_session($session_id_test, $session_csrf_test)
    // )
    //);

    ////var_dump("VALID_SESSIONS", $valid_sessions);

    try {
      if (!$this->open($_COOKIE))
        throw new Exception("[$this->session_prefix]: Session open failed, likely an access or storage error.");
    } catch (\Exception $e) {
      throw new Exception("[$this->session_prefix]: Session open failed, please enable debug to level 3 for further information.");
    }
    ////var_dump(array(
    //  "STORAGE_PUT",
    //  $this->storage_interface($this::STORAGE_PUT, $session_id_test, array(
    //    "session_id"   => $session_id_test,
    //    "session_data" => json_encode(array("test" => "test13")),
    //    "session_csrf" => $this->generate_csrf_token($session_id_test),
    //    "mac_tag"      => "0"
    //  ))
    //));
    #$this->validate_session("74c20f0be35b9ce90dfd1182757e4af7014cc172da569666");

    //    try {
    //      // Hand off to open to handle verification or creation
    //      if (!$this->open($_COOKIE)) {
    //        if ($this->options['debug'])
    //          $this->logger($this::LOG_WARN, "Session Open failed, attempting to create a new session.");
    //
    //        if (!$this->create()) {
    //          $this->logger($this::LOG_CRIT, "Session Create failed, no path for recovery, throwing excpetion.", 0001);
    //        }
    //      }
    //    } catch (\Exception $e) {
    //     echo "__CONSTRUCT EXCEPTION: ";
    //     //var_dump($e);
    //      return false;
    //    }
    //    //var_dump($_SESSION);
    //    $_SESSION['test'] = "123";
    //
    //
    //  ob_end_flush();
  }

  // TODO: There is an astronomical chance that, in its current state,
  // this could give two users the same session. As ownership is only
  // decided based on ID possession.
  // Likely fix is to check CSRF token for unencrypted sessions, encrypted
  // sessions will fail and re-create if a bad key is given.
  public function validate_session(string $session_id, string $session_csrf): array|false
  {
    $this->logger($this::LOG_DBUG, sprintf("----%s called %s.----", debug_backtrace()[1]['function'], __FUNCTION__));

    $session_exist_db = false;

    // Validate ID and update last_access everytime we're called. Update should
    // silently fail if no entry exists
    if ($this->connection) {
      $session_exist_check = $this->connection->prepare("
        SELECT last_modified FROM {$this->session_prefix}
        WHERE session_id = :session_id
        AND session_csrf = :session_csrf;
      ");

      $session_exist_check->bindValue(":session_id", $session_id);
      $session_exist_check->bindValue(":session_csrf", $session_csrf);
      if (!$session_exist_check->execute()) {
        $this->logger($this::LOG_WARN, sprintf("%s() was unable to validate session due to database failure, falling back to filesystem copy."));
        $this->connection = false;
      }

      // We only want the SELECT success/failure since UPDATE can return
      // false-y when called in the same second.
      $session_exist_db = $session_exist_check->fetch(\PDO::FETCH_ASSOC);
    }

    // Let our callback know if we have a session in the database
    //$valid_sessions['DB'] = ($session_exist_db) ? true : false;

    // Because we can fallback the filesystem should always be checked in case
    // database comes back 
    $session_file = $this->session_location . DIRECTORY_SEPARATOR . $this->session_prefix . "_" . $session_id;

    $session_exist_fs = (file_exists($session_file) && filesize($session_file) > 0) ? filemtime($session_file) : false;

    // CSRF Check
    if ($session_exist_fs) {
      $session_fs = file_get_contents($session_file);

      $session_fs_csrf = json_decode($session_fs, true)['session_csrf'];

      if ($session_csrf !== $session_fs_csrf)
        $session_exist_fs = false;
    }


    //var_dump($session_id, array("DB" => $session_exist_db, "FS" => $session_exist_fs));

    if ($this->connection && $session_exist_db) {
      $update_access_db = $this->connection->prepare("
        UPDATE {$this->session_prefix}
        SET access_count = access_count + 1, last_access = NOW()
        WHERE session_id = :session_id
        AND session_csrf = :session_csrf;
      ");

      //var_dump($update_access_db);

      $update_access_db->bindValue(":session_id", $session_id);
      $update_access_db->bindValue(":session_csrf", $session_csrf);

      try {
        $update_access_db->execute();
      } catch (PDOException $e) {
        $this->logger($this::LOG_WARN, sprintf("%s() database access update failed: %s", __FUNCTION__, $e->getMessage()));

        // If we can't update access then we don't want to be messing with 
        // the database until resolved.
        $this->connection = $session_exist_db = false;
      }
    }

    ////var_dump(array("FS" => $this->filesystem, "FS_EXIST" => $session_exist_fs));
    if ($this->filesystem && $session_exist_fs) {
      $update_access_fs = json_decode(file_get_contents($session_file), true);

      ////var_dump($update_access_fs);
      if ($update_access_fs) {
        ////var_dump($update_access_fs, $this->session);
        $update_access_fs['access_count'] = $update_access_fs['access_count'] + 1;
        ////var_dump($update_access_fs);
        if (!file_put_contents($session_file, json_encode($update_access_fs))) {
          $this->logger($this::LOG_WARN, sprintf("%s() unable to update access on filesystem.", __FUNCTION__));

          // Like database, we don't want to introduce further complications 
          $session_exist_fs = false;
        }
      }
    }

    return [
      "DB" => ($session_exist_db) ? true : false,
      "FS" => ($session_exist_fs) ? true : false
    ];
    //($session_exist_db || $session_exist_fs) ? true : false;
  }

  // Please note this function DOES NOT check for validity currently, 
  // that should be taken care of elsewhere
  private function authority_sync(int $authority, string $session_id): bool
  {
    $this->logger($this::LOG_DBUG, sprintf("----%s called %s.----", debug_backtrace()[1]['function'], __FUNCTION__));

    $session_file = $this->session_location . DIRECTORY_SEPARATOR . $this->session_prefix . "_" . $session_id;

    // Shouldnt need to check if file exists if we're called
    $session_file_contents = json_decode(file_get_contents($session_file), true);

    // If we dont have a database this entire function is useless.
    if (!$this->connection)
      return false;

    switch ($authority) {
      case $this::AUTHORITY_DB:
        $this->logger($this::LOG_DBUG, "AUTHORITY_DB Called.");

        $session_db_query = $this->connection->prepare("
            SELECT * FROM {$this->db_name}.{$this->session_prefix}
            WHERE session_id = :session_id
          ");

        $session_db_query->bindValue(":session_id", $session_id);
        if (!$session_db_query->execute()) {
          $this->logger($this::LOG_WARN, sprintf("%s()'s database query failed, disabling database for this call.", __FUNCTION__));
          $this->connection = false;
          return false;
        }

        $session_db_contents = $session_db_query->fetch(\PDO::FETCH_ASSOC);

        $data_encode = json_encode(array(
          "session_id" => $session_db_contents['session_id'],
          "session_csrf" => $session_db_contents['session_csrf'],
          "session_data" => $session_db_contents['session_data'],
          "access_count" => $session_db_contents['access_count']
        ));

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
                last_modified = NOW()
            WHERE session_id = :session_id
          ");

        $session_db_query->bindValue(":session_id", $session_id);
        $session_db_query->bindValue(":session_data", $session_file_contents['session_data']);
        $session_db_query->bindValue(":session_csrf", $session_file_contents['session_csrf']);
        if (!$session_db_query->execute()) {
          $this->logger($this::LOG_WARN, sprintf("%s() was unable to sync filesystem to database.", __FUNCTION__));
          return false;
        }

        return true;
        break;
    }

    // If we get here something went wrong
    return false;
  }

  private function recovery_sync(int $authority, string $session_id): bool
  {
    $this->logger($this::LOG_DBUG, sprintf("----%s called %s.----", debug_backtrace()[1]['function'], __FUNCTION__));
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
        if (!$session_db_query->execute()) {
          $this->logger($this::LOG_WARN, sprintf(
            "%s() was unable to get session: %s from database to recover filesystem.",
            __FUNCTION__,
            $session_id
          ));
          return false;
        }

        $session_db_query = $session_db_query->fetch(\PDO::FETCH_ASSOC);

        // Unset the things we dont really need here
        unset($session_db_query['id']);
        unset($session_db_query['last_modified']);
        unset($session_db_query['last_access']);

        if (!file_put_contents($session_file, json_encode($session_db_query))) {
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

  public function storage_interface(int $method, string $session_id, ?string $session_csrf = "", ?array $session_data = array()): bool|array
  {
    $this->logger($this::LOG_DBUG, sprintf("----%s called %s.----", debug_backtrace()[1]['function'], __FUNCTION__));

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
        echo "REMOVE";
        break;
      default:
        $this->storage_interface_put($session_id, $session_file, $session_data);
        break;
    }

    ////var_dump($session_data_result);
    // Ensure we're returning an expected value, either array or bool.
    return (!empty($session_data_result) && (is_array($session_data_result) || is_bool($session_data_result))) ? $session_data_result : false;
  }

  private function storage_interface_put(string $session_id, string $session_file, string $session_csrf, array $session_data): bool|array
  {
    $this->logger($this::LOG_DBUG, sprintf("----%s called %s.----", debug_backtrace()[1]['function'], __FUNCTION__));

    if (empty($session_data)) {
      $this->logger($this::LOG_CRIT, sprintf(
        "%s\%s() cannot accept empty \$session_data, throwing excpetion from line %d",
        __CLASS__,
        __FUNCTION__,
        __LINE__
      ), 1002);
    }


    //var_dump(__FUNCTION__, array($session_id, $session_file, $session_csrf, $session_data));

    if ($this->connection) {
      echo "test";
      $session_data_put = $this->connection->prepare("
        INSERT INTO {$this->db_name}.{$this->session_prefix}
        (session_id, session_data, session_csrf, session_checksum, access_count, mac_tag, last_modified, last_access, created) VALUES
        (:session_id, :session_data, :session_csrf, :session_checksum, :access_count, :mac_tag, NOW(), NOW(), NOW())
        ");

      foreach ($session_data as $key => $value) {
        $session_data_put->bindValue(":" . $key, $value, (is_numeric($value) ? \PDO::PARAM_INT : \PDO::PARAM_STR));
      }

      try {
        $session_data_put->execute();
      } catch (\PDOException $e) {
        $this->logger($this::LOG_WARN, sprintf(
          "%s\%s() did not successfully insert session: %s into database, scraping database connection and falling back to filesystem. PDOException: %s on line %d.",
          __CLASS__,
          __FUNCTION__,
          $session_id,
          $e->getMessage(),
          $e->getLine()
        ));

        $this->connection = false;
      }
    }

    // If connection is broken fallback to filesystem, or if redundancy is enabled make copy
    if (!$this->connection || $this->session_redundancy) {
      // //var_dump(__FUNCTION__, $session_data);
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
    $this->logger($this::LOG_DBUG, sprintf("----%s called %s.----", debug_backtrace()[1]['function'], __FUNCTION__));

    if ($this->connection) {
      $session_data_get = $this->connection->prepare("
        SELECT * FROM {$this->db_name}.{$this->session_prefix}
        WHERE session_id = :session_id
        AND session_csrf = :session_csrf  
      ");

      $session_data_get->bindValue(":session_id", $session_id);
      $session_data_get->bindValue(":session_csrf", $session_csrf);

      try {
        $session_data_get->execute();
      } catch (\PDOException $e) {
        $this->logger($this::LOG_WARN, sprintf(
          "%s\%s() failed to get session: %s from database, scraping connection and checking filesystem. PDOException: %s on line %d",
          __CLASS__,
          __FUNCTION__,
          $session_id,
          $e->getMessage(),
          $e->getLine()
        ));

        $this->connection = false;
      }

      if ($this->connection) {
        $session_data_result = $session_data_get->fetch(\PDO::FETCH_ASSOC);

        if (!$session_data_result) {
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

    if (!$this->connection || empty($session_data_result) || !$session_data_result) {
      echo "asd";
      $session_data_result = json_decode(file_get_contents($session_file), true);

      //if ($this->encrypt)
      //  $session_data_result['session_data'] = $this->decrypt($session_data_result['session_data'], $_COOKIE[$this->session_prefix . "_key"]);

      $session_data_result['last_access'] = fileatime($session_file);
      $session_data_result['last_modified'] = filemtime($session_file);
    }

    ////var_dump($session_data_result);
    if (!isset($session_data_result['session_data'])) {
      $this->logger($this::LOG_WARN, sprintf(
        "%s\%s() returned false on data request. Either data was malformed, or key was incorrect. Encryption: %s",
        __CLASS__,
        __FUNCTION__,
        ($this->encrypt) ? "On" : "Off"
      ));

      return false;
    }

    if ($this->options['encrypt'])
      $session_data_result['session_data'] = $this->decrypt(
        $session_data_result['session_data'],
        $_COOKIE[$this->session_prefix . "_key"],
        ($this::LIBOPENSSL == $this->encrypt_library) ? $session_data_result['tag'] : false
      );

    if ($session_data_result['session_data'] && $this->options['compress'])
      $session_data_result['session_data'] = $this->decompress($session_data_result['session_data']);

    // Catch our issue before we start falling through the script
    if (!$session_data_result['session_data']) {
      $this->logger($this::LOG_WARN, sprintf("%s() session data returned false, check logs to identify problem.", __FUNCTION__));
      return false;
    }

    $session_data_decode = json_decode($session_data_result['session_data'], true);


    $this->logger($this::LOG_DBUG, array(
      "FUNC" => __FUNCTION__,
      "DATA_RESULT" => $session_data_result,
      "DATA_DECODED" => $session_data_decode,
      "SESSION_ID" => $session_id,
      "SESSION_CSRF" => $session_csrf
    ));

    return array(
      "SESSION_INFO" => array(
        "ID"            => $session_data_result['session_id'],
        "CSRF"          => $session_data_result['session_csrf'],
        "MAC_TAG"       => $session_data_result['mac_tag'],
        "CHECKSUM"      => hash("sha256", $session_data_result['session_data']), // Checksum raw JSON for later
        "ACCESS_COUNT"  => $session_data_result['access_count'],
        "LAST_ACCESS"   => $session_data_result['last_access'],
        "LAST_MODIFIED" => $session_data_result['last_modified']
      )
    ) + ((!is_null($session_data_decode) && $session_data_decode) ? $session_data_decode : array());
  }

  private function storage_interface_upd(string $session_id, string $session_file, string $session_csrf, array $session_data): bool
  {
    $this->logger($this::LOG_DBUG, sprintf("----%s called %s.----", debug_backtrace()[1]['function'], __FUNCTION__));

    if (empty($session_data)) {
      $this->logger($this::LOG_WARN, sprintf("%s got an empty \$session_data array, initializing new array for session: %s", __FUNCTION__, $session_id));
    }

    $session_data = json_encode($session_data);

    $session_checksum = hash("sha256", $session_data);

    if ($this->options['compress'])
      $session_data = $this->compress($session_data);

    //var_dump($session_data);
    if ($this->options['encrypt'])
      $session_data = $this->encrypt($session_data);

    if ($this->connection) {
      $session_data_upd_db = $this->connection->prepare("
        UPDATE {$this->session_prefix}
        SET session_data = :session_data,
            session_checksum = :session_checksum,
            mac_tag = :mac_tag,
            last_modified = NOW()
        WHERE session_id = :session_id
      ");

      $session_data_upd_db->bindValue(":session_id", $session_id);
      $session_data_upd_db->bindValue(":session_data", ($this->encrypt) ? $session_data['data'] : $session_data);
      $session_data_upd_db->bindValue(":session_checksum", $session_checksum);
      $session_data_upd_db->bindValue(":mac_tag", (($this::LIBOPENSSL == $this->encrypt_library) && $this->encrypt) ? $session_data['mac_tag'] : 0);

      try {
        if (!$session_data_upd_db->execute()) {
          $this->logger($this::LOG_WARN, vsprintf(
            "PDO Execute failed in %s for session: %s on line %d, unknown error. Attempting filesystem.",
            array(
              __FUNCTION__,
              $session_id,
              __LINE__
            )
          ));

          $this->connection = false;
        }
      } catch (\PDOException $e) {
        $this->logger($this::LOG_WARN, vsprintf(
          "PDOException caught in %s under session: %s on line %d: [%s]: %s",
          array(
            __FUNCTION__,
            $session_id,
            __LINE__,
            $e->getCode(),
            $e->getMessage()
          )
        ));

        $this->connection = false;
      }
    }

    if (!$this->connection || $this->session_redundancy) {

      $session_data_json = json_encode(
        array(
          "session_id"        => $session_id,
          "session_data"      => ($this->encrypt) ? $session_data['data'] : base64_encode($session_data),
          "session_checksum"  => $session_checksum,
          "session_csrf"      => $session_csrf,
          "access_count"      => (!empty($this->session) ? $this->session['ACCESS_COUNT'] : 0),
          "mac_tag"           => (($this::LIBOPENSSL == $this->encrypt_library) && $this->encrypt) ? $session_data['mac_tag'] : 0
        )
      );

      //var_dump($session_data_json);

      //if ($this->options['compress'])
      //  $session_data_packed = $this->compress($session_data_json);

      //if ($this->options['encrypt'])
      //  $session_data_packed = $this->encrypt($session_data_json);

      $session_data_upd_fs = file_put_contents($session_file, $session_data_json);

      if (!$session_data_upd_fs) {
        $this->logger($this::LOG_WARN, vsprintf(
          "Write to file failed for session: %s in %s on line %d, unknown error.",
          array(
            $session_id, __FUNCTION__,
            __LINE__
          )
        ));
      }
    }

    $this->logger($this::LOG_DBUG, array(
      "FUNC" => __FUNCTION__,
      "DB_CONN" => $this->connection,
      "FS_STAT" => $this->filesystem,
      "REDUNDANCY" => $this->session_redundancy,
      "UPDATE_DB" => (!empty($session_data_upd_db) ? $session_data_upd_db : "UNSET"),
      "UPDATE_FS" => $session_data_upd_fs,
      "JSON_ENCODE" => $session_data_json
    ));

    // TODO: we probably want a more refined return value, but for now it works
    return ((!empty($session_data_upd_db) && $session_data_upd_db) || $session_data_upd_fs) ? true : false;
  }

  private function create(): bool|array
  {
    $this->logger($this::LOG_DBUG, sprintf("----%s called %s.----", debug_backtrace()[1]['function'], __FUNCTION__));

    // Make sure we aren't competing with a stale session.
    $this->session = $this->session_exists = NULL;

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

        try {
          if (!$check_id->execute()) {
            $this->logger($this::LOG_WARN, sprintf(
              "Attempt to check if session exists in %s() failed for an unknown reason.",
              __FUNCTION__
            ));

            $this->connection = false;

            // Unable to query database, don't continue loop.
            break;
          }
        } catch (\PDOException $e) {
          $this->logger($this::LOG_WARN, sprintf(
            "PDO Exception caught in %s() failed, did database disappear? Message: %s, Line: %s",
            __CLASS__,
            $e->getMessage(),
            $e->getLine()
          ));

          $this->connection = false;

          // Database is gone, no need to continue this do loop.
          break;
        }

        $check_result = $check_id->rowCount();
      } else {
        $check_result = (file_exists($this->session_location . DIRECTORY_SEPARATOR . $this->session_prefix . "_" . $session_id));
      }
    } while ($check_result >= 1);

    // So we can use it in __destruct
    $this->session_id = $session_id;

    $csrf_token = $this->generate_csrf_token($session_id);

    if ($this->encrypt) {
      $encrypted_data = $this->encrypt(json_encode(array()));
      //setcookie($this->session_prefix . "_key", $encrypted_data['packed_passphrase'], $this->cookie_expire);
      //$_COOKIE[$this->session_prefix . "_key"] = $encrypted_data['packed_passphrase'];
    }

    $data = ($this->encrypt) ? $encrypted_data['data'] : json_encode(array()); // Initialize empty JSON array 
    $this->session_data_checksum = hash("sha256", $data);

    setcookie($this->session_prefix, $session_id, $this->cookie_expire);
    setcookie($this->session_prefix . "_csrf", $csrf_token, $this->cookie_expire);

    $_COOKIE[$this->session_prefix] = $session_id;
    $_COOKIE[$this->session_prefix . "_csrf"] = $csrf_token;

    // TODO: Handle excpetion
    try {
      $session_create = $this->storage_interface($this::STORAGE_PUT, $session_id, $csrf_token, array(
        "session_id" => $session_id,
        "session_data" => $data,
        "session_checksum" => hash("sha256", $data),
        "session_csrf" => $csrf_token,
        "access_count" => 0,
        "mac_tag" => ($this->encrypt && ($this::LIBOPENSSL == $this->encrypt_library)) ? $encrypted_data['tag'] : 0
      ));

      if (!$session_create) {
        $this->logger($this::LOG_CRIT, sprintf("Function %s\%s failed to create session: %s, database or filesystem inaccessible. Line: %d", __CLASS__, __FUNCTION__, $session_id, __LINE__));
        return false;
      }
    } catch (\PDOException $e) {
      //var_dump($e);
      return false;
    }

    return (!empty($session_create) && $session_create) ? $session_create : false;
  }

  private function open(array $cookie): bool
  {
    $this->logger($this::LOG_DBUG, sprintf("----%s called %s.----", debug_backtrace()[1]['function'], __FUNCTION__));

    // If encryption is on and either the key cookie is empty or malformed
    // unset primary Session ID cookie to force a create.
    if ($this->encrypt)
      if (
        empty($_COOKIE[$this->session_prefix . "_key"]) ||
        !base64_decode($_COOKIE[$this->session_prefix . "_key"], true)
      )
        unset($_COOKIE[$this->session_prefix]);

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

    //var_dump(__FUNCTION__, $_COOKIE);

    try {
      $this->session_exists = $this->validate_session($_COOKIE[$this->session_prefix], $_COOKIE[$this->session_prefix . "_csrf"]);

      // If we dont have a session by this point somethings gone quite wrong
      if (!$this->session_exists)
        return false;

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


    //var_dump(__FUNCTION__, $session_data);

    //if ($this->encrypt)
    //  $session_data['data'] = $this->decrypt($session_data['data'], $_COOKIE[$this->session_prefix . "_key"]);

    //if (!$session_data)
    //  return false;

    // If the data is the same we dont want to push to the database
    $this->session_data_checksum = $session_data['SESSION_INFO']['CHECKSUM'];

    // So we can use in __destruct
    $this->session_id = $session_data['SESSION_INFO']['ID'];

    // We want a version of the session_info that isn't available to the end user
    $this->session = $session_data['SESSION_INFO'];

    $_SESSION = $session_data;

    return true;
  }

  private function write(array $session): bool
  {
    $this->logger($this::LOG_DBUG, sprintf("----%s called %s.----", debug_backtrace()[1]['function'], __FUNCTION__));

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
      var_dump($e);
      return false;
    }
    //var_dump($session_write);
    // Should return true or false
    return ($session_write) ? true : false;
  }

  private function generate_csrf_token(string $session_id, ?string $secret = null): string
  {
    $this->logger($this::LOG_DBUG, sprintf("----%s called %s.----", debug_backtrace()[1]['function'], __FUNCTION__));

    $secret = (null !== getenv('APP_SECRET')) ? getenv('APP_SECRET') : $secret;

    if (null == $secret)
      throw new \Exception("\$secret cannot be null if APP_SECRET is not set in environment!", 0004);

    // Overkill for sure, but its low cost and makes me feel smart.
    return hash_hmac("sha512", hash("sha256", $session_id . bin2hex(random_bytes(20))), $secret);
  }

  private function compress(string $session_data): string|false
  {
    $this->logger($this::LOG_DBUG, sprintf("----%s called %s.----", debug_backtrace()[1]['function'], __FUNCTION__));

    //var_dump($session_data);
    $session_data_comp = gzencode($session_data, 9);

    $uncompressed_len = strlen($session_data);
    $compressed_len   = strlen($session_data_comp);

    $this->logger($this::LOG_INFO, vsprintf(
      "%s() ratio for session %s is %d/%d or %f",
      array(
        __FUNCTION__,
        $this->session_id,
        $uncompressed_len,
        $compressed_len,
        ($compressed_len / $uncompressed_len)
      )
    ));

    $this->logger($this::LOG_DBUG, array(
      "FUNC" => __FUNCTION__,
      "IS_COMPRESSED" => ($session_data_comp) ? "TRUE" : "FALSE",
      "RATIO" => ($compressed_len / $uncompressed_len)
    ));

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
    $this->logger($this::LOG_DBUG, sprintf("----%s called %s.----", debug_backtrace()[1]['function'], __FUNCTION__));

    $session_data_base64 = base64_decode($session_data, true);

    // Because we only compress if it'll save space we may get
    // data that will return false here but be json.
    $session_data_decoded = @gzdecode(
      ($session_data_base64) ? $session_data_base64 : $session_data
    );


    //var_dump(__FUNCTION__, $session_data_decoded, $session_data, json_decode($session_data, true));

    $this->logger($this::LOG_DBUG, array(
      "FUNC" => __FUNCTION__,
      "SESSION_DATA" => $session_data,
      "SESSION_DATA_BASE64" => $session_data_base64,
      "IS_DECOMPRESSED" => ($session_data_decoded) ? "TRUE" : "FALSE",
      "VALID_JSON" => (json_validate($session_data_decoded)) ? "TRUE" : "FALSE"
    ));

    if (!$session_data_decoded) {
      $session_data_valid_json = json_decode($session_data, true);

      if (empty($session_data_valid_json) || $session_data_valid_json) {
        return $session_data;
      } else {
        return false;
      }
    }

    return $session_data_decoded;
  }
  // TODO: Stress encrypt function for failure scenarios
  private function encrypt(string $data): bool|array
  {
    $this->logger($this::LOG_DBUG, sprintf("----%s called %s.----", debug_backtrace()[1]['function'], __FUNCTION__));

    $nonce = $this->create_encryption_nonce();
    $passphrase = $this->create_encryption_key();
    $tag = false;

    if ($this->encrypt_library === $this::LIBSODIUM) {
      $encrypted_binary = sodium_crypto_secretbox($data, $nonce, $passphrase);
    } else {
      $encrypted_binary = openssl_encrypt($data, $this->encrypt_cipher_method, $passphrase, OPENSSL_RAW_DATA, $nonce, $tag);
    }

    if (!$encrypted_binary) {
      $this->logger($this::LOG_WARN, "Encrypting data failed.");
      return false;
    }

    // NOTE: 04-26-24: bin2hex'ing the passphrase and nonce is important here,
    // without it we'll break on random colons in either entry.
    $packed_passphrase = base64_encode(vsprintf(
      "%s:%s",
      array(
        bin2hex($passphrase),
        bin2hex($nonce)
      )
    ));

    // Let encrypt handle the key cookie, no reason to pass the buck here
    setcookie($this->session_prefix . "_key", $packed_passphrase, $this->cookie_expire);

    // Temporarily set _COOKIE field, otherwise we wont have it till next request.
    $_COOKIE[$this->session_prefix . "_key"] = $packed_passphrase;

    $this->logger($this::LOG_DBUG, array(
      "FUNC" => __FUNCTION__,
      "NONCE" => (isset($nonce) ? "SET" : "UNSET"),
      "PASSPHRASE" => (isset($passphrase) ? "SET" : "UNSET"),
      "PACKED_PASS" => (isset($packed_passphrase) ? $packed_passphrase : "UNSET"),
      "DATA" => base64_encode($encrypted_binary),
      "TAG" => (!empty($tag) ? base64_encode($tag) : false)
    ));

    // At first glance this bin2hex looks useless, but it allows us to control the output
    // within a hexidecimal typeset. Passing the binary can result in splits on : to behave
    // erratically
    return array(
      //"packed_passphrase" => base64_encode(bin2hex($passphrase) . ":" . bin2hex($nonce)),
      "data" => base64_encode($encrypted_binary),
      "tag" => (!empty($tag)) ? base64_encode($tag) : false
    );
  }

  public function decrypt(string $data, string $packed_passphrase, ?string $tag = null): bool|string
  {
    $this->logger($this::LOG_DBUG, sprintf("----%s called %s.----", debug_backtrace()[1]['function'], __FUNCTION__));

    $data_decode = base64_decode($data, true);
    $passphrase_decode = base64_decode($packed_passphrase, true);
    $tag_decode = ($this->encrypt_library !== $this::LIBSODIUM) ? base64_decode($tag, true) : true;
    //var_dump($passphrase_decode);
    // If base64_decode returns false for any of these consider compromised
    // By default we return an initialized JSON array: [], PHP evaluates this to an
    // empty array which is false-y.
    if ((!empty($data_decode) && !$data_decode) || !$passphrase_decode || !$tag_decode) {
      $this->logger($this::LOG_WARN, "Either data [{$data_decode}], <br/> passphrase [{$passphrase_decode}], <br/> or tag [{$tag_decode}] (should be 0 if SODIUM is in use), are empty.");
      return false;
    }

    // Unpack key and nonce
    $passphrase = explode(":", $passphrase_decode);

    if (empty($passphrase[0]) || empty($passphrase[1])) {
      $this->logger($this::LOG_WARN, sprintf("%s() \$passphrase got invalid data, returning false.", __FUNCTION__));
      return false;
    }

    if ($this->encrypt_library === $this::LIBSODIUM) {
      $data_decrypted = sodium_crypto_secretbox_open($data_decode, sodium_hex2bin($passphrase[1]), sodium_hex2bin($passphrase[0]));
    } else {
      $data_decrypted = openssl_decrypt($data_decode, $this->encrypt_cipher_method, hex2bin($passphrase[0]), OPENSSL_RAW_DATA, hex2bin($passphrase[1]), $tag_decode);
    }
    //var_dump($data_decrypted);
    // If we get false here theres no data to return
    if (!$data_decrypted)
      $this->logger($this::LOG_WARN, sprintf("%s() was unable to decrypt data, returning false.", __FUNCTION__));


    $this->logger($this::LOG_DBUG, array(
      "FUNC" => __FUNCTION__,
      "DATA_DECODE" => ($data_decode) ? "TRUE" : "FALSE",
      "DATA_DECRYPT" => ($data_decrypted) ? $data_decrypted : "FALSE",
      "PASSPHRASE_DECODE" => ($passphrase_decode) ? "TRUE" : "FALSE",
      "TAG" => ($tag) ? "SET" : "UNSET"
    ));

    return $data_decrypted;
  }

  // PHP's default is 24 minutes but should likely be increased
  private function gc(int $max_lifetime = 1440): int|false
  {
    $this->logger($this::LOG_DBUG, sprintf("----%s called %s.----", debug_backtrace()[1]['function'], __FUNCTION__));

    // Get percentage of probability
    $gc_chance = (float) ($this->gc_options['PROBABILITY'] / $this->gc_options['DIVISOR']) * 100;

    $this->logger($this::LOG_INFO, sprintf("GC Chance: %f", $gc_chance));

    // Realistically this probably isn't a good fix; but it should work well
    // enough for now
    if ((int) mt_rand($gc_chance, $this->gc_options['MAX_LIFETIME']) !== (int) $this->gc_options['PROBABILITY']) {
      $this->logger($this::LOG_INFO, "GC Miss, nothing done");
      return false;
    }

    if ($this->connection) {
      $gc_result = $this->connection->prepare(
        "
        DELETE FROM {$this->options['mysql_credentials']['db_name']}.{$this->session_prefix}
        WHERE last_access < FROM_UNIXTIME(:gc_max_lifetime)
        "
      );

      $gc_result->bindValue(":gc_max_lifetime", (time() - $this->gc_options['max_lifetime']));
      $gc_result->execute;

      $collected = $gc_result->rowCount();
    } else {
      $collected = 0;

      foreach (scandir($this->session_location) as $key => $value) {
        if (str_contains($value, $this->session_prefix)) {
          $matched_file = $this->session_location . $value;

          if (filemtime($matched_file) <= (time() - $this->gc_options['max_lifetime'])) {
            if (!unlink($matched_file))
              return false;

            $collected++;
          }
        }
      }
    }

    return $collected;
  }

  private function create_encryption_nonce(): string
  {
    $this->logger($this::LOG_DBUG, sprintf("----%s called %s.----", debug_backtrace()[1]['function'], __FUNCTION__));

    // SODIUM has a preferred max of 24 bytes
    if ($this->encrypt_library === $this::LIBSODIUM)
      return random_bytes(SODIUM_CRYPTO_SECRETBOX_NONCEBYTES);

    // OPENSSL wants a max of 16 random bytes
    return random_bytes(16);
  }

  private function create_encryption_key(): string
  {
    $this->logger($this::LOG_DBUG, sprintf("----%s called %s.----", debug_backtrace()[1]['function'], __FUNCTION__));

    // SODIUM has a preferred max of 32 bytes
    if ($this->encrypt_library === $this::LIBSODIUM)
      return random_bytes(SODIUM_CRYPTO_SECRETBOX_KEYBYTES);

    // OPENSSL has no preferred max, so 32 is fine
    return random_bytes(32);
  }

  // Removes any quotations that may exist in the environment variable.
  private function clean_env_vars(string|int $variable): string|int
  {
    return str_replace(["'", "\""], "", trim($variable));
  }

  // PHP's default loggers have some draw backs that I don't like
  // so here, have a new one
  private function logger(int $type, array|string $message, ?int $code = 0000): bool
  {

    //if (($this::LOG_DBUG !== $this->debug) && ($this::LOG_DBUG === $type))
    if ($this->options['debug'] < $type)
      return true;

    $log_type = array(
      $this::LOG_INFO => array("\033[39m", "INFO"),
      $this::LOG_WARN => array("\033[93m", "WARN"),
      $this::LOG_CRIT => array("\033[31m", "CRIT"),
      $this::LOG_DBUG => array("\033[34m", "DBUG")
    );

    if (!array_key_exists($type, $log_type)) {
      error_log("\033[31m[{$this->session_prefix}]: Invalid type passed to logger, please correct.\033[39m");
      exit();
    }

    $date = new \DateTimeImmutable();
    $timestamp = $date->format("Y-m-d H:i:s T");

    $backtrace = debug_backtrace();

    // When PHP is talking to an SMTP server on windows
    // full stops can be truncated when on a new line
    // this mitigates that
    if (strtoupper(substr(PHP_OS, 0, 3)) === "WIN" && !is_array($message))
      $message = str_replace("\n.", "\n..", $message);


    $message_out = $message;

    if ($this::LOG_DBUG === $this->debug) {

      if (is_array($message))
        $message_out = "Variable output: \n";

      vprintf("<br/><b>[%s][%s][%s](%s:%d):</b> %s <br/>", array(
        $timestamp, $this->session_prefix, $log_type[$type][1], $backtrace[1]['function'], $backtrace[1]['line'], $message_out
      ));

      if (is_array($message)) {
        var_dump($message);

        // We dont want cli or file output
        return true;
      }
    }

    // PHP recommends lines be no longer than 70 characters
    // and terminate with CRLF 
    $message_cli = wordwrap("[{$timestamp}][{$this->session_prefix}]{$log_type[$type][0]}[{$log_type[$type][1]}]({$backtrace[1]['function']}:{$backtrace[1]['line']}): {$message} \r\n", 65, "\r\n" . $log_type[$type][0]);

    // We dont need line splits or color codes for files
    $message_file = "[{$timestamp}][{$this->session_prefix}][{$log_type[$type][1]}]({$backtrace[1]['function']}:{$backtrace[1]['line']}): {$message} \r\n";

    if ($this::LOG_CRIT === $type) {
      // Route to standard error
      file_put_contents("php://stderr", $message_cli);
      throw new \Exception($message, $code);
    }

    file_put_contents("php://stdout", $message_cli);
    file_put_contents($this->session_location . DIRECTORY_SEPARATOR . $this->session_prefix . "_" . date("Y-m-d") . ".log", $message_file . "\r\n", FILE_APPEND | LOCK_EX);

    return true;
  }
  // TODO: i dont even know, try to get variables in script to check when they
  // are changed
  private function tick_logger()
  {
    return null;
    if (empty($this->this_prev)) {
      $this->this_prev = clone ($this);
    }

    foreach ($this as $key => $value) {
      if ($value != $this->this_prev->{$key})
        if (is_int($value) || is_string($value))
          vprintf("<b>[CHANGED]: %s: %s </b><br/>", array($key, $value));
    }

    // FIXME: this will cause __destruct to call twice if tick register
    // is on.
    $this->this_prev = clone ($this);
    // //var_dump($this);

    //    $script = fopen(__FILE__, "r");
    //    $matches = "";
    //   while (($line = fgets($script))) {
    //echo trim($line) . "<br/>";
    //      preg_match_all("/\$([a-zA-Z_\x7f-\xff][a-zA-Z0-9_\x7f-\xff]*)/", trim($line), $matches);
    //    }

    //   //var_dump($matches);
    //   fclose($script);
  }

  // We'll use __destruct as an equal to PHP's close function for sessions
  // There are rare cases where destruct wont be called properly, but those
  // are edge cases we can't support anyway
  public function __destruct()
  {

    if (empty($_SESSION))
      return false;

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

    if ($this::LOG_DBUG == $this->debug)
      ob_end_flush();
  }
}
