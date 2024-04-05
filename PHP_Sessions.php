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

namespace Redux;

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
  private $encrypt_library = 1; // DEFAULT LIBOPENSSL
  private $encrypt_cipher_method = "AES-256-GCM";

  public const LIBOPENSSL = 1;
  public const LIBSODIUM = 2;

  private $compress;
  private $session_id;
  private $session_location;
  private $session_prefix;
  private $session_data_checksum;

  private static $days_valid = 30;
  private $cookie_expire;

  private $gc_options;

  private $debug;

  public const STORAGE_PUT = 1;
  public const STORAGE_GET = 2;
  public const STORAGE_REM = 3;
  public const STORAGE_UPD = 4;

  public const LOG_INFO = 0;
  public const LOG_WARN = 1;
  public const LOG_CRIT = 2;

  public const AUTHORITY_DB = 0;
  public const AUTHORITY_FS = 1;

  private $STDOUT_VALID;
  private $STDERR_VALID;

  public const PHP_STDOUT = "php://stdout";
  public const PHP_STDERR = "php://stderr";

  public function __construct(string $prefix = "PHP_Sessions", ?bool $encrypt = false, ?array $mysql_credentials = array(), ?array $gc_options = array(), ?bool $debug = false)
  {

    // Default is likely the host system's temp folder. 
    // Windows: C:\Windows\Temp 
    // Linux and MacOS: /tmp 
    $this->session_location = sys_get_temp_dir();

    if (empty($prefix) || !ctype_alnum(str_replace("_", "", $prefix))) {
      $this->logger($this::LOG_WARN, "Session Prefix cannot be empty or non-alphanumeric {$prefix} provided; defaulting to PHP_Sessions");
      $prefix = "PHP_Sessions";
    }

    // Default is PHP_Sessions, but can be changed when invoked.
    $this->session_prefix = $prefix;

    $this->debug = $debug;

    if ($this->debug)
      $this->logger($this::LOG_INFO, "==== DEBUG ENABLED ====");

    if ($encrypt) {
      $this->encrypt = $encrypt;

      // Prefer LIBSODIUM if its present
      if (function_exists("sodium_crypto_secretbox")) {
        $this->encrypt_library = $this::LIBSODIUM;
        $this->logger($this::LOG_INFO, "SODIUM is being used as encryption library");
      } else {
        $this->logger($this::LOG_INFO, "OPENSSL is being used as encryption library");
      }
    }

    $this->compress = false;

    // Sets cookie expire time for 30 days by default.
    // TODO: Possibly implement option for developer to choose length
    $this->cookie_expire = time() + (86400 * $this::$days_valid);

    if ($this->debug)
      $this->logger($this::LOG_INFO, "Cookie expire set to: {$this->cookie_expire} ({$this::$days_valid} days)");

    // If no credentials have been provided its assumed we want filesystem storage.
    if (getenv("MYSQL_HOSTNAME") || isset($mysql_credentials[0])) {
      // Database connection info
      $this->host     = ($mysql_credentials) ? $mysql_credentials[0] : $this->clean_env_vars(getenv("MYSQL_HOSTNAME"));
      $this->db_name  = ($mysql_credentials) ? $mysql_credentials[1] : $this->clean_env_vars(getenv("MYSQL_DB_NAME"));
      $this->username = ($mysql_credentials) ? $mysql_credentials[2] : $this->clean_env_vars(getenv("MYSQL_USERNAME"));
      $this->password = ($mysql_credentials) ? $mysql_credentials[3] : $this->clean_env_vars(getenv("MYSQL_USER_PASSWORD"));

      try {
        $this->connection = new \PDO("mysql:host=" . $this->host . ";dbname=" . $this->db_name, $this->username, $this->password);

        $this->connection->setAttribute(\PDO::ATTR_EMULATE_PREPARES, 1);
        $this->connection->setAttribute(\PDO::ATTR_ERRMODE, \PDO::ERRMODE_EXCEPTION);
      } catch (\PDOException $e) {
        $this->logger($this::LOG_WARN, "Building database connection failed with exception: {$e->getCode()}: {$e->getMessage()} on line {$e->getLine()}");
        // If database connection fails we'll use $connection's status
        // to force filesystem use later.
        $this->connection = false;
      }
    }

    // Set default garbage collection
    if (empty($gc_options)) {
      $this->gc_options = array(
        "probability" => 1,
        "divisor" => 100,
        "max_lifetime" => 1440
      );
    }

    // If filesystem isnt writable flag $filesystem to false.
    if (!is_writable($this->session_location))
      $this->filesystem = false;

    // If database and filesystem have failed we have no path for recovery, so
    // throw an Exception with code 0001 entailing critical failure. 
    if (false === $this->filesystem && false === $this->connection)
      throw new \Exception("All storage methods are unavailable.", 0001);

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
                `data` BLOB,
                mac_tag VARCHAR(48) DEFAULT NULL,
                session_csrf VARCHAR(128) NOT NULL,
                expires DATETIME DEFAULT NULL,
                last_modified DATETIME DEFAULT CURRENT_TIMESTAMP,
                last_access DATETIME DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
                created DATETIME DEFAULT CURRENT_TIMESTAMP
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
    #$this->validate_session("74c20f0be35b9ce90dfd1182757e4af7014cc172da569666");

    // Hand off to open to handle verification or creation
    if (!$this->open($_COOKIE)) {
      if ($this->debug)
        $this->logger($this::LOG_WARN, "Session Open failed, attempting to create a new session.");

      if (!$this->create()) {
        if ($this->debug)
          $this->logger($this::LOG_CRIT, "Session Create failed, no path for recovery, throwing excpetion.");
        throw new \Exception("Unable to open or create session. Please enable debugging and check log or console.", 0001);
      }
    }

    var_dump($_SESSION);
    $_SESSION['test'] = "123";
  }

  public function validate_session(string $session_id): bool
  {
    // Validate ID and update last_access everytime we're called. Update should
    // silently fail if no entry exists
    if ($this->connection) {
      $session_exist_check = $this->connection->prepare("
        SELECT * FROM {$this->db_name}.{$this->session_prefix}
        WHERE session_id = :session_id;
        UPDATE {$this->db_name}.{$this->session_prefix}
        SET last_access = NOW()
        WHERE session_id = :session_id;
      ");

      $session_exist_check->bindValue(":session_id", $session_id);
      if (!$session_exist_check->execute()) {
        $this->logger($this::LOG_CRIT, sprintf("%s() was unable to validate session due to database failure, falling back to filesystem copy."));
        $this->connection = false;
      }

      do {
        // We dont need this loop if the previous execute failed
        if (!$this->connection)
          break;

        // We only want the SELECT success/failure since UPDATE can return
        // false-y when called in the same second.
        if (empty($session_exist_db))
          $session_exist_db = $session_exist_check->fetch(\PDO::FETCH_ASSOC);
        //($session_exist_check->rowCount() !== 0) ? true : false;
      } while ($session_exist_check->nextRowset());
    }

    // Because we can fallback the filesystem should always be checked in case
    // database comes back 
    $session_file = $this->session_location . DIRECTORY_SEPARATOR . $this->session_prefix . "_" . $session_id;

    $session_exist_fs = (file_exists($session_file) && filesize($session_file) > 0) ? filemtime($session_file) : false;

    if ($session_exist_fs)
      touch($session_file, filemtime($session_file), time());


    if ($session_exist_db && $session_exist_fs) {
      $this->logger($this::LOG_INFO, sprintf("Session ID: %s has candidates on both filesystem and database. Considering newest candidate the authority.", $session_id));

      $authority = (strtotime($session_exist_db['last_modified']) >= $session_exist_fs) ? $this::AUTHORITY_DB : $this::AUTHORITY_FS;

      return $this->authority_sync($authority, $session_id);
    }

    // Temp until we fully establish database->filesystem redundancy
    if ($session_exist_db || $session_exist_fs)
      return true;

    return false;
  }

  // Please note this function DOES NOT check for validity currently, 
  // that should be taken care of elsewhere
  private function authority_sync(int $authority, string $session_id): bool
  {

    $session_file = $this->session_location . DIRECTORY_SEPARATOR . $this->session_prefix . "_" . $session_id;

    // Shouldnt need to check if file exists if we're called
    $session_file_contents = json_decode(file_get_contents($session_file), true);

    if ($this->connection) {
      switch ($authority) {
        case $this::AUTHORITY_DB:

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
            "data" => $session_db_contents['data'],
            "expires" => $session_db_contents['expires']
          ));

          $session_file_contents = file_put_contents($session_file, $data_encode);

          if (!$session_file_contents) {
            $this->logger($this::LOG_CRIT, sprintf("%s() was unable to sync database to filesystem. Exiting with failure.", __FUNCTION__));
            return false;
          }

          break;

        case $this::AUTHORITY_FS:

          $session_db_query = $this->connection->prepare("
            UPDATE {$this->db_name}.{$this->session_prefix}
            SET `data` = :data,
                session_csrf = :session_csrf
            WHERE session_id = :session_id
          ");

          $session_db_query->bindValue(":session_id", $session_id);
          $session_db_query->bindValue(":data", $session_file_contents['data']);
          $session_db_query->bindValue(":session_csrf", $session_file_contents['session_csrf']);
          if (!$session_db_query->execute()) {
            $this->logger($this::LOG_CRIT, sprintf("%s() was unable to sync filesystem to database.", __FUNCTION__));
          }

          break;
      }
    } else {
      $this->logger($this::LOG_CRIT, sprintf("%s() called but we don't have a database; exiting with failure.", __FUNCTION__));
      return false;
    }

    return true;
  }

  private function storage_interface(int $method, string $session_id, array $session_data = array()): bool|array
  {

    $session_exist = $this->validate_session($session_id);

    $session_file = $this->session_location . DIRECTORY_SEPARATOR . $this->session_prefix . "_" . $session_id;

    switch ($method) {
      case $this::STORAGE_PUT:

        if (!isset($session_data))
          throw new \Exception("STORAGE_PUT in Storage_Interface requires a data array.", 0003);

        if ($session_exist) {
          if ($this->debug)
            $this->logger($this::LOG_WARN, "STORAGE_PUT: {$session_id} already exists.");
          return false;
        }

        // I dislike this, but its fast and reliable.
        $session_data = array("session_id" => $session_id) + $session_data;

        if ($this->connection) {
          $session_data_put = $this->connection->prepare("
            INSERT INTO {$this->db_name}.{$this->session_prefix}
            (session_id, `data`, session_csrf, mac_tag, expires, last_modified, last_access, created) VALUES
            (:session_id, :data, :session_csrf, :mac_tag, FROM_UNIXTIME(:expires), NOW(), NOW(), NOW())
            ");

          foreach ($session_data as $key => $value) {
            if (is_numeric($value)) {
              $session_data_put->bindValue(":" . $key, $value, \PDO::PARAM_INT);
            } else {
              $session_data_put->bindValue(":" . $key, $value);
            }
          }

          try {
            // Returns true on success, false on failure.
            $session_data_result = $session_data_put->execute();
          } catch (\PDOException $e) {
            $this->logger($this::LOG_WARN, "SESSION_PUT: Caught PDOException: {$e->getCode()}: {$e->getMessage()} on line {$e->getLine()}");
          }
        } else {
          if ($this->encrypt)
            $session_data = $this->encrypt(json_encode($session_data));

          $session_data_put = file_put_contents(
            $session_file,
            ($this->encrypt) ? $session_data['data'] : json_encode($session_data),
            LOCK_EX
          );

          // We only want to return proper booleans, by default file_put_contents
          // returns bytes written. While truthy, I'd rather rely on binary returns
          $session_data_result = ($session_data_put) ? true : false;
        }
        break;

      case $this::STORAGE_GET:

        if (!$session_exist) {
          if ($this->debug)
            $this->logger($this::LOG_WARN, "STORAGE_GET: {$session_id} does not exist.");
          return false;
        }

        if ($this->connection) {
          $session_data_get = $this->connection->prepare("
              SELECT * FROM {$this->db_name}.{$this->session_prefix}
              WHERE session_id = :session_id
            ");

          $session_data_get->bindValue(":session_id", $session_id);
          $session_data_get->execute();

          try {
            $session_data_result = $session_data_get->fetchAll(\PDO::FETCH_ASSOC);

            // Starting in PHP8 PDO FetchAll no longer returns false when no results are found,
            // now it returns an empty array.
            $session_data_result = (!empty($session_data_result)) ? $session_data_result[0] : false;
          } catch (\PDOException $e) {
            $this->logger($this::LOG_WARN, "STORAGE_GET: Caught PDOException: {$e->getCode()}: {$e->getMessage()} on line {$e->getLine()}");
          }

          if ($this->encrypt)
            $session_data_result['data'] = $this->decrypt($session_data_result['data'], $_COOKIE[$this->session_prefix . "_key"]);
        } else {
          $session_data_get = json_decode(file_get_contents($session_file), true);
          if ($this->encrypt)
            $session_data_get['data'] = $this->decrypt($session_data_get['data'], $_COOKIE[$this->session_prefix . "_key"]);

          if ($session_data_get) {
            $session_data_result = array(
              "session_id"  => $session_data_get['session_id'],
              "session_csrf" => $session_data_get['session_csrf'],
              "data"        => $session_data_get['data'],
              "last_access" => fileatime($session_file)
            );
          } else {
            $session_data_result = false;
          }
          //$session_data_result = ($session_data_get) ? json_decode($session_data_get, true) : false;
        }
        break;
      case $this::STORAGE_REM:

        if (!$session_exist)
          return false;

        if ($this->connection) {
          $session_data_rem = $this->connection->prepare("
            DELETE FROM {$this->db_name}.{$this->session_prefix}
            WHERE session_id = :session_id
          ");

          $session_data_rem->bindValue(":session_id", $session_id);

          $session_data_rem->execute();

          $session_data_result = ($session_data_rem->rowCount() > 0) ? true : false;
        } else {
          $session_data_result = unlink($session_file);
        }
        break;

      case $this::STORAGE_UPD:

        if (!$session_exist)
          return false;

        if (!empty($session_data)) {
          $session_data = array(
            "session_id" => $session_data['session_id'],
            "session_csrf" => $session_data['session_csrf'],
            "expires" => $session_data['expires']
          );
        }

        if ($this->connection) {
          $session_data_upd = $this->connection->prepare("
            UPDATE {$this->db_name}.{$this->session_prefix}
            SET `data` = :data,
                last_modified = NOW()
            WHERE session_id = :session_id
          ");

          $session_data_upd->bindValue(":data", ($this->encrypt) ? $session_data['data'] : json_encode($session_data));
          $session_data_upd->bindValue(":session_id", $session_id);

          $session_data_upd->execute();

          $session_data_result = ($session_data_upd->rowCount() > 0) ? true : false;
        } else {
          $session_data_upd = file_put_contents($session_file, json_encode(array(
            "session_id" => $session_data['session_id'],
            "data" => $session_data['data'],
            "session_csrf" => $session_data['session_csrf'],
            "expires" => $session_data['expires']
          )));
        }
        break;

      default:
        throw new \Exception("No suitable method provided to storage_interface. Value: " . $method, 0002);
    }

    // Ensure we're returning an expected value, either array or bool.
    return (isset($session_data_result) && (is_array($session_data_result) || is_bool($session_data_result))) ? $session_data_result : false;
  }


  private function create(): bool
  {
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
        if (!$check_id->execute()) {
          $this->logger($this::LOG_CRIT, sprintf("PDO Execute in %s() failed, did database disappear? Line: %d", __CLASS__, __LINE__));
          return false;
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
      setcookie($this->session_prefix . "_key", $encrypted_data['packed_passphrase'], $this->cookie_expire);
      $_COOKIE[$this->session_prefix . "_key"] = $encrypted_data['packed_passphrase'];
    }

    $data = ($this->encrypt) ? $encrypted_data['data'] : json_encode(array()); // Initialize empty JSON array 
    $this->session_data_checksum = hash("sha256", $data);

    setcookie($this->session_prefix, $session_id, $this->cookie_expire);
    setcookie($this->session_prefix . "_csrf", $csrf_token, $this->cookie_expire);

    $_COOKIE[$this->session_prefix] = $session_id;
    $_COOKIE[$this->session_prefix . "_csrf"] = $csrf_token;

    // TODO: Handle excpetion
    try {
      $session_create = $this->storage_interface($this::STORAGE_PUT, $session_id, array(
        "session_id" => $session_id,
        "data" => $data,
        "session_csrf" => $csrf_token,
        "mac_tag" => ($this->encrypt) ? $encrypted_data['tag'] : false,
        "expires" => $this->cookie_expire
      ));

      if (!$session_create) {
        $this->logger($this::LOG_CRIT, sprintf("Function %s\%s failed to create session: %s, database or filesystem inaccessible. Line: %d", __CLASS__, __FUNCTION__, $session_id, __LINE__));
        return false;
      }
    } catch (\PDOException $e) {
      var_dump($e);
      return false;
    }

    return true;
  }

  private function open(array $cookie): bool
  {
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
        $this->logger($this::LOG_CRIT, sprintf(
          "Function: create() in %s\%s returned false; attempting fallback to filesystem.",
          __CLASS__,
          __FUNCTION__
        ));

        if (!$this->filesystem) {
          $this->logger($this::LOG_CRIT, "Unable to fallback to filesystem; throwing exception.");
          throw new \Exception("Filesystem fallback unavailable, please check that {$this->session_location} is writable.", 0002);
        }

        $this->connection = false;

        if (!$this->create()) {
          $this->logger($this::LOG_CRIT, "Fallback to filesystem create() failed; throwing exception.");
          throw new \Exception("Filesystem fallback failed, did filesystem become inaccessible?", 0003);
        }
      }
    }

    try {
      $session_data = $this->storage_interface($this::STORAGE_GET, $_COOKIE[$this->session_prefix]);
    } catch (\Exception $e) {
      $this->logger($this::LOG_CRIT, sprintf(
        "Function: %s() in %s caught exception %d: %s on line %d.",
        __FUNCTION__,
        __CLASS__,
        $e->getCode(),
        $e->getMessage(),
        $e->getLine()
      ));
      return false;
    }

    if (!$session_data) {
      $this->logger($this::LOG_CRIT, sprintf("%s() failed to get usable session data, exiting with failure.", __FUNCTION__));
      return false;
    }

    //if ($this->encrypt)
    //  $session_data['data'] = $this->decrypt($session_data['data'], $_COOKIE[$this->session_prefix . "_key"]);

    //if (!$session_data)
    //  return false;

    // If the data is the same we dont want to push to the database
    $this->session_data_checksum = hash("sha256", $session_data['data']);

    $session_data['data'] = json_decode($session_data['data'], true);

    // So we can use in __destruct
    $this->session_id = $session_data['session_id'];

    $_SESSION = array(
      "session_id"  => $session_data['session_id'],
      "session_csrf"  => $session_data['session_csrf'],
      "expires"      => $session_data['expires']
    ) + $session_data['data'];

    return true;
  }

  private function write(string $session_id, array $session_data): bool
  {

    // We only want to push data if theres something new.
    if (hash_equals($this->session_data_checksum, hash("sha256", json_encode($session_data))))
      return true;

    //if ($this->encrypt) {
    // STORAGE_UPD will passively encode arrays that arent encrypted
    // and if encryption is on it will look for the data here.
    //  $encrypted_data = $this->encrypt(json_encode($session_data));

    //  if (!$encrypted_data)
    //    return false;

    //  $session_data['data'] = $encrypted_data['data'];
    //  var_dump($encrypted_data);
    //  setcookie($this->session_prefix . "_key", $encrypted_data['packed_passphrase'], $this->cookie_expire);
    //}
    //

    try {
      $session_write = $this->storage_interface($this::STORAGE_UPD, $session_id, $session_data);
    } catch (\Exception $e) {
      var_dump($e);
      return false;
    }
    var_dump($session_write);
    // Should return true or false
    return $session_write;
  }

  private function generate_csrf_token(string $session_id, ?string $secret = null): string
  {
    $secret = (null !== getenv('APP_SECRET')) ? getenv('APP_SECRET') : $secret;

    if (null == $secret)
      throw new \Exception("\$secret cannot be null if APP_SECRET is not set in environment!", 0004);

    // Overkill for sure, but its low cost and makes me feel smart.
    return hash_hmac("sha512", hash("sha256", $session_id . bin2hex(random_bytes(20))), $secret);
  }

  // TODO: Stress encrypt function for failure scenarios
  private function encrypt(string $data): bool|array
  {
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

    // At first glance this bin2hex looks useless, but it allows us to control the output
    // within a hexidecimal typeset. Passing the binary can result in splits on : to behave
    // erratically
    return array(
      "packed_passphrase" => base64_encode(bin2hex($passphrase) . ":" . bin2hex($nonce)),
      "data" => base64_encode($encrypted_binary),
      "tag" => (!empty($tag)) ? base64_encode($tag) : false
    );
  }

  public function decrypt(string $data, string $packed_passphrase, ?string $tag = null): bool|string
  {
    $data_decode = base64_decode($data, true);
    $passphrase_decode = base64_decode($packed_passphrase, true);
    $tag_decode = ($this->encrypt_library !== $this::LIBSODIUM) ? base64_decode($tag, true) : true;

    // If base64_decode returns false for any of these consider compromised
    if (!$data_decode || !$passphrase_decode || !$tag_decode) {
      $this->logger($this::LOG_INFO, "Either data [{$data_decode}], <br/> passphrase [{$passphrase_decode}], <br/> or tag [{$tag_decode}] (should be 1 if SODIUM is in use), are empty.");
      return false;
    }

    // Unpack key and nonce
    $passphrase = explode(":", $passphrase_decode);

    if ($this->encrypt_library === $this::LIBSODIUM) {
      $data_decrypted = sodium_crypto_secretbox_open($data_decode, sodium_hex2bin($passphrase[1]), sodium_hex2bin($passphrase[0]));
    } else {
      $data_decrypted = openssl_decrypt($data_decode, $this->encrypt_cipher_method, hex2bin($passphrase[0]), OPENSSL_RAW_DATA, hex2bin($passphrase[1]), $tag_decode);
    }

    // If we get false here theres no data to return
    if (!$data_decrypted)
      $this->logger($this::LOG_CRIT, sprintf("%s() was unable to decrypt data. Exiting with failure.", __FUNCTION__));

    return $data_decrypted;
  }

  // PHP's default is 24 minutes but should likely be increased
  private function gc(int $max_lifetime = 1440): int|false
  {
    // Get percentage of probability
    $gc_chance = (float) ($this->gc_options['probability'] / $this->gc_options['divisor']) * 100;

    $this->logger($this::LOG_INFO, sprintf("GC Chance: %f", $gc_chance));

    // Realistically this probably isn't a good fix; but it should work well
    // enough for now
    if ((int) mt_rand($gc_chance, $this->gc_options['max_lifetime']) !== (int) $this->gc_options['probability']) {
      $this->logger($this::LOG_INFO, "GC Miss, nothing done");
      return false;
    }

    if ($this->connection) {
      $gc_result = $this->connection->prepare(
        "
        DELETE FROM {$this->db_name}.{$this->session_prefix}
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
    // SODIUM has a preferred max of 24 bytes
    if ($this->encrypt_library === $this::LIBSODIUM)
      return random_bytes(SODIUM_CRYPTO_SECRETBOX_NONCEBYTES);

    // OPENSSL wants a max of 16 random bytes
    return random_bytes(16);
  }

  private function create_encryption_key(): string
  {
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
  private function logger(int $type, string $message): bool
  {
    $log_type = array(
      $this::LOG_INFO => array("\033[39m", "INFO"),
      $this::LOG_WARN => array("\033[93m", "WARN"),
      $this::LOG_CRIT => array("\033[31m", "CRIT")
    );

    if (!array_key_exists($type, $log_type)) {
      error_log("\033[31m[{$this->session_prefix}]: Invalid type passed to logger, please correct.\033[39m");
      exit();
    }

    $date = new \DateTimeImmutable();
    $timestamp = $date->format("Y-m-d H:i:s T");

    // When PHP is talking to an SMTP server on windows
    // full stops can be truncated when on a new line
    // this mitigates that
    if (strtoupper(substr(PHP_OS, 0, 3)) === "WIN")
      $message = str_replace("\n.", "\n..", $message);

    // PHP recommends lines be no longer than 70 characters
    // and terminate with CRLF 
    $message_cli = wordwrap("[{$timestamp}][{$this->session_prefix}]{$log_type[$type][0]}[{$log_type[$type][1]}]: {$message} \r\n", 65, "\r\n" . $log_type[$type][0]);

    // We dont need line splits or color codes for files
    $message_file = "[{$timestamp}][{$this->session_prefix}][{$log_type[$type][1]}]: {$message} \r\n";

    // If called from __destruct this wont trigger because we wont
    // have the output stream anymore
    if ($this->debug)
      vprintf("<br/><b>[%s][%s][%s]:</b> %s <br/>", array(
        $timestamp, $this->session_prefix, $log_type[$type][1], $message
      ));

    if ($this::LOG_CRIT === $type) {
      // Route to standard error
      file_put_contents("php://stderr", $message_cli);
      return true;
    }

    file_put_contents("php://stdout", $message_cli);
    file_put_contents($this->session_location . DIRECTORY_SEPARATOR . $this->session_prefix . "_" . date("Y-m-d") . ".log", $message_file . "\r\n", FILE_APPEND | LOCK_EX);

    return true;
  }

  // We'll use __destruct as an equal to PHP's close function for sessions
  // There are rare cases where destruct wont be called properly, but those
  // are edge cases we can't support anyway
  public function __destruct()
  {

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
      if (!$this->write($this->session_id, $_SESSION))
        error_log("[{$this->session_prefix}]: Session Write on class destruct failed. ID: {$this->session_id}");
    } catch (\Exception $e) {
      error_log("[{$this->session_prefix}]: Call to write on class destruct caught an exception: {$e->getCode()}: {$e->getMessage()} on line {$e->getLine()}");
    }

    $this->connection = null;
  }
}
