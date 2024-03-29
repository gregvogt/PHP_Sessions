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

use DateTimeImmutable;
use Exception;

interface Session_Interface
{
}

class Session implements Session_Interface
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

  private $STDOUT_VALID;
  private $STDERR_VALID;

  public const PHP_STDOUT = "php://stdout";
  public const PHP_STDERR = "php://stderr";

  public function __construct(string $prefix = "PHP_Sessions", ?bool $encrypt = false, ?array $mysql_credentials = array(), ?array $gc_options = array(), ?bool $debug = false)
  {

    $this->debug = $debug;

    if ($encrypt) {
      $this->encrypt = $encrypt;

      // Prefer LIBSODIUM if its present
      if (function_exists("sodium_crypto_secretbox"))
        $this->encrypt_library = $this::LIBSODIUM;

      // Not sure how stable the return is on this function for 25 is 
      // aes-256-cbc-hmac-sha256.
      //$this->encrypt_cipher_method = openssl_get_cipher_methods()[25];
    }

    // Default is likely the host system's temp folder. 
    // Windows: C:\Windows\Temp 
    // Linux and MacOS: /tmp 
    $this->session_location = sys_get_temp_dir();

    // Default is PHP_Sessions, but can be changed when invoked.
    $this->session_prefix = $prefix;

    // Sets cookie expire time for 30 days by default.
    // TODO: Possibly implement option for developer to choose length
    $this->cookie_expire = time() + (86400 * $this::$days_valid);

    // If no credentials have been provided its assumed we want filesystem storage.
    if (getenv("MYSQL_HOSTNAME") || isset($mysql_credentials[0])) {
      // Database connection info
      $this->host     = ($mysql_credentials) ? $mysql_credentials[0] : $this->clean_env_vars(getenv("MYSQL_HOSTNAME"));
      $this->db_name  = ($mysql_credentials) ? $mysql_credentials[1] : $this->clean_env_vars(getenv("MYSQL_DB_NAME"));
      $this->username = ($mysql_credentials) ? $mysql_credentials[2] : $this->clean_env_vars(getenv("MYSQL_USERNAME"));
      $this->password = ($mysql_credentials) ? $mysql_credentials[3] : $this->clean_env_vars(getenv("MYSQL_USER_PASSWORD"));

      try {
        $this->connection = new \PDO("mysql:hosst=" . $this->host . ";dbname=" . $this->db_name, $this->username, $this->password);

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
                csrf_token VARCHAR(128) NOT NULL,
                expires DATETIME DEFAULT NULL,
                last_access DATETIME DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
                created DATETIME DEFAULT CURRENT_TIMESTAMP
              );
            ");

            if (!$table_created)
              $this->connection = false;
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


    // If encryption is on and either the key cookie is empty or malformed
    // unset primary Session ID cookie to force a create.
    if ($this->encrypt)
      if (
        empty($_COOKIE[$this->session_prefix . "_key"]) ||
        !base64_decode($_COOKIE[$this->session_prefix . "_key"], true)
      )
        unset($_COOKIE[$this->session_prefix]);

    // We control _SESSION, no touchy before we're done
    $_SESSION = null;

    if (
      empty($_COOKIE[$this->session_prefix]) ||
      empty($_COOKIE[$this->session_prefix . "_csrf"]) ||
      !ctype_xdigit($_COOKIE[$this->session_prefix]) ||
      !ctype_xdigit($_COOKIE[$this->session_prefix . "_csrf"])
    ) {
      $session_cookie = $this->create();

      if ($this->encrypt)
        $_COOKIE[$this->session_prefix . "_key"] = $session_cookie['session_key'];

      $_COOKIE[$this->session_prefix] = $session_cookie['session_id'];
      $_COOKIE[$this->session_prefix . "_csrf"] = $session_cookie['session_csrf'];
    }

    // TODO: Develop recovery methods for these failures

    // There should be no reason an open wont work
    if (!$this->open($_COOKIE[$this->session_prefix]))
      if (!$this->create())
        throw new \Exception("Open failed and Create recovery failed.");

    var_dump($_SESSION);

    $_SESSION['test123'] = "222";

    //if (!$this->write($_SESSION['session_id'], $_SESSION))
    //  throw new \Exception("Write session failed");
    //
  }

  private function storage_interface(int $method, string $session_id, array $session_data = array()): bool|array
  {

    // If theres no connection lets build the file location for later
    if (!$this->connection)
      $session_file = $this->session_location . DIRECTORY_SEPARATOR . $this->session_prefix . "_" . $session_id;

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
      $session_exist_check->execute();

      do {
        // We only want the SELECT success/failure since UPDATE can returns
        // false-y when called in the same second.
        if (empty($session_exist))
          $session_exist = ($session_exist_check->rowCount() !== 0) ? true : false;
      } while ($session_exist_check->nextRowset());

      //$session_exist = (!empty($session_exist_check->fetchAll(\PDO::FETCH_ASSOC))) ? true : false;
    } else {
      $session_exist = (file_exists($session_file) && filesize($session_file) > 0);

      // Update file access time while maintaining modify time
      if ($session_exist)
        touch($session_file, filemtime($session_file), time());
    }

    switch ($method) {
      case $this::STORAGE_PUT:

        if (!isset($session_data))
          throw new \Exception("STORAGE_PUT in Storage_Interface requires a data array.", 0003);

        if ($session_exist)
          return false;

        // I dislike this, but its fast and reliable.
        $session_data = array("session_id" => $session_id) + $session_data;

        if ($this->connection) {
          $session_data_put = $this->connection->prepare("
            INSERT INTO {$this->db_name}.{$this->session_prefix}
            (session_id, `data`, csrf_token, mac_tag, expires, last_access, created) VALUES
            (:session_id, :data, :csrf_token, :mac_tag, FROM_UNIXTIME(:expires), NOW(), NOW())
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
            // TODO: handle exception data
            var_dump($e);
          }
        } else {
          $session_data_put = file_put_contents(
            $session_file,
            json_encode($session_data),
            LOCK_EX
          );

          // We only want to return proper booleans, by default file_put_contents
          // returns bytes written. While truthy, I'd rather rely on binary returns
          $session_data_result = ($session_data_put) ? true : false;
        }
        break;

      case $this::STORAGE_GET:

        if (!$session_exist)
          return false;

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
            // TODO: handle exception data
            var_dump($e);
          }
        } else {
          $session_data_get = file_get_contents($session_file);


          var_dump($session_data_get);
          if ($session_data_get) {
            $session_data_result = array(
              "session_id"  => $session_id,
              "data"        => $session_data_get,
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

        if ($this->connection) {
          $session_data_upd = $this->connection->prepare("
            UPDATE {$this->db_name}.{$this->session_prefix}
            SET `data` = :data
            WHERE session_id = :session_id
          ");

          $session_data_upd->bindValue(":data", ($this->encrypt) ? $session_data['data'] : json_encode($session_data));
          $session_data_upd->bindValue(":session_id", $session_id);

          $session_data_upd->execute();

          $session_data_result = ($session_data_upd->rowCount() > 0) ? true : false;
        } else {
          $session_data_upd = file_put_contents($session_file, $session_data);
        }
        break;

      default:
        throw new \Exception("No suitable method provided to storage_interface. Value: " . $method, 0002);
    }

    // Ensure we're returning an expected value, either array or bool.
    return (isset($session_data_result) && (is_array($session_data_result) || is_bool($session_data_result))) ? $session_data_result : false;
  }


  private function create(): bool|array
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
        $check_id->execute();

        $check_result = $check_id->rowCount();
      } else {
        $check_result = (file_exists($this->session_location . DIRECTORY_SEPARATOR . $this->session_prefix . "_" . $session_id));
      }
    } while ($check_result >= 1);

    // So we can use it in __destruct
    $this->session_id = $session_id;

    $csrf_token = $this->generate_csrf_token($session_id);

    if ($this->encrypt) {
      $encrypted_data = $this->encrypt("[]");
      setcookie($this->session_prefix . "_key", $encrypted_data['packed_passphrase'], $this->cookie_expire);
    }

    $data = ($this->encrypt) ? $encrypted_data['data'] : "[]"; // Initialize empty JSON array 
    $this->session_data_checksum = hash("sha265", $data);

    $data_array = array(
      "session_id" => $session_id,
      "data" => $data,
      "csrf_token" => $csrf_token,
      "mac_tag" => ($this->encrypt) ? $encrypted_data['tag'] : false,
      "expires" => $this->cookie_expire
    );

    setcookie($this->session_prefix, $session_id, $this->cookie_expire);
    setcookie($this->session_prefix . "_csrf", $csrf_token, $this->cookie_expire);

    // TODO: Handle excpetion
    try {
      $this->storage_interface($this::STORAGE_PUT, $session_id, $data_array);
    } catch (\Exception $e) {
      var_dump($e);
      return false;
    }

    // Populate session with the basics so we dont have to call open()
    $_SESSION = array(
      "session_id" => $session_id,
      "session_csrf" => $csrf_token,
      "expires" => date("Y-m-d H:i:s", $this->cookie_expire) // Normalize to MYSQL's datetime
    );

    return array(
      "session_id" => $session_id,
      "session_key" => ($this->encrypt) ? $encrypted_data['packed_passphrase'] : "ENCRYPTION OFF",
      "session_csrf" => $csrf_token
    );
  }

  private function open(string $session_id): bool
  {

    try {
      $session_data = $this->storage_interface($this::STORAGE_GET, $session_id);
    } catch (\Exception $e) {
      var_dump($e);
      return false;
    }

    if (!$session_data)
      return false;

    if ($this->encrypt)
      $session_data['data'] = $this->decrypt($session_data['data'], $_COOKIE[$this->session_prefix . "_key"]);

    if (!$session_data)
      return false;

    // If the data is the same we dont want to push to the database
    $this->session_data_checksum = hash("sha256", $session_data['data']);

    $session_data['data'] = json_decode($session_data['data'], true);

    // So we can use in __destruct
    $this->session_id = $session_data['session_id'];

    $_SESSION = array(
      "session_id"  => $session_data['session_id'],
      "session_csrf"  => $session_data['csrf_token'],
      "expires"      => $session_data['expires']
    ) + $session_data['data'];

    return true;
  }

  private function write(string $session_id, array $session_data): bool
  {
    unset($session_data['session_id']);
    unset($session_data['session_csrf']);
    unset($session_data['expires']);

    // We only want to push data if theres something new.
    if (hash_equals($this->session_data_checksum, hash("sha256", json_encode($session_data))))
      return true;

    if ($this->encrypt) {
      // STORAGE_UPD will passively encode arrays that arent encrypted
      // and if encryption is on it will look for the data here.
      $encrypted_data = $this->encrypt(json_encode($session_data));

      if (!$encrypted_data)
        return false;

      $session_data['data'] = $encrypted_data['data'];
      var_dump($encrypted_data);
      setcookie($this->session_prefix . "_key", $encrypted_data['packed_passphrase'], $this->cookie_expire);
    }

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

    if (!$encrypted_binary)
      return false;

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
    if (!$data_decode || !$passphrase_decode || !$tag_decode)
      return false;

    // Unpack key and nonce
    $passphrase = explode(":", $passphrase_decode);

    if ($this->encrypt_library === $this::LIBSODIUM) {
      $data_decrypted = sodium_crypto_secretbox_open($data_decode, sodium_hex2bin($passphrase[1]), sodium_hex2bin($passphrase[0]));
    } else {
      $data_decrypted = openssl_decrypt($data_decode, $this->encrypt_cipher_method, hex2bin($passphrase[0]), OPENSSL_RAW_DATA, hex2bin($passphrase[1]), $tag_decode);
    }

    // If we get false here theres no data to return
    if (!$data_decrypted)
      return false;

    return $data_decrypted;
  }

  // PHP's default is 24 minutes but should likely be increased
  private function gc(int $max_lifetime = 1440): int|false
  {
    // Get percentage of probability
    $gc_chance = (float) ($this->gc_options['probability'] / $this->gc_options['divisor']) * 100;

    // Realistically this probably isn't a good fix; but it should work well
    // enough for now
    if ((int) mt_rand($gc_chance, $this->gc_options['max_lifetime']) !== (int) $this->gc_options['probability'])
      return false;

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
      $this::LOG_INFO => array("\033[39m", "[INFO]"),
      $this::LOG_WARN => array("\033[93m", "[WARN]"),
      $this::LOG_CRIT => array("\033[31m", "[CRIT]")
    );

    if (!array_key_exists($type, $log_type)) {
      error_log("\033[31m[{$this->session_prefix}]: Invalid type passed to logger, please correct.\033[39m");
      exit();
    }

    $date = new DateTimeImmutable();
    $timestamp = $date->format("Y-m-d H:m:i T");

    // When PHP is talking to an SMTP server on windows
    // full stops can be truncated when on a new line
    // this mitigates that
    if (strtoupper(substr(PHP_OS, 0, 3)) === "WIN")
      $message = str_replace("\n.", "\n..", $message);

    // PHP recommends lines be no longer than 70 characters
    // and terminate with CRLF 
    $message_cli = wordwrap("[{$timestamp}][{$this->session_prefix}]{$log_type[$type][0]}{$log_type[$type][1]}: {$message}", 65, "\r\n" . $log_type[$type][0]);

    // We dont need line splits or color codes for files
    $message_file = "[{$timestamp}][{$this->session_prefix}]{$log_type[$type][1]}: {$message}";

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
