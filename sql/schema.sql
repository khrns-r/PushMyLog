CREATE TABLE IF NOT EXISTS meta (
  k VARCHAR(40) NOT NULL PRIMARY KEY,
  v VARCHAR(255) NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS users (
  id INT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
  name VARCHAR(64) NOT NULL UNIQUE,
  pass_hash VARCHAR(255) NOT NULL,
  totp_secret VARCHAR(64) NULL COMMENT 'base32; NULL until an authenticator app is confirmed',
  totp_step BIGINT UNSIGNED NOT NULL DEFAULT 0 COMMENT 'last used time step, so a code works once'
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS recovery_codes (
  user_id INT UNSIGNED NOT NULL,
  code_hash BINARY(32) NOT NULL,
  PRIMARY KEY (user_id, code_hash)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS login_failures (
  ip VARBINARY(16) NOT NULL,
  at INT UNSIGNED NOT NULL,
  KEY by_ip (ip, at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS clients (
  id SMALLINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
  name VARCHAR(64) NOT NULL UNIQUE,
  type VARCHAR(16) NOT NULL DEFAULT 'auto',
  daily_quota INT UNSIGNED NOT NULL DEFAULT 200000,
  active TINYINT(1) NOT NULL DEFAULT 1
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS api_keys (
  id INT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
  client_id SMALLINT UNSIGNED NOT NULL,
  key_hash BINARY(32) NOT NULL UNIQUE,
  hint CHAR(4) NOT NULL,
  created_at INT UNSIGNED NOT NULL,
  KEY by_client (client_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS usage_daily (
  client_id SMALLINT UNSIGNED NOT NULL,
  day DATE NOT NULL,
  n INT UNSIGNED NOT NULL DEFAULT 0,
  bytes BIGINT UNSIGNED NOT NULL DEFAULT 0,
  last_at INT UNSIGNED NOT NULL DEFAULT 0,
  PRIMARY KEY (client_id, day)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS logs (
  client_id SMALLINT UNSIGNED NOT NULL,
  ts BIGINT UNSIGNED NOT NULL COMMENT 'UTC milliseconds',
  event_id BINARY(16) NOT NULL,
  received_at BIGINT UNSIGNED NOT NULL,
  level TINYINT UNSIGNED NOT NULL COMMENT 'syslog severity, 0 emergency to 7 debug',
  host VARCHAR(64) NOT NULL DEFAULT '',
  app VARCHAR(64) NOT NULL DEFAULT '',
  message TEXT NOT NULL,
  attrs JSON NULL,
  PRIMARY KEY (client_id, ts, event_id),
  KEY by_level (client_id, level, ts),
  KEY by_app (client_id, app, ts)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS rollup (
  client_id SMALLINT UNSIGNED NOT NULL,
  bucket INT UNSIGNED NOT NULL COMMENT 'unix minute start, in seconds',
  host VARCHAR(64) NOT NULL DEFAULT '',
  app VARCHAR(64) NOT NULL DEFAULT '',
  level TINYINT UNSIGNED NOT NULL,
  n INT UNSIGNED NOT NULL,
  PRIMARY KEY (client_id, bucket, host, app, level),
  KEY by_bucket (bucket)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS samples (
  client_id SMALLINT UNSIGNED NOT NULL,
  name VARCHAR(64) NOT NULL,
  host VARCHAR(64) NOT NULL DEFAULT '',
  ts INT UNSIGNED NOT NULL COMMENT 'UTC seconds',
  value DOUBLE NOT NULL,
  PRIMARY KEY (client_id, name, host, ts),
  KEY by_ts (ts)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
