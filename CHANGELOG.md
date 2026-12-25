# Changelog

PushMyLog uses [ZeroVer](https://0ver.org): `0.MINOR.PATCH`, and the major version stays 0.

- **MINOR** goes up for new features and for anything that needs action when upgrading. Those are marked **Upgrade**.
- **PATCH** goes up for fixes that are safe to drop in.

The number lives in `app/Version.php`.

## 0.7.0 - 2026-12-25

### Changed
- Tables use Tabulator 6.7.1, bundled in `public/vendor`: the log list and the results of `| count by` and `| top`. Count tables sort by any column. The hand-made layout for the log list is gone.
- A click on a log opens it below its row, as before. "Load older logs" adds the next page to the same table.
- On narrow screens the log list hides Host and App first and keeps Time, Level and Message.
- **Upgrade:** replace the whole `public` folder, or at least add `public/vendor/tabulator-6.7.1.min.js` and `.min.css`. A page left open from before the upgrade needs a reload.

## 0.6.0 - 2026-12-24

### Added
- The guard logs to a built-in source, "pushmylog guard", so its bans, scanner hits and failed logins can be searched and charted. It takes up to 20,000 logs a day, which you can change on the Sources page. `storage/guard/guard.log` is still written.

### Changed
- **Upgrade:** the source is added by itself with the next log or page view after the new files are in place. Blocking stays as set in `config.php`.

## 0.5.0 - 2026-12-24

### Added
- Login backup: download it on the Account page and restore it on `/setup` after the database was rebuilt, or use `php bin/logins.php`. The password, linked authenticator app and recovery codes keep working. The file is encrypted with `setup_key`.
- Size limit: when the database passes `max_db_mb`, the oldest day of logs is deleted early. If today's logs alone are too much, new logs get a 429 until there is room. The Sources page shows the size.

### Changed
- **Upgrade:** `max_db_mb` is 600 if `config.php` does not set it. Set it before upgrading if you keep more than that; `0` turns it off.
- **Upgrade:** the logs table is compressed and takes about a third of the space. Storing logs takes about twice the CPU time, and text searches are slower. The upgrade runs once, after the next log or page view, and needs free space for a second, compressed copy. Hosts that do not allow compression keep the old format.
- The example shipper configs send every 60 seconds instead of 10, and the Vector one leaves out successful requests for static files and health checks. Copy the changes into your own config if you want them.

### Fixed
- On MariaDB, one log with fields nested more than 30 levels deep blocked its whole batch forever. Levels below 20 are now stored as text.

## 0.4.0 - 2026-12-24

### Added
- Two-step login. Every login needs a code from an authenticator app, and first-time setup links the app and gives you 10 recovery codes.
- Account page: link another app and get new recovery codes.
- `php bin/install.php USERNAME --reset-mfa` for a lost phone without recovery codes.

### Changed
- **Upgrade:** everybody is logged out once. After the password you are asked to link an authenticator app, so have one ready.
- With an empty database, the login page now leads to `/setup`.

The database upgrades itself at the first login or when the next log arrives.

## 0.3.0 - 2026-12-24

### Added
- Each source has a log type: nginx, Apache, syslog, Docker / Podman, or other. Only the parsers for that type run.
- Docker and Podman parser: json-file, k8s-file, journald, `docker logs -t`, compose, and the records Vector, Fluent Bit and Fluentd make.
- Guard for the web pages: scores scanners, attack strings, floods and failed logins. It only logs until `enforce` is true. CrowdSec sync is included and off by default.

### Changed
- "Client" is now called "source" everywhere in the UI and docs.
- **Upgrade:** retention is at most 7 days, for logs, volume counts and metrics. A higher value in `config.php` counts as 7, and older data is deleted right after the upgrade.
- **Upgrade:** log detection by URL is gone. Existing sources keep detecting until you pick a type on the Sources page.
- Send logs to `/ingest`. The older URLs such as `/ingest/vector` still work.
- Old data is removed with the first request of each day, so the cron job is optional.

The database upgrades itself when you open the site or when the next log arrives. The old `sources/` folder can be deleted.

## 0.2.0 - 2026-12-24

### Added
- Delete a client, with all its keys, logs and metrics. You confirm by typing its name.
- Version number on the Clients page.

### Changed
- Versions now follow ZeroVer. The first release, called "v1" until now, is 0.1.0.

No database changes. To upgrade, extract the new files over the old ones.

## 0.1.0 - 2026-12-24

First release: HTTP ingest, nginx, Apache and syslog parsing, search, charts, metrics, and cPanel and DirectAdmin zips.
