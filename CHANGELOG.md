# Changelog

PushMyLog uses [ZeroVer](https://0ver.org): `0.MINOR.PATCH`, and the major version stays 0.

- **MINOR** goes up for new features and for anything that needs action when upgrading. Those are marked **Upgrade**.
- **PATCH** goes up for fixes that are safe to drop in.

The number lives in `app/Version.php`.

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
