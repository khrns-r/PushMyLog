# Changelog

PushMyLog uses [ZeroVer](https://0ver.org): `0.MINOR.PATCH`, and the major version stays 0.

- **MINOR** goes up for new features and for anything that needs action when upgrading. Those are marked **Upgrade**.
- **PATCH** goes up for fixes that are safe to drop in.

The number lives in `app/Version.php`.

## 0.2.0 - 2026-12-24

### Added
- Delete a client, with all its keys, logs and metrics. You confirm by typing its name.
- Version number on the Clients page.

### Changed
- Versions now follow ZeroVer. The first release, called "v1" until now, is 0.1.0.

No database changes. To upgrade, extract the new files over the old ones.

## 0.1.0 - 2026-12-24

First release: HTTP ingest, nginx, Apache and syslog parsing, search, charts, metrics, and cPanel and DirectAdmin zips.
