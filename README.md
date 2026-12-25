# PushMyLog

A small log manager for ordinary PHP and MySQL hosting such as cPanel. Shippers push logs over HTTP; you search, count and chart them in the browser. Inspired by PimpMyLog, which reads local files instead.

Needs PHP 8.2+ (pdo_mysql, mbstring, zlib, and openssl for login backups) and MySQL 8 or MariaDB. Tested with PHP 8.3, MySQL 8.0, MariaDB 10.6 and 10.11. No Node, Composer, Redis or background service on the server.

## Install

Run `sh bin/package.sh` to build a zip for your control panel. All PHP and browser libraries are included in the repository.

### cPanel

1. **Database:** create a database and user in *MySQL Databases* and give the user all privileges.
2. **Files:** upload and extract `pushmylog.zip` in your home folder, not in `public_html`. You get `~/pushmylog`.
3. **Subdomain:** create one, such as `logs.example.com`, with the document root `pushmylog/public`. Turn on SSL.
4. **PHP:** choose 8.2 or newer for that subdomain in *MultiPHP Manager*.
5. **Config:** copy `config.sample.php` to `config.php`. Set the URL, database and a random `setup_key` of at least 16 characters.
6. **Setup:** open `https://logs.example.com/setup`, enter the key, choose your login, then scan the QR code with an authenticator app and save the recovery codes. The page turns itself off afterwards.
7. **Source:** add one under *Sources*, choose its log type and copy its API key.

### DirectAdmin

DirectAdmin always serves `public_html`, so it has its own zip. Follow the steps above with these differences:

- **Files:** extract `pushmylog-directadmin.zip` in `domains/logs.example.com/`, **not** inside `public_html`. Afterwards `app`, `vendor` and `config.sample.php` sit next to `public_html`. A 403 on every page means the files are one level too deep.
- **HTTPS:** if `private_html` is a separate folder, choose *Use a symbolic link from private_html to public_html* in the domain settings.

### Do not skip: the ModSecurity check

Log text often looks like an attack, and the common OWASP rules also reject gzip bodies. A blocked request returns 403, **which shippers do not retry, so those logs are lost silently.** Run this:

```
echo "[{\"message\":\"id=1' UNION SELECT password FROM users-- <script>alert(1)</script>\"}]" | gzip | \
curl -i https://logs.example.com/ingest -H "X-Api-Key: KEY" \
  -H "Content-Type: application/json" -H "Content-Encoding: gzip" --data-binary @-
```

You want `200` and `"stored":1`. For 403 or 400, ask your host for this exemption:

```
SecRule REQUEST_URI "@rx ^/ingest(?:[/?]|$)" "id:1000100,phase:1,pass,nolog,ctl:ruleEngine=Off"
```

or turn ModSecurity off for this subdomain only, in your panel's *ModSecurity* page. With it on, searches containing attack text can also be blocked in the UI.

## Sending logs

Ready-made configs are in `shippers/`. Or use curl:

```
curl https://logs.example.com/ingest -H "X-Api-Key: KEY" \
  -H "Content-Type: application/json" -d '{"level":"error","app":"backup","message":"disk full"}'

some-command 2>&1 | curl "https://logs.example.com/ingest?app=backup&host=vm1" \
  -H "X-Api-Key: KEY" -H "Content-Type: text/plain" --data-binary @-
```

- Bodies can be a JSON array, one JSON object per line, a single object or plain text, with or without gzip.
- One API key belongs to one source, and one source has one log type. A server with nginx and Docker needs two sources.
- Older URLs such as `/ingest/vector` still work and do the same as `/ingest`.
- `/ingest/metrics` stores each numeric field as a time series. `?only=a,b` limits which.
- Send a stable `event_id`, or a file and offset, so retries are never stored twice. Lines without a timestamp of their own can be doubled by a retry.
- Keep batches under 2 MB and 5,000 events.

| Reply | Meaning |
|---|---|
| 200 | Stored |
| 401 | Wrong key, or source paused |
| 413 | Batch too large. Not retried, so lower the batch size |
| 429 | Daily quota or database size limit reached |
| 503 | Database busy. Shippers retry |

## Built-in parsing

Choose the log type when you add a source, then send raw lines. The shipper needs no parser.

**Types:** nginx, Apache, syslog, Docker / Podman, and other. "Other" stores JSON fields and text as they are.

| Format | Fields you get |
|---|---|
| nginx and Apache access: common, combined, vhost_combined, nginx "main" | `client_ip` `method` `path` `status` `bytes` `referer` `user_agent` `user` `vhost` `forwarded_for` |
| nginx error | `client_ip` `vhost` `method` `path` `upstream` `http_host` `pid` `connection` |
| Apache 2.4 error | `client_ip` `module` `code` (AH number) `pid` `referer` |
| Syslog RFC 5424 and RFC 3164, from the network or from files | `facility` `pid` `msgid` and any structured data; host and app come from the line |
| Docker and Podman: json-file, k8s-file, journald, `docker logs -t`, compose, and shipper records | `container` `container_id` `image` `stream`, plus the fields of an nginx, Apache or JSON line inside |
| Access logs already split by Vector, Fluent Bit, Fluentd or an nginx JSON format | the same names as raw access logs |

- `format` says what was recognised: `format:access`, `format:nginx_error`, `format:apache_error`, `format:syslog`, `format:container`.
- Access logs get a level from the status: 5xx is error, 4xx is warning, the rest info. The message becomes `GET /cart 502`.
- Masked names such as `token` are also hidden in URLs: `/x?token=***`.
- Lines that do not fit are stored unchanged. Custom `log_format` layouts need nginx JSON logging or a parser in the shipper.
- **Time zones:** access logs state theirs. nginx error, Apache error and classic syslog lines do not. If a server's zone differs from `log_timezone` in the config, add `?tz=UTC` to its ingest URL, or its logs show up hours off.
- Container lines use the engine's own time, which states its zone. Its level comes from the text, because stderr does not always mean an error.
- PHP hosting cannot listen for syslog on port 514. Use Vector or rsyslog as the receiver; see `shippers/vector.yaml`.

## Search

```
level:error host:web*                     both must match, * is a wildcard
level:>=warning                           warning or more severe
"connection reset" -app:cron              text in the message, without cron
(status:502 OR status:504)                any extra field; nested: user.name:Ani
status:>=500                              number comparison
status:*                                  the field exists
level:error | count by host, app
app:nginx | top 10 client_ip
app:nginx | timechart 5m by status
format:access status:>=500 | top 10 path
app:sshd "Failed password" | count by host
```

Put text containing a colon in quotes: `"localhost:8080"`.

## Guard

The guard watches the web pages, not ingest. It gives points for scanner paths such as `/wp-login.php`, attack strings in URLs, more than 120 page requests a minute, and failed logins. At 100 points it bans the address for an hour, and longer each time.

**It starts in log-only mode.** After a few days, look at the "pushmylog guard" source on the Logs page. If nobody real is in it, add your own address to `allow_ips` and set `enforce` to `true` in `config.php`. Locked yourself out? Delete `storage/guard/guard2.sqlite` with the file manager.

**The guard logs to a built-in source,** "pushmylog guard", which every install has. `event:BAN` lists bans, `event:trap | top 10 client_ip` the scanners, and `enforce:true` what was logged while blocking was on. It needs no API key and cannot be deleted. Untick "Accept logs" to pause it. The same events are in `storage/guard/guard.log`, also when the database is down. Requests from an address that is already banned are not logged.

**Behind Cloudflare,** set `behind_cf` to `true`. The guard then takes the visitor address from Cloudflare's header, but only on connections that come from Cloudflare.

It needs the `pdo_sqlite` extension. Without it the site works and the Sources page says the guard is not running.

**CrowdSec is optional and off.** To share bans both ways with your own CrowdSec server, fill in the `cs_` settings, set `crowdsec` to `true`, and add a cron job for every minute: `php bin/guard.php sync`. Check it with `php bin/guard.php status`.

## Retention

Everything is kept for 7 days at most. Set `retention_days` lower to use less space. Old data goes with the first request of each day; run `php bin/rotate.php` from cron only if the site can go days without a visit or a log.

## Disk space

Hosting plans are small, so PushMyLog has a size limit. When the database passes `max_db_mb` in `config.php` (600 MB unless you change it), the oldest day of logs goes early. Today's logs are never deleted: if they alone are too much, new logs are refused with a 429 until there is room. The size is checked every 5 minutes while logs arrive or pages are opened.

- The size counted is data plus indexes. The files on disk can be about 1.5 times bigger, so stay well below your quota.
- Logs are stored compressed where the host allows it. 200,000 nginx lines took about 40 MB plus volume counts in a test.
- To use less, let shippers drop what you never read. `shippers/vector.yaml` leaves out successful requests for static files and health checks.
- Shippers send every 60 seconds, so logs show up to a minute late. Lower `timeout_secs` or `flush` if you want them sooner.

## Security notes

- Every log read is bound to one source in `LogReader`. All typed values are bound parameters.
- Values under the `mask` keys in the config are replaced by `***`. **Secrets inside the message text are not detected**; strip those in the shipper.
- API keys are stored as SHA-256 hashes. There is one kind of user: an admin who sees every source.
- Reset a password: `php bin/install.php USERNAME`

### Two-step login

Every login needs the password and a 6-digit code from an authenticator app (TOTP). It cannot be turned off. An account without a linked app, such as one from before 0.4.0, links it at the next login.

- **New phone or new recovery codes:** *Account*, *Link an app again*.
- **Lost phone:** type a recovery code instead of the 6 digits. Each works once.
- **Lost both:** `php bin/install.php USERNAME --reset-mfa`. Without SSH, run `UPDATE users SET totp_secret = NULL` in phpMyAdmin. The next login links a new app.
- Codes depend on the time, so the clock of the server and the phone must be right to within 30 seconds.
- Recovery codes are stored as hashes. The app secret has to be readable by PushMyLog, so **a copy of the database includes it**.

### Rebuilding the database

To keep your login, download the backup on the *Account* page first. With the new, empty database, open `/setup` and restore it under *Or restore your login*. The password, authenticator app and recovery codes work as before. Sources, API keys and logs are not in it.

With SSH: `php bin/logins.php export FILE` before, and `php bin/logins.php import FILE` after.

The file is encrypted with `setup_key`, so **keep `setup_key` in `config.php`**. Whoever has both the file and that key can log in as you.

## Versions

PushMyLog uses [ZeroVer](https://0ver.org): the major version stays 0. See `CHANGELOG.md` before upgrading, then extract the new files over the old ones. `config.php` and `storage/` are not in the zip, so they are kept.

## Development

Release zips: `sh bin/package.sh`. Tests:

```
DB_DSN='mysql:host=localhost;dbname=pml_test;charset=utf8mb4' DB_USER=u DB_PASS=p php tests/run.php
```

The tests **drop all PushMyLog tables** in that database, so they only run if its name ends in `_test`.

```
app/Ingest   decode, parse, normalize        app/Query   search text to SQL
app/Store    tables, reads, writes          app/Web     login and pages
app/Guard.php  bans for the web pages
views/       Latte pages and partials
public/      the only web-visible folder: index.php, app.css, app.js, vendor/
```

Bundled libraries keep their own licences: Flight, Latte, query-translator, Open Props, Alpine.js (CSP build), htmx, uPlot, Tabulator.

PushMyLog itself is under the MIT licence, see `LICENSE`.
