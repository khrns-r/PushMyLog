# PushMyLog

A small log manager for ordinary PHP and MySQL hosting such as cPanel. Shippers push logs over HTTP; you search, count and chart them in the browser. Inspired by PimpMyLog, which reads local files instead.

Needs PHP 8.2+ (pdo_mysql, mbstring, zlib) and MySQL 8 or MariaDB. Tested with PHP 8.3, MySQL 8.0 and MariaDB 10.11. No Node, Composer, Redis or background service on the server.

## Install

Run `sh bin/package.sh` to build a zip for your control panel. All PHP and browser libraries are included in the repository.

### cPanel

1. **Database:** create a database and user in *MySQL Databases* and give the user all privileges.
2. **Files:** upload and extract `pushmylog.zip` in your home folder, not in `public_html`. You get `~/pushmylog`.
3. **Subdomain:** create one, such as `logs.example.com`, with the document root `pushmylog/public`. Turn on SSL.
4. **PHP:** choose 8.2 or newer for that subdomain in *MultiPHP Manager*.
5. **Config:** copy `config.sample.php` to `config.php`. Set the URL, database and a random `setup_key` of at least 16 characters.
6. **Setup:** open `https://logs.example.com/setup`, enter the key and choose your login. The page turns itself off afterwards.
7. **Cron:** add a daily job. Without it, old logs are never removed:
   `10 0 * * * php ~/pushmylog/bin/rotate.php`
   Some hosts need a full PHP path, such as `/opt/cpanel/ea-php83/root/usr/bin/php`.
8. **Client:** add one under *Clients* and copy its API key.

### DirectAdmin

DirectAdmin always serves `public_html`, so it has its own zip. Follow the steps above with these differences:

- **Files:** extract `pushmylog-directadmin.zip` in `domains/logs.example.com/`, **not** inside `public_html`. Afterwards `app`, `vendor` and `config.sample.php` sit next to `public_html`. A 403 on every page means the files are one level too deep.
- **HTTPS:** if `private_html` is a separate folder, choose *Use a symbolic link from private_html to public_html* in the domain settings.
- **Cron:** `10 0 * * * php /home/USER/domains/logs.example.com/bin/rotate.php`

### Do not skip: the ModSecurity check

Log text often looks like an attack, and the common OWASP rules also reject gzip bodies. A blocked request returns 403, **which shippers do not retry, so those logs are lost silently.** Run this:

```
echo "[{\"message\":\"id=1' UNION SELECT password FROM users-- <script>alert(1)</script>\"}]" | gzip | \
curl -i https://logs.example.com/ingest/generic -H "X-Api-Key: KEY" \
  -H "Content-Type: application/json" -H "Content-Encoding: gzip" --data-binary @-
```

You want `200` and `"stored":1`. For 403 or 400, ask your host for this exemption:

```
SecRule REQUEST_URI "@beginsWith /ingest/" "id:1000100,phase:1,pass,nolog,ctl:ruleEngine=Off"
```

or turn ModSecurity off for this subdomain only, in your panel's *ModSecurity* page. With it on, searches containing attack text can also be blocked in the UI.

## Sending logs

Ready-made configs are in `shippers/`. Or use curl:

```
curl https://logs.example.com/ingest/generic -H "X-Api-Key: KEY" \
  -H "Content-Type: application/json" -d '{"level":"error","app":"backup","message":"disk full"}'

some-command 2>&1 | curl "https://logs.example.com/ingest/generic?app=backup&host=vm1" \
  -H "X-Api-Key: KEY" -H "Content-Type: text/plain" --data-binary @-
```

- Bodies can be a JSON array, one JSON object per line, a single object or plain text, with or without gzip.
- `/ingest/{source}`: `generic`, `vector`, `fluentbit`, `fluentd`, `nginx`, `apache`, `syslog`. To support another, add a file to `sources/`.
- `/ingest/metrics` stores each numeric field as a time series. `?only=a,b` limits which.
- Send a stable `event_id`, or a file and offset, so retries are never stored twice. Lines without a timestamp of their own can be doubled by a retry.
- Keep batches under 2 MB and 5,000 events.

| Reply | Meaning |
|---|---|
| 200 | Stored |
| 401 | Wrong key, or client paused |
| 413 | Batch too large. Not retried, so lower the batch size |
| 429 | Daily quota reached |
| 503 | Database busy. Shippers retry |

## Built-in parsing

Send raw lines from any source and these are recognised automatically. The shipper needs no parser.

| Format | Fields you get |
|---|---|
| nginx and Apache access: common, combined, vhost_combined, nginx "main" | `client_ip` `method` `path` `status` `bytes` `referer` `user_agent` `user` `vhost` `forwarded_for` |
| nginx error | `client_ip` `vhost` `method` `path` `upstream` `http_host` `pid` `connection` |
| Apache 2.4 error | `client_ip` `module` `code` (AH number) `pid` `referer` |
| Syslog RFC 5424 and RFC 3164, from the network or from files | `facility` `pid` `msgid` and any structured data; host and app come from the line |
| Access logs already split by Vector, Fluent Bit, Fluentd or an nginx JSON format | the same names as raw access logs |

- `format` says what was recognised: `format:access`, `format:nginx_error`, `format:apache_error`, `format:syslog`.
- Access logs get a level from the status: 5xx is error, 4xx is warning, the rest info. The message becomes `GET /cart 502`.
- Masked names such as `token` are also hidden in URLs: `/x?token=***`.
- Lines that do not fit are stored unchanged. Custom `log_format` layouts need nginx JSON logging or a parser in the shipper.
- **Time zones:** access logs state theirs. nginx error, Apache error and classic syslog lines do not. If a server's zone differs from `log_timezone` in the config, add `?tz=UTC` to its ingest URL, or its logs show up hours off.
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

## Security notes

- Every log read is bound to one client in `LogReader`. All typed values are bound parameters.
- Values under the `mask` keys in the config are replaced by `***`. **Secrets inside the message text are not detected**; strip those in the shipper.
- API keys are stored as SHA-256 hashes. There is one kind of user: an admin who sees every client.
- Reset a password: `php bin/install.php USERNAME`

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
sources/     field names per shipper        views/      Latte pages and partials
public/      the only web-visible folder: index.php, app.css, app.js, vendor/
```

Bundled libraries keep their own licences: Flight, Latte, query-translator, Open Props, Alpine.js (CSP build), htmx, uPlot.

PushMyLog itself is under the MIT licence, see `LICENSE`.
