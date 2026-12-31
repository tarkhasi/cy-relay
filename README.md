# Secure HTTP Proxy — Standalone PHP Relay

Relay protocol version: **1.4.0**.

The relay is a small standalone PHP endpoint intended to run on a separate HTTPS-enabled server. It authenticates signed requests from the WordPress plugin and forwards approved upstream HTTP requests using cURL.

## Requirements

- PHP 7.4 or newer
- PHP cURL extension
- PHP JSON extension
- HTTPS at the relay endpoint
- When replay protection is enabled (the default), a writable persistent replay-cache directory outside the web document root
- When full request/response logging is enabled, a writable log directory outside the web document root
- Server/web-server request size and timeout limits compatible with the configured envelope limits

## Deploy

1. Copy `relay.php`, `config.example.php`, and `.htaccess` to a dedicated directory or virtual host. The public endpoint will be `https://relay.example.com/relay.php`.
2. Copy `config.example.php` to `config.php` (or store the configuration outside the document root and set the `SHP_RELAY_CONFIG` environment variable to its absolute path). Do not leave the example placeholder secret in place.
3. Generate a secret: `php -r 'echo bin2hex(random_bytes(32)), PHP_EOL;'`.
4. Add an exact key ID and the same secret used in the WordPress plugin. Use a different secret per WordPress installation.
5. Set `allowed_hosts` to the exact upstream hostnames this relay is permitted to reach. Use narrow wildcards only where required. Never use `*`.
6. (Recommended) Restrict the relay to your WordPress host. In the WordPress plugin settings, copy the **WordPress host IP** (the field is read-only and only offers a copy button). Paste it into `wordpress_host_ip` in `config.php` and set `restrict_to_wordpress_ip` to `true`. The relay then accepts requests only when `REMOTE_ADDR` equals that IP and answers any other source with HTTP 403 (`source_ip_not_allowed`) before it reads or authenticates the request. Forwarding headers such as `X-Forwarded-For` are deliberately ignored because callers can forge them. For shared hosting, NAT or a reverse proxy, verify the IP the relay really sees from your WordPress host with your provider; if the relay itself sits behind a proxy/CDN, `REMOTE_ADDR` is the proxy's IP, so leave the restriction off and restrict access at the proxy/firewall.
7. (Optional) Configure IP replacement. Set `replace_wordpress_ip` to `true` and `relay_host_ip` to the relay server's verified public outbound IP (`wordpress_host_ip` from step 6 must also be set). The relay then replaces every exact occurrence of `wordpress_host_ip` with `relay_host_ip` in forwarded header values, the URL path/query, and textual request bodies (JSON, XML, form-encoded, `text/*`, and bodies without a Content-Type that are valid text). IPv6 addresses are matched in compressed, expanded and percent-encoded forms. The destination URL hostname and binary bodies are never changed. When `replace_wordpress_ip` is `false` (the default) the relay does not touch the request at all.
   Example config entries:

   ```php
   'wordpress_host_ip'        => '203.0.113.10', // value copied from the WordPress settings page
   'restrict_to_wordpress_ip' => true,           // accept requests only from that IP
   'replace_wordpress_ip'     => true,           // optional: swap it for the relay IP upstream
   'relay_host_ip'            => '198.51.100.25', // verified relay egress IP
   ```

   These are documentation-only example addresses; replace both with the actual IPs. The three boolean flags must be real booleans (`true`/`false`), not strings. Enabling a feature with a missing or invalid IP makes the relay fail with a configuration error instead of silently skipping it.
8. Keep `enable_replay_protection` set to `true` (recommended). By default (`replay_cache_dir` = `./nonces`) the relay creates a `nonces` folder beside `relay.php`, so the directory containing `relay.php` must be writable by the PHP-FPM/web-server user. Because that folder is inside `DOCUMENT_ROOT`, `replay_cache_allow_in_document_root` must be `true` (the default); the relay then adds a deny-all `.htaccess` to it and the bundled `.htaccess` also blocks `*.nonce` (on Nginx add an equivalent `deny all` rule). You can instead set an absolute path, preferably outside `DOCUMENT_ROOT`, such as `/home/CPANEL_USER/shp-nonces`. If you deliberately set `enable_replay_protection` to `false`, the cache directory is not used and does not need to exist.
9. For full diagnostic logging, set `log_full_requests_responses` to `true` and configure `full_log_file`. A relative value such as `./relay-full.jsonl` creates the log beside `relay.php` (the directory must be writable by PHP); because that is inside `DOCUMENT_ROOT`, also set `full_log_allow_in_document_root` to `true` and keep the bundled `.htaccess` rule that denies `*.jsonl`, `*.jsonl.1` and `*.lock` (on Nginx add an equivalent `deny all` location). The safest option remains an absolute path outside `DOCUMENT_ROOT`, for example `/home/CPANEL_USER/shp-logs/relay-full.jsonl`. Create the directory first and make it writable by PHP; the relay writes JSON Lines, restricts files to mode 0600 where supported, and rotates the current file to `.1` at `full_log_max_bytes`. Leave this option `false` when not troubleshooting. Full logs intentionally include complete request/response content and may contain API tokens, cookies, authorization headers, personal information, or other secrets. Restrict access, retain only as long as needed, and securely delete logs when finished.
10. Set restrictive ownership and permissions (`config.php` 0600; replay and log directories 0700 where supported).
11. Enable TLS and confirm PHP's cURL CA bundle is configured. Test the endpoint using the plugin's authenticated connection test.

If TLS terminates at a trusted reverse proxy, set `trust_proxy_https` to true only when the proxy overwrites `X-Forwarded-Proto` and direct untrusted access to PHP is blocked.

## Optional replay-protection switch

The relay config contains `enable_replay_protection`, defaulting to `true`:

```php
'enable_replay_protection' => true,  // recommended
// 'enable_replay_protection' => false, // disables nonce-cache checks
```

Setting it to `false` avoids creating or writing the replay-cache directory, which can help diagnose hosting permission problems. HMAC-SHA256 verification, API-key validation, nonce-header format validation, and timestamp expiry checks are still enforced. However, the same signed request may be accepted more than once during the allowed timestamp window. Do not leave this disabled in production unless you explicitly accept that replay risk.

## Optional full request/response logging

Full logging is disabled by default. To enable it, configure:

```php
'log_full_requests_responses' => true,
'full_log_file' => '/home/CPANEL_USER/shp-logs/relay-full.jsonl',
'full_log_max_bytes' => 52428800, // 50 MiB; current file rotates to .1
```

Create the directory outside the public web root before enabling the option. It must be writable by the PHP-FPM/web-server user. The relay validates the path, refuses paths under `DOCUMENT_ROOT` and refuses a symlink as the log file. It writes one JSON object per line and attempts to set the log and lock-file permissions to 0600. The containing directory should be owned by the PHP account and set to 0700 where possible.

Only authenticated requests are logged (requests rejected before or during authentication are never written to the full log, so unauthenticated callers cannot fill it). The `x-shp-signature` and `x-shp-nonce` headers are redacted so the log cannot be used to replay a request. Each authenticated request generates events for the complete incoming HTTP request (headers and raw signed JSON envelope), each upstream request hop (URL, method, forwarded headers and base64 body), each upstream response (status, headers and base64 body), exceptions, and the final JSON response returned by the relay. The log therefore can contain Authorization/Cookie headers, API keys, tokens, personal data and complete request/response bodies. Keep it enabled only while diagnosing, limit access, define short retention, and securely delete the files afterward. The log is separate from the PHP error log and from the WordPress plugin's metadata logger. The current log rotates to `<full_log_file>.1`; this is a single backup, not a long-term retention system.

If the configured log path is invalid or unwritable while full logging is enabled, the relay refuses startup with a configuration error rather than silently claiming that full logging is active. When disabled, the relay does not open or create the full-log file.

## Security model

- Every request is signed using HMAC-SHA256 over the exact JSON request body, timestamp, and random nonce.
- The relay always validates the API key, timestamp window, nonce format, and HMAC signature.
- With `enable_replay_protection=true` (default), the relay atomically consumes each nonce; replays are rejected and an unavailable/unsafe cache fails closed with HTTP 409.
- With `enable_replay_protection=false`, nonce storage/checking is skipped. The nonce header is still required and included in the HMAC, and timestamp validation remains active, but a captured valid request can be replayed within the configured clock-skew window. Use only temporarily for troubleshooting or where this risk is explicitly accepted.
- Destination URLs must use an allowed scheme, hostname, and port. The hostname is checked against this relay's own `allowed_hosts` list.
- All resolved A and AAAA addresses must be globally routable. Private, loopback, link-local, multicast, reserved, and other non-global ranges are rejected.
- Each cURL hop pins the validated IP address with `CURLOPT_RESOLVE`. Redirects are handled manually; every redirect target is revalidated and re-resolved before the next connection.
- Cross-origin redirects strip `Authorization`, `Cookie`, and `Proxy-Authorization` headers.
- TLS verification is enabled for upstream HTTPS requests by default.
- Request methods, body sizes, response sizes, timeouts, redirect count, and ports are independently limited by relay configuration.
- Hop-by-hop and transport-controlled headers are discarded and Content-Length is calculated by cURL.
- Optional source-IP restriction (`restrict_to_wordpress_ip`): only the configured WordPress host IP (matched against `REMOTE_ADDR`, IPv4-mapped IPv6 normalised) may call the relay; other sources get HTTP 403. It is an additional layer on top of, not a replacement for, the HMAC authentication.
- Optional source-IP replacement is controlled only by relay-side configuration; the WordPress plugin's displayed IP is read-only and is copied by the administrator into the relay config. Exact matching avoids changing longer/different IP literals.
- Error responses do not expose stack traces or the relay's resolved IP addresses. Detailed transport errors go to the server's PHP error log.

### Replay storage and multiple relay nodes

The included replay cache uses atomic file creation and works for a single relay node with persistent local storage. For a horizontally scaled relay, a local filesystem on each node is insufficient to prevent a replay submitted to a different node. Use sticky routing or replace the nonce store with a shared atomic store (for example Redis `SET NX` with expiry). When replay protection is enabled, the relay intentionally fails closed if the configured local replay directory is unavailable. If `enable_replay_protection=false`, this directory is not accessed.

### Egress firewall

Keep the relay's outbound firewall restrictive. The application rejects non-public DNS results and pins an address, but an egress firewall is still a valuable independent control. Permit only required outbound ports and destinations where operationally practical. Review DNS resolver behavior, IPv6 routing, cloud metadata protections, and provider-specific special-use ranges for your environment.

## WordPress configuration

On the WordPress side, set:

```php
define( 'SHP_KEY_ID', 'wordpress-prod-01' );
define( 'SHP_SHARED_SECRET', 'THE_EXACT_SAME_RANDOM_SECRET_AS_THE_RELAY' );
```

Place the constants in `wp-config.php` above the “stop editing” line. They override credentials stored in plugin settings. The relay URL must be HTTPS.

## Protocol summary

The WordPress client POSTs JSON with headers `X-SHP-Key-Id`, `X-SHP-Timestamp`, `X-SHP-Nonce`, and `X-SHP-Signature`. Signature canonical form:

```
v1\n{timestamp}\n{nonce}\n{sha256(raw_json_body)}
```

The signature is the lowercase hexadecimal HMAC-SHA256 of that canonical string using the configured shared secret. The relay returns a JSON response whose upstream body is base64-encoded to preserve binary data.

## Operational notes

- Place the relay behind a web server with request-body limits consistent with `max_envelope_bytes`.
- The source WordPress site's configured request/response sizes must not exceed the relay's corresponding values.
- Monitor PHP error logs and web-server access logs; define a retention policy and restrict access.
- Use separate API keys and secrets per source site, rotate credentials periodically, and revoke them immediately if compromised.
- Do not expose `config.php`, replay-cache files, backups, or deployment artifacts over HTTP.

## Example Nginx protection

When `config.php` is stored beside the endpoint, add a deny rule (or preferably move the config out of the web root and use `SHP_RELAY_CONFIG`):

```nginx
location = /config.php { deny all; }
location = /config.example.php { deny all; }
```
