<?php
/**
 * Copy this file to config.php and edit it. Protect config.php from web access
 * and keep it outside public source control. File permissions should be 0600.
 */

return array(
    // Map an API key identifier to a unique random secret (at least 32 bytes).
    // Generate with: php -r 'echo bin2hex(random_bytes(32)), PHP_EOL;'
    'shared_secrets' => array(
        'wordpress-prod-01' => 'CHANGE_ME',
    ),

    // Mandatory independent destination allowlist. Do not use '*' here.
    // Wildcards match subdomains only (not the apex domain).
    'allowed_hosts' => array(
        '*', 
    ),

    // WordPress host IP. Copy the value shown (read-only, copy button) in the WordPress plugin
    // settings. It is used by the two optional features below. Verify it with your hosting
    // provider: behind NAT, shared hosting or a reverse proxy it may differ from the public IP
    // the relay actually sees as the request source.
    'wordpress_host_ip' => '',

    // Source-IP restriction (recommended). When true, the relay accepts requests ONLY from
    // wordpress_host_ip (checked against REMOTE_ADDR, never against forwarding headers) and
    // answers every other source with HTTP 403. Requires wordpress_host_ip. If a reverse proxy or
    // CDN sits in front of the relay, REMOTE_ADDR is the proxy's IP, so leave this false there and
    // restrict access in the proxy/firewall instead.
    'restrict_to_wordpress_ip' => false,

    // Optional source-IP replacement. When true, every exact occurrence of wordpress_host_ip in the
    // forwarded request's header values, URL path/query and textual body is replaced with
    // relay_host_ip (the relay's verified public outbound IP) before the upstream call. When false
    // the relay never modifies the request this way. Needs valid, different wordpress_host_ip and
    // relay_host_ip. The destination URL hostname and binary bodies are never changed.
    'replace_wordpress_ip' => false,
    'relay_host_ip' => '',

    // Default is HTTPS only. Add port 80 only when HTTP destinations are required.
    'allowed_ports' => array(443),
    'allow_http_destinations' => false,

    'allowed_methods' => array('GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS'),

    // Endpoint must be called over HTTPS. Set trust_proxy_https=true only when
    // a trusted TLS-terminating reverse proxy sets X-Forwarded-Proto correctly.
    'require_https' => true,
    'trust_proxy_https' => false,

    // Authentication and replay protection. Timestamp and HMAC checks remain active
    // whether replay protection is enabled or disabled.
    'clock_skew_seconds' => 300,
    // true (recommended): atomically store used nonces and reject replays.
    // false: skip nonce storage/checking; a captured signed request can be replayed
    // within clock_skew_seconds. The nonce header is still required and signed.
    'enable_replay_protection' => true,
    // Used only when enable_replay_protection=true. Nonce files are stored here. A relative path is
    // created beside relay.php, so './nonces' makes a 'nonces' folder next to relay.php (the
    // relay creates it automatically if PHP may write there). An absolute path also works, ideally
    // outside DOCUMENT_ROOT, e.g. /home/CPANEL_USER/shp-nonces. Must persist across requests.
    // On multiple relay nodes, use a shared atomic store or sticky routing.
    'replay_cache_dir' => './nonces',
    // Directories inside DOCUMENT_ROOT are refused unless this is true. When true, the relay writes
    // a deny-all .htaccess into the folder (Apache/LiteSpeed); on Nginx add your own deny rule.
    'replay_cache_allow_in_document_root' => true,

    // Optional FULL logging of incoming envelopes, forwarded upstream requests,
    // upstream responses, and the final relay response. OFF by default. These
    // logs can contain Authorization/Cookie headers, tokens, and personal data.
    'log_full_requests_responses' => false,
    // Log file location. A relative path is created next to relay.php, so './relay-full.jsonl'
    // writes relay-full.jsonl in the same directory as relay.php (that directory must be writable
    // by PHP). An absolute path also works; the safest choice is a directory OUTSIDE DOCUMENT_ROOT,
    // e.g. /home/CPANEL_USER/shp-logs/relay-full.jsonl.
    'full_log_file' => './relay-full.jsonl',
    // Files inside DOCUMENT_ROOT are refused unless this is true. If you keep the log beside
    // relay.php, set it to true AND make sure *.jsonl, *.jsonl.1 and *.lock cannot be downloaded
    // (the bundled .htaccess blocks them on Apache/LiteSpeed; Nginx needs its own deny rule).
    'full_log_allow_in_document_root' => true,
    // Rotate the current log to .1 when it would exceed this size (default 50 MiB).
    'full_log_max_bytes' => 52428800,
    // Independent resource limits. Values are bytes except timeouts/counts.
    'max_envelope_bytes' => 1572864,
    'max_request_bytes' => 1048576,
    'max_response_bytes' => 2097152,
    'connect_timeout' => 5,
    'default_timeout' => 15,
    'max_timeout' => 30,
    'max_redirects' => 5,

    // Upstream TLS verification is always enabled unless BOTH options below
    // are deliberately enabled. Avoid enabling this in production.
    'allow_insecure_upstream_tls' => false,
    'honor_request_sslverify' => false,
);
