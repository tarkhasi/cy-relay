<?php
/**
 * Secure HTTP Proxy standalone relay endpoint.
 *
 * Deploy behind HTTPS. Copy config.example.php to config.php and configure it
 * outside version control. Requires PHP 7.4+ and the cURL extension.
 */

declare(strict_types=1);

// Never let PHP warnings/notices, a BOM or stray whitespace in config.php corrupt the JSON reply.
@ini_set('display_errors', '0');
ob_start();

header('Content-Type: application/json; charset=utf-8');
header('Cache-Control: no-store, private');
header('X-Content-Type-Options: nosniff');
header('Referrer-Policy: no-referrer');

const SHP_RELAY_VERSION = '1.4.0';

class SHP_Relay_Destination_Exception extends RuntimeException {}

function shp_relay_json(int $status, array $data): void
{
    http_response_code($status);
    $body = json_encode($data, JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE);
    if (!is_string($body)) {
        $body = '{"success":false,"error":{"code":"json_encoding_failed","message":"Relay could not encode its response."}}';
        $status = 500;
        http_response_code($status);
    }
    shp_relay_full_log_event('relay_response', array(
        'http_status' => $status,
        'response_headers' => function_exists('headers_list') ? headers_list() : array(),
        'response_body' => $body,
        'response_body_bytes' => strlen($body),
    ));
    while (ob_get_level() > 0) {
        ob_end_clean(); // discard any accidental output produced before this point
    }
    echo $body;
    exit;
}

/** Initialize optional full request/response logging. The target must be outside DOCUMENT_ROOT. */
function shp_relay_full_log_init(array $config): bool
{
    $GLOBALS['shp_relay_full_log'] = array(
        'enabled' => false,
        'file' => '',
        'max_bytes' => 52428800,
        'request_id' => null,
        'active' => false, // becomes true only after the request is authenticated
    );
    if (empty($config['log_full_requests_responses'])) {
        return true;
    }
    $path = isset($config['full_log_file']) ? (string) $config['full_log_file'] : '';
    if ($path === '') {
        error_log('[Secure HTTP Proxy Relay] Full logging is enabled but full_log_file is empty.');
        return false;
    }
    // A relative path (e.g. './relay-full.jsonl' or 'relay-full.jsonl') is resolved against the
    // directory that contains relay.php, so the log is created right beside it.
    $isAbsolute = $path[0] === '/' || $path[0] === '\\' || (bool) preg_match('#^[A-Za-z]:[\\\\/]#', $path);
    if (!$isAbsolute) {
        $path = __DIR__ . DIRECTORY_SEPARATOR . ltrim((string) preg_replace('#^(?:\.[\\\\/])+#', '', $path), '/\\');
    }
    $directory = realpath(dirname($path));
    $documentRootValue = isset($_SERVER['DOCUMENT_ROOT']) ? trim((string) $_SERVER['DOCUMENT_ROOT']) : '';
    $documentRoot = $documentRootValue !== '' ? realpath($documentRootValue) : false;
    if ($directory === false || !is_dir($directory) || !is_writable($directory)) {
        error_log('[Secure HTTP Proxy Relay] Full logging directory does not exist or is not writable.');
        return false;
    }
    $normalizedPath = $directory . DIRECTORY_SEPARATOR . basename($path);
    if ($documentRoot && ($directory === $documentRoot || strpos($directory . DIRECTORY_SEPARATOR, rtrim($documentRoot, DIRECTORY_SEPARATOR) . DIRECTORY_SEPARATOR) === 0)
        && empty($config['full_log_allow_in_document_root'])
    ) {
        error_log('[Secure HTTP Proxy Relay] Full log file is inside DOCUMENT_ROOT; move it outside or set full_log_allow_in_document_root to true (and block *.jsonl from web access).');
        return false;
    }
    if (is_link($normalizedPath) || (file_exists($normalizedPath) && !is_file($normalizedPath))) {
        error_log('[Secure HTTP Proxy Relay] Full log path must be a regular file and must not be a symlink.');
        return false;
    }
    $handle = @fopen($normalizedPath, 'ab');
    if (!$handle) {
        error_log('[Secure HTTP Proxy Relay] Full log file could not be opened for writing.');
        return false;
    }
    @chmod($normalizedPath, 0600);
    fclose($handle);
    $GLOBALS['shp_relay_full_log'] = array(
        'enabled' => true,
        'file' => $normalizedPath,
        'max_bytes' => max(1048576, (int) ($config['full_log_max_bytes'] ?? 52428800)),
        'request_id' => null,
        'active' => false,
    );
    return true;
}

/** Append one complete JSONL event, rotating the previous file once at the configured size. */
function shp_relay_full_log_event(string $event, array $data = array()): void
{
    // Unauthenticated traffic is never written to the full log: otherwise anyone who knows the
    // endpoint could fill the disk, rotate away useful logs, or plant content in them.
    if (empty($GLOBALS['shp_relay_full_log']['enabled']) || empty($GLOBALS['shp_relay_full_log']['active'])) {
        return;
    }
    $log = $GLOBALS['shp_relay_full_log'];
    $record = array(
        'logged_at_utc' => gmdate('c'),
        'event' => $event,
        'request_id' => $log['request_id'] ?? null,
        'data' => $data,
    );
    $line = json_encode($record, JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE) . "\n";
    if (!is_string($line)) {
        error_log('[Secure HTTP Proxy Relay] Could not encode a full-log record.');
        return;
    }
    $path = (string) $log['file'];
    $lock = @fopen($path . '.lock', 'c');
    if (!$lock) {
        error_log('[Secure HTTP Proxy Relay] Could not open full-log lock file.');
        return;
    }
    @chmod($path . '.lock', 0600);
    if (!flock($lock, LOCK_EX)) {
        fclose($lock);
        error_log('[Secure HTTP Proxy Relay] Could not lock full-log file.');
        return;
    }
    clearstatcache(true, $path);
    $currentSize = is_file($path) ? (int) @filesize($path) : 0;
    if ($currentSize > 0 && $currentSize + strlen($line) > (int) $log['max_bytes']) {
        $rotated = $path . '.1';
        if (file_exists($rotated)) {
            @unlink($rotated);
        }
        if (@rename($path, $rotated)) {
            @chmod($rotated, 0600);
        }
    }
    $output = @fopen($path, 'ab');
    if ($output) {
        @chmod($path, 0600);
        @fwrite($output, $line);
        @fflush($output);
        fclose($output);
    } else {
        error_log('[Secure HTTP Proxy Relay] Could not write full-log record.');
    }
    flock($lock, LOCK_UN);
    fclose($lock);
}

/** Called ONLY after successful authentication: activates the full log and records the complete request. */
function shp_relay_full_log_incoming(array $headers, string $rawBody, bool $bodyTruncated = false): void
{
    $payload = json_decode($rawBody, true);
    $requestId = is_array($payload) && isset($payload['request_id']) && is_string($payload['request_id'])
        && preg_match('/^[A-Za-z0-9._-]{1,80}$/', $payload['request_id'])
        ? $payload['request_id'] : bin2hex(random_bytes(12));
    if (isset($GLOBALS['shp_relay_full_log'])) {
        $GLOBALS['shp_relay_full_log']['request_id'] = $requestId;
        $GLOBALS['shp_relay_full_log']['active'] = true;
    }
    // The signature and nonce would let a log reader replay this request inside the skew window.
    foreach (array('x-shp-signature', 'x-shp-nonce') as $secretHeader) {
        if (isset($headers[$secretHeader])) {
            $headers[$secretHeader] = '[redacted]';
        }
    }
    shp_relay_full_log_event('incoming_request', array(
        'remote_addr' => (string) ($_SERVER['REMOTE_ADDR'] ?? ''),
        'request_method' => (string) ($_SERVER['REQUEST_METHOD'] ?? ''),
        'request_uri' => (string) ($_SERVER['REQUEST_URI'] ?? ''),
        'server_protocol' => (string) ($_SERVER['SERVER_PROTOCOL'] ?? ''),
        'content_length_header' => (string) ($_SERVER['CONTENT_LENGTH'] ?? ''),
        'headers' => $headers,
        'raw_body' => $rawBody,
        'raw_body_bytes' => strlen($rawBody),
        'body_truncated' => $bodyTruncated,
    ));
}

function shp_relay_error(int $status, string $code, string $message): void
{
    shp_relay_json($status, array(
        'success' => false,
        'error' => array(
            'code' => $code,
            'message' => $message,
        ),
    ));
}

function shp_relay_headers(): array
{
    $headers = array();
    if (function_exists('getallheaders')) {
        $incoming = getallheaders();
        if (is_array($incoming)) {
            foreach ($incoming as $name => $value) {
                $headers[strtolower((string) $name)] = trim((string) $value);
            }
        }
    }
    foreach ($_SERVER as $key => $value) {
        if (strpos($key, 'HTTP_') === 0) {
            $name = strtolower(str_replace('_', '-', substr($key, 5)));
            if (!isset($headers[$name])) {
                $headers[$name] = trim((string) $value);
            }
        }
    }
    foreach (array('content-type', 'content-length') as $name) {
        $server_key = 'CONTENT_' . strtoupper(str_replace('-', '_', $name === 'content-type' ? 'TYPE' : 'LENGTH'));
        if (isset($_SERVER[$server_key]) && !isset($headers[$name])) {
            $headers[$name] = trim((string) $_SERVER[$server_key]);
        }
    }
    return $headers;
}

function shp_relay_is_https(array $config): bool
{
    if (empty($config['require_https'])) {
        return true;
    }
    $https = isset($_SERVER['HTTPS']) && $_SERVER['HTTPS'] && strtolower((string) $_SERVER['HTTPS']) !== 'off';
    $scheme = isset($_SERVER['REQUEST_SCHEME']) && strtolower((string) $_SERVER['REQUEST_SCHEME']) === 'https';
    if (!empty($config['trust_proxy_https']) && isset($_SERVER['HTTP_X_FORWARDED_PROTO'])) {
        $forwarded = strtolower(trim(explode(',', (string) $_SERVER['HTTP_X_FORWARDED_PROTO'])[0]));
        $https = $https || $forwarded === 'https';
    }
    return $https || $scheme;
}

function shp_relay_valid_key_id(string $keyId): bool
{
    return (bool) preg_match('/^[A-Za-z0-9._-]{1,64}$/', $keyId);
}

function shp_relay_consume_nonce(array $config, string $keyId, string $nonce, int $timestamp): bool
{
    $directory = isset($config['replay_cache_dir']) ? (string) $config['replay_cache_dir'] : '';
    if ($directory === '') {
        return false;
    }
    // A relative path (e.g. './nonces') is created beside relay.php.
    $isAbsolute = $directory[0] === '/' || $directory[0] === '\\' || (bool) preg_match('#^[A-Za-z]:[\\\\/]#', $directory);
    if (!$isAbsolute) {
        $directory = __DIR__ . DIRECTORY_SEPARATOR . ltrim((string) preg_replace('#^(?:\.[\\\\/])+#', '', $directory), '/\\');
    }
    if (!is_dir($directory) && !@mkdir($directory, 0700, true) && !is_dir($directory)) {
        return false;
    }
    @chmod($directory, 0700);
    $realDir = realpath($directory);
    $docRootValue = isset($_SERVER['DOCUMENT_ROOT']) ? trim((string) $_SERVER['DOCUMENT_ROOT']) : '';
    $docRoot = $docRootValue !== '' ? realpath($docRootValue) : false;
    if (!$realDir) {
        return false;
    }
    $insideDocRoot = $docRoot && strpos($realDir . DIRECTORY_SEPARATOR, rtrim($docRoot, DIRECTORY_SEPARATOR) . DIRECTORY_SEPARATOR) === 0;
    if ($insideDocRoot) {
        if (empty($config['replay_cache_allow_in_document_root'])) {
            return false; // Replay state must not be web-accessible unless explicitly allowed.
        }
        // Defence in depth for Apache/LiteSpeed: deny all web access to the nonce directory.
        $guard = $realDir . DIRECTORY_SEPARATOR . '.htaccess';
        if (!is_file($guard)) {
            @file_put_contents($guard, "Require all denied" . PHP_EOL . "Options -Indexes" . PHP_EOL);
            @chmod($guard, 0644);
        }
    }
    $filename = $realDir . DIRECTORY_SEPARATOR . hash('sha256', $keyId . ':' . $nonce) . '.nonce';
    $handle = @fopen($filename, 'x'); // Atomic create prevents concurrent replay.
    if (!$handle) {
        return false;
    }
    fwrite($handle, (string) ($timestamp + (int) $config['clock_skew_seconds']));
    fclose($handle);
    @chmod($filename, 0600);

    // Opportunistic bounded cleanup; stale nonce files are no longer relevant.
    if (random_int(1, 20) === 1) {
        $cutoff = time() - max(600, (int) $config['clock_skew_seconds'] * 3);
        $files = glob($realDir . DIRECTORY_SEPARATOR . '*.nonce');
        if (is_array($files)) {
            $checked = 0;
            foreach ($files as $file) {
                if (++$checked > 500) {
                    break;
                }
                $mtime = @filemtime($file);
                if ($mtime && $mtime < $cutoff) {
                    @unlink($file);
                }
            }
        }
    }
    return true;
}

function shp_relay_authenticate(array $config, string $rawBody, array $headers): string
{
    $keyId = $headers['x-shp-key-id'] ?? '';
    $timestamp = $headers['x-shp-timestamp'] ?? '';
    $nonce = $headers['x-shp-nonce'] ?? '';
    $signature = $headers['x-shp-signature'] ?? '';

    if (!shp_relay_valid_key_id($keyId) || !isset($config['shared_secrets'][$keyId])) {
        shp_relay_error(401, 'authentication_failed', 'Authentication failed.');
    }
    if (!ctype_digit($timestamp) || !preg_match('/^[a-f0-9]{32,64}$/', $nonce) || !preg_match('/^[a-f0-9]{64}$/i', $signature)) {
        shp_relay_error(401, 'authentication_failed', 'Authentication failed.');
    }
    $time = (int) $timestamp;
    $skew = (int) $config['clock_skew_seconds'];
    if (abs(time() - $time) > $skew) {
        shp_relay_error(401, 'request_expired', 'The signed request has expired.');
    }
    $secret = (string) $config['shared_secrets'][$keyId];
    if (strlen($secret) < 32) {
        shp_relay_error(500, 'server_configuration_error', 'Relay authentication is not configured securely.');
    }
    $canonical = "v1\n" . $timestamp . "\n" . $nonce . "\n" . hash('sha256', $rawBody);
    $expected = hash_hmac('sha256', $canonical, $secret);
    if (!hash_equals($expected, strtolower($signature))) {
        shp_relay_error(401, 'authentication_failed', 'Authentication failed.');
    }
    // Replay protection is enabled by default. When explicitly disabled, the
    // nonce is still required and signed, and timestamp validation still applies,
    // but no nonce cache is read or written. Replays remain possible within the
    // configured clock-skew window, so keep this enabled in production.
    if ($config['enable_replay_protection'] === true) {
        if (!shp_relay_consume_nonce($config, $keyId, $nonce, $time)) {
            shp_relay_error(409, 'replayed_or_unavailable_nonce_store', 'The request nonce was already used or replay protection is unavailable.');
        }
    }
    return $keyId;
}

function shp_relay_host_allowed(string $host, array $rules): bool
{
    $host = strtolower(rtrim($host, '.'));
    foreach ($rules as $rule) {
        $rule = strtolower(trim((string) $rule));
        if($rule === '*') return  true;
        if ($rule === '') {
            continue;
        }
        if (strpos($rule, '*.') === 0) {
            $suffix = substr($rule, 1);
            if (strlen($host) > strlen($suffix) && substr($host, -strlen($suffix)) === $suffix) {
                return true;
            }
        } elseif ($host === $rule) {
            return true;
        }
    }
    return false;
}

function shp_relay_ip_in_cidr(string $ip, string $cidr): bool
{
    if (strpos($cidr, '/') === false || !function_exists('inet_pton')) {
        return false;
    }
    list($network, $prefixText) = explode('/', $cidr, 2);
    $ipBin = @inet_pton($ip);
    $netBin = @inet_pton($network);
    if ($ipBin === false || $netBin === false || strlen($ipBin) !== strlen($netBin)) {
        return false;
    }
    $prefix = (int) $prefixText;
    $maxBits = strlen($ipBin) * 8;
    if ($prefix < 0 || $prefix > $maxBits) {
        return false;
    }
    $wholeBytes = intdiv($prefix, 8);
    $remainingBits = $prefix % 8;
    if ($wholeBytes > 0 && substr($ipBin, 0, $wholeBytes) !== substr($netBin, 0, $wholeBytes)) {
        return false;
    }
    if ($remainingBits > 0) {
        $mask = (0xFF << (8 - $remainingBits)) & 0xFF;
        if ((ord($ipBin[$wholeBytes]) & $mask) !== (ord($netBin[$wholeBytes]) & $mask)) {
            return false;
        }
    }
    return true;
}

function shp_relay_is_public_ip(string $ip): bool
{
    if (stripos($ip, '::ffff:') === 0) {
        return false;
    }
    if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) === false) {
        return false;
    }
    if (strpos($ip, ':') !== false && !shp_relay_ip_in_cidr($ip, '2000::/3')) {
        return false; // Permit IPv6 global-unicast only.
    }
    // Explicitly block special-use ranges not consistently classified as private/reserved
    // by PHP builds (notably shared address space and documentation/test networks).
    $blocked = array(
        '0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8',
        '169.254.0.0/16', '172.16.0.0/12', '192.0.0.0/24', '192.0.2.0/24',
        '192.88.99.0/24', '192.168.0.0/16', '198.18.0.0/15', '198.51.100.0/24',
        '203.0.113.0/24', '224.0.0.0/4', '240.0.0.0/4',
        '::/128', '::1/128', '::ffff:0:0/96', '64:ff9b::/96', '64:ff9b:1::/48',
        '100::/64', '2001::/32', '2001:db8::/32', '2001:10::/28', '2002::/16', 'fc00::/7',
        'fe80::/10', 'ff00::/8'
    );
    foreach ($blocked as $range) {
        if (shp_relay_ip_in_cidr($ip, $range)) {
            return false;
        }
    }
    return true;
}

/** Resolve and validate every A/AAAA address, then pin one address for this cURL hop. */
function shp_relay_resolve_public(string $host): array
{
    if (filter_var($host, FILTER_VALIDATE_IP)) {
        if (!shp_relay_is_public_ip($host)) {
            throw new SHP_Relay_Destination_Exception('Destination resolves to a private or reserved IP address.');
        }
        return array($host);
    }

    $records = @dns_get_record($host, DNS_A | DNS_AAAA);
    $addresses = array();
    if (is_array($records)) {
        foreach ($records as $record) {
            if (isset($record['ip'])) {
                $addresses[] = $record['ip'];
            } elseif (isset($record['ipv6'])) {
                $addresses[] = $record['ipv6'];
            }
        }
    }
    if (!$addresses) {
        $fallback = @gethostbynamel($host);
        if (is_array($fallback)) {
            $addresses = array_merge($addresses, $fallback);
        }
    }
    $addresses = array_values(array_unique($addresses));
    usort($addresses, static function ($left, $right) {
        $leftV4 = filter_var($left, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false;
        $rightV4 = filter_var($right, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false;
        return $leftV4 === $rightV4 ? 0 : ($leftV4 ? -1 : 1);
    });
    if (!$addresses) {
        throw new SHP_Relay_Destination_Exception('Destination hostname did not resolve to an IP address.');
    }
    foreach ($addresses as $address) {
        if (!shp_relay_is_public_ip((string) $address)) {
            throw new SHP_Relay_Destination_Exception('Destination hostname resolves to a private or reserved IP address.');
        }
    }
    return $addresses;
}

function shp_relay_validate_url(string $url, array $config): array
{
    if ($url === '' || strlen($url) > 4096 || preg_match('/[\x00-\x20]/', $url) || strpos($url, '\\') !== false) {
        throw new SHP_Relay_Destination_Exception('Destination URL is invalid.');
    }
    $parts = parse_url($url);
    if (!is_array($parts) || empty($parts['scheme']) || empty($parts['host'])) {
        throw new SHP_Relay_Destination_Exception('Destination URL must be an absolute HTTP or HTTPS URL.');
    }
    $scheme = strtolower((string) $parts['scheme']);
    if (!in_array($scheme, array('https', 'http'), true) || ($scheme === 'http' && empty($config['allow_http_destinations']))) {
        throw new SHP_Relay_Destination_Exception('Destination URL scheme is not permitted.');
    }
    if (isset($parts['user']) || isset($parts['pass']) || isset($parts['fragment'])) {
        throw new SHP_Relay_Destination_Exception('Destination URL credentials and fragments are not permitted.');
    }
    $host = strtolower(rtrim(trim((string) $parts['host'], '[]'), '.'));
    if (function_exists('idn_to_ascii') && !filter_var($host, FILTER_VALIDATE_IP)) {
        $ascii = idn_to_ascii($host, IDNA_DEFAULT, INTL_IDNA_VARIANT_UTS46);
        if ($ascii === false) {
            throw new SHP_Relay_Destination_Exception('Destination hostname is invalid.');
        }
        $host = strtolower($ascii);
    }
    $isIpLiteral = (bool) filter_var($host, FILTER_VALIDATE_IP);
    if (!$isIpLiteral && (preg_match('/^[0-9.]+$/', $host) || preg_match('/^0x[0-9a-f]+$/i', $host))) {
        // Reject non-canonical numeric IPv4 spellings (integer, octal, hex, or shortened forms).
        throw new SHP_Relay_Destination_Exception('Non-canonical numeric destination hosts are not permitted.');
    }
    if (!$isIpLiteral && !preg_match('/^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/', $host)) {
        throw new SHP_Relay_Destination_Exception('Destination hostname is invalid.');
    }
    $allowedHosts = isset($config['allowed_hosts']) && is_array($config['allowed_hosts']) ? $config['allowed_hosts'] : array();
    if (!shp_relay_host_allowed($host, $allowedHosts)) {
        throw new SHP_Relay_Destination_Exception('Destination hostname is not on the relay allowlist.');
    }
    $port = isset($parts['port']) ? (int) $parts['port'] : ($scheme === 'https' ? 443 : 80);
    $allowedPorts = isset($config['allowed_ports']) && is_array($config['allowed_ports']) ? array_map('intval', $config['allowed_ports']) : array(443);
    if (!in_array($port, $allowedPorts, true) || $port < 1 || $port > 65535) {
        throw new SHP_Relay_Destination_Exception('Destination port is not permitted.');
    }
    $addresses = shp_relay_resolve_public($host);
    $path = isset($parts['path']) && $parts['path'] !== '' ? $parts['path'] : '/';
    $normalized = $scheme . '://' . (strpos($host, ':') !== false ? '[' . $host . ']' : $host);
    if (($scheme === 'https' && $port !== 443) || ($scheme === 'http' && $port !== 80)) {
        $normalized .= ':' . $port;
    }
    $normalized .= $path;
    if (isset($parts['query'])) {
        $normalized .= '?' . $parts['query'];
    }
    return array(
        'url' => $normalized,
        'scheme' => $scheme,
        'host' => $host,
        'port' => $port,
        'addresses' => $addresses,
    );
}

function shp_relay_remove_dot_segments(string $path): string
{
    $input = explode('/', $path);
    $output = array();
    foreach ($input as $segment) {
        if ($segment === '' || $segment === '.') {
            continue;
        }
        if ($segment === '..') {
            array_pop($output);
        } else {
            $output[] = $segment;
        }
    }
    $leading = strpos($path, '/') === 0 ? '/' : '';
    $trailing = substr($path, -1) === '/' ? '/' : '';
    return $leading . implode('/', $output) . $trailing;
}

function shp_relay_resolve_redirect(string $baseUrl, string $location): string
{
    $location = trim($location);
    if ($location === '' || preg_match('/[\r\n\x00]/', $location)) {
        throw new RuntimeException('Redirect location is invalid.');
    }
    if (preg_match('#^https?://#i', $location)) {
        return $location;
    }
    $base = parse_url($baseUrl);
    if (!is_array($base) || empty($base['scheme']) || empty($base['host'])) {
        throw new RuntimeException('Redirect base URL is invalid.');
    }
    $origin = strtolower($base['scheme']) . '://' . $base['host'];
    if (isset($base['port'])) {
        $origin .= ':' . $base['port'];
    }
    if (strpos($location, '//') === 0) {
        return strtolower($base['scheme']) . ':' . $location;
    }
    $fragmentless = explode('#', $location, 2)[0];
    if ($fragmentless === '') {
        $path = isset($base['path']) ? $base['path'] : '/';
        $query = isset($base['query']) ? '?' . $base['query'] : '';
        return $origin . $path . $query;
    }
    if ($fragmentless[0] === '?') {
        return $origin . (isset($base['path']) ? $base['path'] : '/') . $fragmentless;
    }
    $target = parse_url($fragmentless);
    if ($target === false) {
        throw new RuntimeException('Redirect location could not be parsed.');
    }
    $path = isset($target['path']) ? $target['path'] : '';
    if ($path === '') {
        $path = isset($base['path']) ? $base['path'] : '/';
    } elseif (strpos($path, '/') !== 0) {
        $basePath = isset($base['path']) ? $base['path'] : '/';
        $path = substr($basePath, 0, strrpos($basePath, '/') === false ? 0 : strrpos($basePath, '/') + 1) . $path;
    }
    $path = shp_relay_remove_dot_segments($path);
    if ($path === '') {
        $path = '/';
    }
    return $origin . $path . (isset($target['query']) ? '?' . $target['query'] : '');
}

function shp_relay_safe_request_headers(array $headers): array
{
    $result = array();
    $blocked = array('host', 'content-length', 'connection', 'keep-alive', 'proxy-authenticate', 'proxy-authorization', 'te', 'trailer', 'transfer-encoding', 'upgrade');
    foreach ($headers as $name => $value) {
        $name = trim((string) $name);
        if (!preg_match('/^[!#$%&\'*+.^_`|~0-9A-Za-z-]+$/', $name)) {
            throw new RuntimeException('Request contains an invalid header name.');
        }
        $lower = strtolower($name);
        if (in_array($lower, $blocked, true)) {
            continue;
        }
        if (!is_scalar($value)) {
            throw new RuntimeException('Request contains an invalid header value.');
        }
        $value = (string) $value;
        if (preg_match('/[\r\n\x00]/', $value) || strlen($value) > 8192) {
            throw new RuntimeException('Request contains an invalid header value.');
        }
        $result[] = $name . ': ' . $value;
    }
    return $result;
}

function shp_relay_capture_header($curl, string $line, array &$state): int
{
    $length = strlen($line);
    $trimmed = trim($line);
    if (preg_match('/^HTTP\/\S+\s+(\d{3})(?:\s+(.*))?$/i', $trimmed, $matches)) {
        $state['code'] = (int) $matches[1];
        $state['message'] = isset($matches[2]) ? trim($matches[2]) : '';
        $state['headers'] = array();
        return $length;
    }
    if ($trimmed === '' || strpos($line, ':') === false) {
        return $length;
    }
    list($name, $value) = explode(':', $line, 2);
    $name = strtolower(trim($name));
    $value = trim($value);
    if ($name !== '') {
        if (isset($state['headers'][$name])) {
            if (!is_array($state['headers'][$name])) {
                $state['headers'][$name] = array($state['headers'][$name]);
            }
            $state['headers'][$name][] = $value;
        } else {
            $state['headers'][$name] = $value;
        }
    }
    return $length;
}

function shp_relay_curl_hop(array $destination, string $method, array $requestHeaders, string $body, int $timeout, bool $decompress, array $config): array
{
    if (!function_exists('curl_init')) {
        throw new RuntimeException('The PHP cURL extension is not installed.');
    }
    $url = $destination['url'];
    $host = $destination['host'];
    $port = $destination['port'];
    $ip = $destination['addresses'][0];
    $resolveAddress = strpos($ip, ':') !== false ? '[' . $ip . ']' : $ip;
    $headers = shp_relay_safe_request_headers($requestHeaders);
    $responseBody = '';
    $responseLimit = (int) $config['max_response_bytes'];
    $tooLarge = false;
    $headerState = array('code' => 0, 'message' => '', 'headers' => array());

    $ch = curl_init($url);
    if (!$ch) {
        throw new RuntimeException('Could not initialize cURL.');
    }
    $curlOptions = array(
        CURLOPT_CUSTOMREQUEST => $method,
        CURLOPT_HTTPHEADER => $headers,
        CURLOPT_RETURNTRANSFER => false,
        CURLOPT_HEADER => false,
        CURLOPT_FOLLOWLOCATION => false,
        CURLOPT_MAXREDIRS => 0,
        CURLOPT_CONNECTTIMEOUT => min((int) $config['connect_timeout'], $timeout),
        CURLOPT_TIMEOUT => $timeout,
        CURLOPT_SSL_VERIFYPEER => true,
        CURLOPT_SSL_VERIFYHOST => 2,
        CURLOPT_PROTOCOLS => CURLPROTO_HTTP | CURLPROTO_HTTPS,
        CURLOPT_REDIR_PROTOCOLS => CURLPROTO_HTTP | CURLPROTO_HTTPS,
        CURLOPT_PROXY => '', // Bypass environment-configured proxies; resolve pinning must apply to the actual connection.

        CURLOPT_HEADERFUNCTION => static function ($curl, $line) use (&$headerState) {
            return shp_relay_capture_header($curl, $line, $headerState);
        },
        CURLOPT_WRITEFUNCTION => static function ($curl, $chunk) use (&$responseBody, &$tooLarge, $responseLimit) {
            if (strlen($responseBody) + strlen($chunk) > $responseLimit) {
                $tooLarge = true;
                return 0;
            }
            $responseBody .= $chunk;
            return strlen($chunk);
        },
        CURLOPT_USERAGENT => 'Secure-HTTP-Proxy-Relay/' . SHP_RELAY_VERSION,
    );
    if (defined('CURLOPT_PROTOCOLS_STR')) {
        unset($curlOptions[CURLOPT_PROTOCOLS]);
        $curlOptions[CURLOPT_PROTOCOLS_STR] = 'http,https';
    }
    if (defined('CURLOPT_REDIR_PROTOCOLS_STR')) {
        unset($curlOptions[CURLOPT_REDIR_PROTOCOLS]);
        $curlOptions[CURLOPT_REDIR_PROTOCOLS_STR] = 'http,https';
    }
    if ($decompress) {
        $curlOptions[CURLOPT_ENCODING] = '';
    }
    if (!filter_var($host, FILTER_VALIDATE_IP)) {
        $curlOptions[CURLOPT_RESOLVE] = array($host . ':' . $port . ':' . $resolveAddress);
    }
    if ($method === 'HEAD') {
        $curlOptions[CURLOPT_NOBODY] = true;
    }
    if ($method !== 'HEAD' && ($body !== '' || in_array($method, array('POST', 'PUT', 'PATCH'), true))) {
        // An explicit empty string makes cURL send Content-Length: 0 (avoids 411 responses).
        $curlOptions[CURLOPT_POSTFIELDS] = $body;
    }
    if (!empty($config['allow_insecure_upstream_tls']) && !empty($config['honor_request_sslverify']) && isset($GLOBALS['shp_relay_request_sslverify']) && $GLOBALS['shp_relay_request_sslverify'] === false) {
        $curlOptions[CURLOPT_SSL_VERIFYPEER] = false;
        $curlOptions[CURLOPT_SSL_VERIFYHOST] = 0;
    }
    if (!curl_setopt_array($ch, $curlOptions)) {
        $optionError = curl_error($ch);
        curl_close($ch);
        throw new RuntimeException('Could not configure upstream cURL: ' . $optionError);
    }
    $ok = curl_exec($ch);
    $curlError = curl_error($ch);
    $curlErrno = curl_errno($ch);
    $status = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
    curl_close($ch);

    if ($tooLarge) {
        throw new RuntimeException('Upstream response exceeded the configured maximum response size.');
    }
    if ($ok === false) {
        throw new RuntimeException('Upstream cURL request failed (' . $curlErrno . '): ' . $curlError);
    }
    if ($headerState['code'] === 0) {
        $headerState['code'] = $status;
    }
    return array(
        'code' => $status ?: (int) $headerState['code'],
        'message' => (string) $headerState['message'],
        'headers' => $headerState['headers'],
        'body' => $responseBody,
    );
}

/**
 * Convert an IP string to its packed binary form for comparison. IPv4-mapped IPv6 addresses
 * (::ffff:a.b.c.d) are folded to plain IPv4 so both spellings of one address compare equal.
 */
function shp_relay_ip_to_binary(string $ip): ?string
{
    $ip = trim($ip);
    if ($ip === '' || !filter_var($ip, FILTER_VALIDATE_IP)) {
        return null;
    }
    $packed = @inet_pton($ip);
    if (!is_string($packed)) {
        return null;
    }
    if (strlen($packed) === 16 && substr($packed, 0, 12) === "\0\0\0\0\0\0\0\0\0\0\xff\xff") {
        $packed = substr($packed, 12);
    }
    return $packed;
}

/** True when both strings are the same IP address, whatever their textual spelling. */
function shp_relay_ips_equal(string $a, string $b): bool
{
    $first = shp_relay_ip_to_binary($a);
    $second = shp_relay_ip_to_binary($b);
    return $first !== null && $second !== null && hash_equals($first, $second);
}

/**
 * Source-IP restriction. When restrict_to_wordpress_ip is enabled, only the configured
 * WordPress host IP may call the relay. REMOTE_ADDR is used on purpose: forwarding headers
 * such as X-Forwarded-For are client-controlled and must never decide access.
 */
function shp_relay_enforce_source_ip(array $config): void
{
    if (empty($config['restrict_to_wordpress_ip'])) {
        return;
    }
    $remote = (string) ($_SERVER['REMOTE_ADDR'] ?? '');
    if (!shp_relay_ips_equal($remote, (string) $config['wordpress_host_ip'])) {
        error_log('[Secure HTTP Proxy Relay] Rejected request from non-permitted source IP ' . substr($remote, 0, 64) . '.');
        shp_relay_error(403, 'source_ip_not_allowed', 'Requests from this IP address are not accepted.');
    }
}

/**
 * Every [needle, replacement] spelling of the WordPress IP that should be swapped for the relay IP.
 * IPv6 can be written in several forms and is percent-encoded in URLs and form bodies, so those
 * variants are covered too. IPv4 has a single spelling.
 *
 * @return array<int, array{0: string, 1: string}>
 */
function shp_relay_ip_replacement_pairs(string $sourceIp, string $relayIp): array
{
    static $cache = array();
    $key = $sourceIp . '|' . $relayIp;
    if (isset($cache[$key])) {
        return $cache[$key];
    }
    $sourceForms = array($sourceIp);
    if (strpos($sourceIp, ':') !== false) {
        $packed = @inet_pton($sourceIp);
        if (is_string($packed) && strlen($packed) === 16) {
            $sourceForms[] = (string) inet_ntop($packed); // canonical compressed form
            $groups = str_split(bin2hex($packed), 4);
            $sourceForms[] = implode(':', $groups);        // fully expanded form
        }
    }
    $pairs = array();
    foreach (array_unique($sourceForms) as $form) {
        $pairs[] = array($form, $relayIp);
        if (strpos($form, ':') !== false) {
            $pairs[] = array(str_replace(':', '%3A', $form), str_replace(':', '%3A', $relayIp));
        }
    }
    usort($pairs, static function (array $x, array $y): int {
        return strlen($y[0]) <=> strlen($x[0]); // longest first
    });
    return $cache[$key] = $pairs;
}

/** Replace exact occurrences of the source IP without touching a longer/different IP token. */
function shp_relay_replace_ip_literal(string $value, string $sourceIp, string $relayIp): string
{
    if ($sourceIp === '' || $relayIp === '' || shp_relay_ips_equal($sourceIp, $relayIp) || $value === '') {
        return $value;
    }
    $isIpv6 = strpos($sourceIp, ':') !== false;
    foreach (shp_relay_ip_replacement_pairs($sourceIp, $relayIp) as $pair) {
        list($needle, $replacement) = $pair;
        if (stripos($value, $needle) === false) {
            continue;
        }
        // Match the whole address only. The boundary rules differ by family:
        //  - IPv6: not part of a longer IPv6/hex token (also not next to a percent-encoded colon).
        //  - IPv4: not part of a longer dotted number or hostname, but "host:port" and a sentence-ending
        //    "." (e.g. "... 203.0.113.10.") are fine.
        if ($isIpv6) {
            $before = '(?<![0-9A-Fa-f:])(?<![0-9A-Fa-f]\.)(?<!%3A)';
            $after = '(?![0-9A-Fa-f:])(?!\.[0-9A-Fa-f])(?!%3A)';
        } else {
            $before = '(?<![0-9])(?<![0-9A-Za-z]\.)';
            $after = '(?![0-9])(?!\.[0-9A-Za-z])';
        }
        $pattern = '/' . $before . preg_quote($needle, '/') . $after . '/i';
        $replaced = preg_replace($pattern, str_replace(array('\\', '$'), array('\\\\', '\\$'), $replacement), $value);
        if (is_string($replaced)) {
            $value = $replaced;
        }
    }
    return $value;
}

/** Apply IP replacement to a header value, which may be a scalar or a list of scalars. */
function shp_relay_replace_ip_in_header_value($value, string $sourceIp, string $relayIp)
{
    if (is_array($value)) {
        foreach ($value as $key => $item) {
            $value[$key] = shp_relay_replace_ip_in_header_value($item, $sourceIp, $relayIp);
        }
        return $value;
    }
    return is_scalar($value) ? shp_relay_replace_ip_literal((string) $value, $sourceIp, $relayIp) : $value;
}

/** Rewrite only the URL path and query; preserve the destination authority (user info, host, port). */
function shp_relay_replace_url_data_ip(string $url, string $sourceIp, string $relayIp): string
{
    $parts = parse_url($url);
    if (!is_array($parts) || empty($parts['scheme']) || empty($parts['host'])) {
        return $url;
    }
    $scheme = (string) $parts['scheme'];
    $host = (string) $parts['host'];
    $authority = $host;
    if (strpos($host, ':') !== false && strpos($host, '[') !== 0) {
        $authority = '[' . $host . ']';
    }
    if (isset($parts['port'])) {
        $authority .= ':' . (int) $parts['port'];
    }
    if (isset($parts['user']) && $parts['user'] !== '') {
        $authority = $parts['user'] . (isset($parts['pass']) ? ':' . $parts['pass'] : '') . '@' . $authority;
    }
    $path = isset($parts['path']) ? shp_relay_replace_ip_literal((string) $parts['path'], $sourceIp, $relayIp) : '';
    $query = isset($parts['query']) ? shp_relay_replace_ip_literal((string) $parts['query'], $sourceIp, $relayIp) : null;
    $result = $scheme . '://' . $authority . ($path !== '' ? $path : '/');
    if ($query !== null) {
        $result .= '?' . $query;
    }
    if (isset($parts['fragment'])) {
        $result .= '#' . $parts['fragment'];
    }
    return $result;
}

/** True for bytes that are valid UTF-8 without NUL characters, i.e. text rather than binary. */
function shp_relay_looks_like_text(string $body): bool
{
    return strpos($body, "\0") === false && preg_match('//u', $body) === 1;
}

/**
 * Only rewrite bodies that are text. Known textual media types are always rewritten; multipart
 * bodies and bodies without a Content-Type are rewritten only when their bytes are valid text, so
 * binary uploads are never touched.
 */
function shp_relay_body_is_replaceable(array $headers, string $body): bool
{
    $contentTypeSeen = false;
    foreach ($headers as $name => $value) {
        if (strtolower((string) $name) !== 'content-type') {
            continue;
        }
        $contentTypeSeen = true;
        if (is_array($value)) {
            $value = reset($value);
        }
        if (!is_scalar($value)) {
            continue;
        }
        $mediaType = strtolower(trim(explode(';', (string) $value, 2)[0]));
        if (strpos($mediaType, 'text/') === 0
            || preg_match('#^application/(?:json|[^;/]+\+json|xml|[^;/]+\+xml|x-www-form-urlencoded|javascript|graphql|x-ndjson)$#', $mediaType)
        ) {
            return true;
        }
        if (strpos($mediaType, 'multipart/') === 0) {
            return shp_relay_looks_like_text($body);
        }
    }
    return !$contentTypeSeen && shp_relay_looks_like_text($body);
}

/**
 * Apply relay-side WordPress-IP -> relay-IP substitution to upstream request data (URL path/query,
 * header values and textual body). Does nothing unless replace_wordpress_ip is enabled in the
 * relay's own configuration; the caller can never turn it on.
 */
function shp_relay_apply_ip_replacement(string $url, array $headers, string $body, array $config): array
{
    if (empty($config['replace_wordpress_ip'])) {
        return array($url, $headers, $body);
    }
    $sourceIp = trim((string) ($config['wordpress_host_ip'] ?? ''));
    $relayIp = trim((string) ($config['relay_host_ip'] ?? ''));
    if (!filter_var($sourceIp, FILTER_VALIDATE_IP) || !filter_var($relayIp, FILTER_VALIDATE_IP) || shp_relay_ips_equal($sourceIp, $relayIp)) {
        throw new RuntimeException('IP replacement is enabled but wordpress_host_ip/relay_host_ip are invalid or identical.');
    }

    $url = shp_relay_replace_url_data_ip($url, $sourceIp, $relayIp);
    foreach ($headers as $name => $value) {
        $headers[$name] = shp_relay_replace_ip_in_header_value($value, $sourceIp, $relayIp);
    }
    if ($body !== '' && shp_relay_body_is_replaceable($headers, $body)) {
        $body = shp_relay_replace_ip_literal($body, $sourceIp, $relayIp);
    }
    return array($url, $headers, $body);
}

function shp_relay_proxy(array $payload, array $config): array
{
    $method = strtoupper((string) ($payload['method'] ?? 'GET'));
    $methods = array_map('strtoupper', (array) $config['allowed_methods']);
    if (!in_array($method, $methods, true) || !in_array($method, array('GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS'), true)) {
        throw new InvalidArgumentException('HTTP method is not allowed by the relay.');
    }
    $bodyEncoded = $payload['body_base64'] ?? '';
    if (!is_string($bodyEncoded)) {
        throw new InvalidArgumentException('Request body encoding is invalid.');
    }
    $body = base64_decode($bodyEncoded, true);
    if ($body === false) {
        throw new InvalidArgumentException('Request body encoding is invalid.');
    }
    if (strlen($body) > (int) $config['max_request_bytes']) {
        throw new LengthException('Request body exceeds the relay maximum request size.');
    }
    $headers = $payload['headers'] ?? array();
    if (!is_array($headers)) {
        throw new InvalidArgumentException('Request headers must be an object.');
    }
    $timeout = isset($payload['timeout']) && is_numeric($payload['timeout']) ? (int) ceil((float) $payload['timeout']) : (int) $config['default_timeout'];
    $timeout = max(1, min((int) $config['max_timeout'], $timeout));
    $decompress = !isset($payload['decompress']) || !empty($payload['decompress']);
    $redirectsRemaining = isset($payload['redirection']) ? max(0, min((int) $config['max_redirects'], (int) $payload['redirection'])) : (int) $config['max_redirects'];
    $GLOBALS['shp_relay_request_sslverify'] = !empty($payload['sslverify']);

    $currentUrl = (string) ($payload['url'] ?? '');
    $currentMethod = $method;
    $currentBody = $body;
    $currentHeaders = $headers;
    // Replacement happens only after HMAC authentication, on the relay, and is
    // controlled exclusively by trusted relay configuration (not caller input).
    list($currentUrl, $currentHeaders, $currentBody) = shp_relay_apply_ip_replacement(
        $currentUrl,
        $currentHeaders,
        $currentBody,
        $config
    );
    if (strlen($currentBody) > (int) $config['max_request_bytes']) {
        throw new LengthException('Request body exceeds the relay maximum request size after IP replacement.');
    }
    $redirectCount = 0;

    while (true) {
        $destination = shp_relay_validate_url($currentUrl, $config);
        $headersSentToUpstream = shp_relay_safe_request_headers($currentHeaders);
        shp_relay_full_log_event('upstream_request', array(
            'method' => $currentMethod,
            'url' => $destination['url'],
            'resolved_addresses' => $destination['addresses'],
            'headers_before_transport_filter' => $currentHeaders,
            'headers_sent_to_upstream' => $headersSentToUpstream,
            'body_base64' => base64_encode($currentBody),
            'body_bytes' => strlen($currentBody),
            'timeout_seconds' => $timeout,
            'redirect_index' => $redirectCount,
        ));
        $hop = shp_relay_curl_hop($destination, $currentMethod, $currentHeaders, $currentBody, $timeout, $decompress, $config);
        shp_relay_full_log_event('upstream_response', array(
            'http_status' => (int) $hop['code'],
            'status_message' => (string) $hop['message'],
            'headers' => $hop['headers'],
            'body_base64' => base64_encode((string) $hop['body']),
            'body_bytes' => strlen((string) $hop['body']),
            'redirect_index' => $redirectCount,
        ));
        $location = $hop['headers']['location'] ?? null;
        $redirectStatus = in_array((int) $hop['code'], array(301, 302, 303, 307, 308), true);
        if (!$redirectStatus || !$location || $redirectCount >= $redirectsRemaining) {
            $responseHeaders = $hop['headers'];
            // cURL transparently decompresses supported content encodings. Remove stale
            // framing/encoding metadata and expose a length consistent with the body.
            $framingHeaders = array('connection', 'keep-alive', 'proxy-authenticate', 'proxy-authorization', 'te', 'trailer', 'transfer-encoding', 'upgrade');
            if ($decompress) {
                $framingHeaders[] = 'content-encoding';
            }
            foreach ($framingHeaders as $removeHeader) {
                unset($responseHeaders[$removeHeader]);
            }
            if ($currentMethod !== 'HEAD' && !in_array((int) $hop['code'], array(204, 304), true) && ($decompress || !isset($responseHeaders['content-length']))) {
                $responseHeaders['content-length'] = (string) strlen($hop['body']);
            }
            return array(
                'code' => (int) $hop['code'],
                'message' => (string) $hop['message'],
                'headers' => $responseHeaders,
                'body_base64' => base64_encode($hop['body']),
                'effective_url' => $destination['url'],
                'redirect_count' => $redirectCount,
            );
        }
        if (is_array($location)) {
            $location = end($location);
        }
        $nextUrl = shp_relay_resolve_redirect($destination['url'], (string) $location);
        if (!empty($config['replace_wordpress_ip'])) {
            $nextUrl = shp_relay_replace_url_data_ip(
                $nextUrl,
                trim((string) $config['wordpress_host_ip']),
                trim((string) $config['relay_host_ip'])
            );
        }
        // Validate the redirect before making a request to it. Also ensure the next hop's
        // destination is allowlisted and resolves only to globally routable addresses.
        shp_relay_validate_url($nextUrl, $config);
        $nextParts = parse_url($nextUrl);
        $oldParts = parse_url($destination['url']);
        $sameOrigin = strtolower((string) $nextParts['scheme']) === strtolower((string) $oldParts['scheme'])
            && strtolower((string) $nextParts['host']) === strtolower((string) $oldParts['host'])
            && (isset($nextParts['port']) ? (int) $nextParts['port'] : (strtolower($nextParts['scheme']) === 'https' ? 443 : 80))
                === (isset($oldParts['port']) ? (int) $oldParts['port'] : (strtolower($oldParts['scheme']) === 'https' ? 443 : 80));
        if (!$sameOrigin) {
            foreach (array_keys($currentHeaders) as $headerName) {
                $lowerName = strtolower((string) $headerName);
                if (in_array($lowerName, array('authorization', 'cookie', 'proxy-authorization'), true)
                    || preg_match('/(?:api[-_]?key|token|secret|auth|session|credential|password)/', $lowerName)) {
                    unset($currentHeaders[$headerName]);
                }
            }
        }
        if (in_array((int) $hop['code'], array(301, 302, 303), true) && $currentMethod !== 'GET' && $currentMethod !== 'HEAD') {
            $currentMethod = 'GET';
            $currentBody = '';
            foreach (array_keys($currentHeaders) as $headerName) {
                if (in_array(strtolower((string) $headerName), array('content-type', 'content-encoding', 'content-language', 'content-location', 'content-md5'), true)) {
                    unset($currentHeaders[$headerName]);
                }
            }
        }
        $currentUrl = $nextUrl;
        $redirectCount++;
    }
}

// Load private configuration. Do not deploy config.example.php as config.php.
$configuredPath = getenv('SHP_RELAY_CONFIG');
$configFile = is_string($configuredPath) && $configuredPath !== '' ? $configuredPath : (__DIR__ . '/config.php');
if (!is_file($configFile)) {
    shp_relay_error(500, 'server_configuration_error', 'Relay configuration file is missing.');
}
$config = require $configFile;
if (!is_array($config)) {
    shp_relay_error(500, 'server_configuration_error', 'Relay configuration is invalid.');
}
$defaults = array(
    'shared_secrets' => array(),
    'allowed_hosts' => array(),
    'replace_wordpress_ip' => false,
    'restrict_to_wordpress_ip' => false,
    'wordpress_host_ip' => '',
    'relay_host_ip' => '',
    'allowed_ports' => array(443),
    'allowed_methods' => array('GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS'),
    'allow_http_destinations' => false,
    'require_https' => true,
    'trust_proxy_https' => false,
    'clock_skew_seconds' => 300,
    'enable_replay_protection' => true,
    'log_full_requests_responses' => false,
    'full_log_file' => '',
    'full_log_allow_in_document_root' => false,
    'full_log_max_bytes' => 52428800,
    'replay_cache_dir' => './nonces',
    'replay_cache_allow_in_document_root' => true,
    'max_envelope_bytes' => 1572864,
    'max_request_bytes' => 1048576,
    'max_response_bytes' => 2097152,
    'connect_timeout' => 5,
    'default_timeout' => 15,
    'max_timeout' => 30,
    'max_redirects' => 5,
    'allow_insecure_upstream_tls' => false,
    'honor_request_sslverify' => false,
);
$config = array_merge($defaults, $config);

if (!is_bool($config['full_log_allow_in_document_root'])) {
    shp_relay_error(500, 'server_configuration_error', 'The full_log_allow_in_document_root setting must be the boolean true or false.');
}
if (!is_bool($config['log_full_requests_responses'])) {
    shp_relay_error(500, 'server_configuration_error', 'The log_full_requests_responses setting must be the boolean true or false.');
}
if (!shp_relay_full_log_init($config)) {
    if (!empty($config['log_full_requests_responses'])) {
        shp_relay_error(500, 'full_logging_configuration_error', 'Full request/response logging is enabled but its log path is invalid or not writable.');
    }
}

if (!is_bool($config['replay_cache_allow_in_document_root'])) {
    shp_relay_error(500, 'server_configuration_error', 'The replay_cache_allow_in_document_root setting must be the boolean true or false.');
}
if (!is_bool($config['enable_replay_protection'])) {
    shp_relay_error(500, 'server_configuration_error', 'The enable_replay_protection setting must be the boolean true or false.');
}

foreach (array('replace_wordpress_ip', 'restrict_to_wordpress_ip') as $ipFlag) {
    if (!is_bool($config[$ipFlag])) {
        shp_relay_error(500, 'server_configuration_error', 'The ' . $ipFlag . ' setting must be the boolean true or false.');
    }
}
$config['wordpress_host_ip'] = trim((string) $config['wordpress_host_ip']);
$config['relay_host_ip'] = trim((string) $config['relay_host_ip']);

if ($config['restrict_to_wordpress_ip'] && !filter_var($config['wordpress_host_ip'], FILTER_VALIDATE_IP)) {
    shp_relay_error(500, 'ip_restriction_configuration_error', 'restrict_to_wordpress_ip is enabled but wordpress_host_ip is empty or not a valid IP address.');
}
if ($config['replace_wordpress_ip'] && (
    !filter_var($config['wordpress_host_ip'], FILTER_VALIDATE_IP)
    || !filter_var($config['relay_host_ip'], FILTER_VALIDATE_IP)
    || shp_relay_ips_equal($config['wordpress_host_ip'], $config['relay_host_ip'])
)) {
    shp_relay_error(500, 'ip_replacement_configuration_error', 'IP replacement is enabled but wordpress_host_ip and relay_host_ip must both be valid, different IP addresses.');
}

// Reject callers that are not the WordPress host before reading or authenticating anything.
shp_relay_enforce_source_ip($config);

$contentLength = isset($_SERVER['CONTENT_LENGTH']) ? (int) $_SERVER['CONTENT_LENGTH'] : 0;
$headers = shp_relay_headers();
$rawBody = file_get_contents('php://input', false, null, 0, (int) $config['max_envelope_bytes'] + 1);
$rawBody = is_string($rawBody) ? $rawBody : '';
$bodyTruncated = strlen($rawBody) > (int) $config['max_envelope_bytes'];

if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') {
    header('Allow: POST');
    shp_relay_error(405, 'method_not_allowed', 'Only POST is allowed.');
}
if (!shp_relay_is_https($config)) {
    shp_relay_error(400, 'https_required', 'The relay endpoint must be accessed over HTTPS.');
}
if (!function_exists('curl_init')) {
    shp_relay_error(500, 'curl_missing', 'The relay server requires the PHP cURL extension.');
}
if (empty($config['shared_secrets']) || !is_array($config['shared_secrets']) || empty($config['allowed_hosts']) || !is_array($config['allowed_hosts'])) {
    shp_relay_error(500, 'server_configuration_error', 'Relay secrets and destination allowlist must be configured.');
}

if ($contentLength > (int) $config['max_envelope_bytes'] || $bodyTruncated) {
    shp_relay_error(413, 'envelope_too_large', 'Signed relay envelope exceeds the configured maximum size.');
}
if (!isset($headers['content-type']) || stripos($headers['content-type'], 'application/json') !== 0) {
    shp_relay_error(415, 'unsupported_media_type', 'Content-Type must be application/json.');
}
$keyId = shp_relay_authenticate($config, $rawBody, $headers);
shp_relay_full_log_incoming($headers, $rawBody, false);

$payload = json_decode($rawBody, true);
if (!is_array($payload) || (int) ($payload['version'] ?? 0) !== 1) {
    shp_relay_error(400, 'invalid_envelope', 'Relay request envelope is invalid.');
}
$requestId = isset($payload['request_id']) && is_string($payload['request_id']) && preg_match('/^[A-Za-z0-9._-]{1,80}$/', $payload['request_id'])
    ? $payload['request_id']
    : bin2hex(random_bytes(12));

try {
    $operation = $payload['operation'] ?? 'proxy';
    if ($operation === 'ping') {
        shp_relay_json(200, array(
            'success' => true,
            'pong' => true,
            'relay_version' => SHP_RELAY_VERSION,
            'request_id' => $requestId,
        ));
    }
    if ($operation !== 'proxy') {
        shp_relay_error(400, 'unsupported_operation', 'Relay operation is not supported.');
    }
    $response = shp_relay_proxy($payload, $config);
    shp_relay_json(200, array(
        'success' => true,
        'request_id' => $requestId,
        'response' => $response,
    ));
} catch (LengthException $exception) {
    shp_relay_full_log_event('relay_exception', array('exception_class' => get_class($exception), 'message' => $exception->getMessage()));
    shp_relay_error(413, 'size_limit_exceeded', $exception->getMessage());
} catch (InvalidArgumentException $exception) {
    shp_relay_full_log_event('relay_exception', array('exception_class' => get_class($exception), 'message' => $exception->getMessage()));
    shp_relay_error(400, 'invalid_request', $exception->getMessage());
} catch (SHP_Relay_Destination_Exception $exception) {
    shp_relay_full_log_event('relay_exception', array('exception_class' => get_class($exception), 'message' => $exception->getMessage()));
    shp_relay_error(403, 'destination_rejected', $exception->getMessage());
} catch (Throwable $exception) {
    // Keep details in protected server logs; never expose stack traces or cURL details remotely.
    shp_relay_full_log_event('relay_exception', array(
        'exception_class' => get_class($exception),
        'message' => $exception->getMessage(),
    ));
    error_log('[Secure HTTP Proxy Relay] ' . $requestId . ' ' . get_class($exception) . ': ' . substr($exception->getMessage(), 0, 240));
    shp_relay_error(502, 'upstream_request_failed', 'Relay could not complete the upstream request.');
}
