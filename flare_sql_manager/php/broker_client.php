<?php
declare(strict_types=1);

function sql_manager_signon_config(): array
{
    $path = getenv('SQL_MANAGER_PMA_SIGNON_CONFIG');
    if (!is_string($path) || $path === '' || !is_file($path) || is_link($path)) {
        throw new RuntimeException('signon_unavailable');
    }
    $realPath = realpath($path);
    $stat = @stat($path);
    if ($realPath === false || $stat === false || !function_exists('posix_geteuid')
        || $stat['uid'] !== posix_geteuid() || ($stat['mode'] & 0077) !== 0) {
        throw new RuntimeException('signon_unavailable');
    }
    $config = require $realPath;
    $required = ['broker_url', 'broker_ca', 'client_certificate', 'client_key',
        'session_path', 'cookie_path', 'pma_url', 'server_id', 'sql_host', 'sql_port',
        'atlas_url'];
    if (!is_array($config) || array_diff($required, array_keys($config)) !== []) {
        throw new RuntimeException('signon_unavailable');
    }
    foreach (['session_path', 'broker_ca', 'client_certificate', 'client_key'] as $key) {
        if (!is_string($config[$key]) || $config[$key] === '' || str_starts_with($config[$key], ' ')) {
            throw new RuntimeException('signon_unavailable');
        }
    }
    foreach (['broker_ca', 'client_certificate', 'client_key'] as $key) {
        if (!is_file($config[$key]) || is_link($config[$key]) || realpath($config[$key]) === false) {
            throw new RuntimeException('signon_unavailable');
        }
    }
    $keyStat = @stat($config['client_key']);
    if ($keyStat === false || $keyStat['uid'] !== posix_geteuid() || ($keyStat['mode'] & 0077) !== 0) {
        throw new RuntimeException('signon_unavailable');
    }
    foreach (['broker_url', 'pma_url', 'atlas_url', 'server_id', 'sql_host', 'cookie_path'] as $key) {
        if (!is_string($config[$key]) || $config[$key] === '' || preg_match('/[\r\n]/', $config[$key])) {
            throw new RuntimeException('signon_unavailable');
        }
    }
    foreach (['broker_url', 'pma_url', 'atlas_url'] as $key) {
        $url = parse_url($config[$key]);
        if (!is_array($url) || ($url['scheme'] ?? '') !== 'https' || empty($url['host'])
            || isset($url['user']) || isset($url['pass']) || isset($url['fragment'])) {
            throw new RuntimeException('signon_unavailable');
        }
        if ($key === 'broker_url' && isset($url['query'])) {
            throw new RuntimeException('signon_unavailable');
        }
    }
    if (!is_int($config['sql_port']) || $config['sql_port'] < 1 || $config['sql_port'] > 65535
        || !preg_match('#^/[A-Za-z0-9/_-]*$#D', $config['cookie_path'])) {
        throw new RuntimeException('signon_unavailable');
    }
    return $config;
}

function sql_manager_signon_start_session(array $config): void
{
    if (session_status() === PHP_SESSION_ACTIVE) {
        session_write_close();
    }
    $sessionPath = realpath($config['session_path']);
    $sessionStat = @stat($config['session_path']);
    if ($sessionPath === false || !is_dir($sessionPath) || is_link($config['session_path'])
        || $sessionStat === false || !function_exists('posix_geteuid')
        || $sessionStat['uid'] !== posix_geteuid() || ($sessionStat['mode'] & 0077) !== 0) {
        throw new RuntimeException('signon_unavailable');
    }
    ini_set('session.use_strict_mode', '1');
    ini_set('session.use_only_cookies', '1');
    ini_set('session.use_trans_sid', '0');
    ini_set('session.save_path', $sessionPath);
    ini_set('session.gc_maxlifetime', '900');
    session_name('AtlasPmaSignon');
    session_set_cookie_params([
        'lifetime' => 0,
        'path' => $config['cookie_path'],
        'secure' => true,
        'httponly' => true,
        'samesite' => 'Strict',
    ]);
    if (!session_start() || session_status() !== PHP_SESSION_ACTIVE) {
        throw new RuntimeException('signon_unavailable');
    }
    if (!isset($_SESSION['last_activity'])) {
        $_SESSION['last_activity'] = time();
    }
    if (!is_int($_SESSION['last_activity']) || time() - $_SESSION['last_activity'] > 900) {
        $leaseId = $_SESSION['lease_id'] ?? '';
        if (is_string($leaseId) && preg_match('/^[A-Za-z0-9_-]{32,128}$/D', $leaseId)) {
            try {
                sql_manager_broker_post($config, '/v1/leases/revoke', ['lease_id' => $leaseId]);
            } catch (Throwable $error) {
                // Expired local session is still cleared; the lease reaper is the fallback.
            }
        }
        $_SESSION = [];
        session_regenerate_id(true);
        $_SESSION['last_activity'] = time();
    }
    $_SESSION['last_activity'] = time();
}

function sql_manager_broker_post(array $config, string $path, array $body): array
{
    if (!in_array($path, ['/v1/principals', '/v1/credentials', '/v1/leases/revoke'], true)
        || !function_exists('curl_init')) {
        throw new RuntimeException('signon_unavailable');
    }
    $handle = curl_init(rtrim($config['broker_url'], '/') . $path);
    if ($handle === false) {
        throw new RuntimeException('signon_unavailable');
    }
    $encoded = json_encode($body, JSON_THROW_ON_ERROR);
    curl_setopt_array($handle, [
        CURLOPT_POST => true,
        CURLOPT_POSTFIELDS => $encoded,
        CURLOPT_HTTPHEADER => ['Content-Type: application/json', 'Accept: application/json', 'Cache-Control: no-store'],
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_FOLLOWLOCATION => false,
        CURLOPT_CONNECTTIMEOUT => 2,
        CURLOPT_TIMEOUT => 5,
        CURLOPT_SSL_VERIFYPEER => true,
        CURLOPT_SSL_VERIFYHOST => 2,
        CURLOPT_CAINFO => $config['broker_ca'],
        CURLOPT_SSLCERT => $config['client_certificate'],
        CURLOPT_SSLKEY => $config['client_key'],
        CURLOPT_PROXY => '',
    ]);
    $response = curl_exec($handle);
    $status = (int) curl_getinfo($handle, CURLINFO_RESPONSE_CODE);
    curl_close($handle);
    if (!is_string($response) || $status < 200 || $status >= 300 || strlen($response) > 16384) {
        throw new RuntimeException('signon_unavailable');
    }
    try {
        $decoded = json_decode($response, true, 16, JSON_THROW_ON_ERROR);
    } catch (Throwable $error) {
        throw new RuntimeException('signon_unavailable');
    }
    if (!is_array($decoded)) {
        throw new RuntimeException('signon_unavailable');
    }
    return $decoded;
}

function sql_manager_atlas_receipt(): string
{
    $receipt = $_SERVER['HTTP_X_ATLAS_AUTHORIZATION_RECEIPT'] ?? '';
    if (!is_string($receipt) || !preg_match('/^[A-Za-z0-9_-]{32,256}$/D', $receipt)) {
        throw new RuntimeException('signon_unavailable');
    }
    return $receipt;
}

function sql_manager_revoke_current_lease(array $config): void
{
    $lease = $_SESSION['lease_id'] ?? '';
    if (is_string($lease) && preg_match('/^[A-Za-z0-9_-]{32,128}$/D', $lease)) {
        sql_manager_broker_post($config, '/v1/leases/revoke', ['lease_id' => $lease]);
    }
    unset($_SESSION['pma_user'], $_SESSION['pma_password'], $_SESSION['lease_id'],
        $_SESSION['expires_at'], $_SESSION['resource_database'], $_SESSION['PMA_single_signon_HMAC_secret']);
}
