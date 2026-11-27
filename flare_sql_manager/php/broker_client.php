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

function sql_manager_private_session_directory(array $config): string
{
    $path = $config['session_path'] ?? null;
    if (!is_string($path) || $path === '') {
        throw new RuntimeException('signon_unavailable');
    }
    $realPath = realpath($path);
    $stat = @stat($path);
    if ($realPath === false || !is_dir($realPath) || is_link($path)
        || $stat === false || !function_exists('posix_geteuid')
        || $stat['uid'] !== posix_geteuid() || ($stat['mode'] & 0077) !== 0) {
        throw new RuntimeException('signon_unavailable');
    }
    return $realPath;
}

function sql_manager_signon_start_session(array $config): void
{
    if (session_status() === PHP_SESSION_ACTIVE) {
        session_write_close();
    }
    // PHP keeps session_id() after session_write_close(). A reused PHP-FPM
    // worker may therefore carry a phpMyAdmin or previous Signon ID into this
    // request. Replace it with this request's validated Signon cookie, or
    // clear it when no cookie exists, before opening the private session.
    $cookieId = $_COOKIE['AtlasPmaSignon'] ?? '';
    if (is_string($cookieId) && preg_match('/^[A-Za-z0-9,-]{16,256}$/D', $cookieId)) {
        session_id($cookieId);
    } else {
        session_id('');
    }
    $sessionPath = sql_manager_private_session_directory($config);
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
    if (($_SESSION['lease_revocation_pending'] ?? false) === true) {
        $pendingLease = $_SESSION['lease_id'] ?? '';
        try {
            if (!is_string($pendingLease)) {
                throw new RuntimeException('signon_unavailable');
            }
            sql_manager_revoke_lease($config, $pendingLease);
            unset($_SESSION['lease_id'], $_SESSION['lease_revocation_pending']);
        } catch (Throwable $error) {
            sql_manager_clear_signon_credentials_keep_lease();
        }
    }
    if (!isset($_SESSION['last_activity'])) {
        $_SESSION['last_activity'] = time();
    }
    if (!is_int($_SESSION['last_activity']) || time() - $_SESSION['last_activity'] > 900) {
        $leaseId = $_SESSION['lease_id'] ?? '';
        $revocationPending = false;
        if (is_string($leaseId) && preg_match('/^[A-Za-z0-9_-]{32,128}$/D', $leaseId)) {
            try {
                sql_manager_revoke_lease($config, $leaseId);
            } catch (Throwable $error) {
                $revocationPending = true;
            }
        }
        $_SESSION = [];
        session_regenerate_id(true);
        $_SESSION['last_activity'] = time();
        if ($revocationPending) {
            $_SESSION['lease_id'] = $leaseId;
            $_SESSION['lease_revocation_pending'] = true;
        }
    }
    $_SESSION['last_activity'] = time();
}

/**
 * Read a SignonScript lease without losing the phpMyAdmin request session.
 * phpMyAdmin calls get_login_credentials() from inside its own active PHP
 * session. PHP retains the previous session id after session_write_close(),
 * so the Atlas cookie must be selected explicitly before opening that store.
 */
function sql_manager_read_signon_lease(array $config): array
{
    $sessionPath = sql_manager_private_session_directory($config);
    return sql_manager_read_signon_lease_from_private_directory($config, $sessionPath);
}

/** Internal reader; $sessionPath must come from sql_manager_private_session_directory(). */
function sql_manager_read_signon_lease_from_private_directory(array $config, string $sessionPath): array
{
    $wasActive = session_status() === PHP_SESSION_ACTIVE;
    $previousName = session_name();
    $previousId = session_id();
    $previousCookieParams = session_get_cookie_params();
    $previousIni = [];
    foreach (['session.save_path', 'session.use_strict_mode', 'session.use_only_cookies',
              'session.use_trans_sid', 'session.gc_maxlifetime'] as $key) {
        $previousIni[$key] = ini_get($key);
    }
    $lease = ['username' => '', 'password' => '', 'expires_at' => '', 'lease_id' => ''];
    $expiredLeaseId = '';

    if ($wasActive) {
        session_write_close();
    }
    try {
        foreach (['session.use_strict_mode' => '1', 'session.use_only_cookies' => '1',
                  'session.use_trans_sid' => '0', 'session.gc_maxlifetime' => '900',
                  'session.save_path' => $sessionPath] as $key => $value) {
            if (ini_set($key, $value) === false || ini_get($key) !== $value) {
                throw new RuntimeException('signon_unavailable');
            }
        }
        $cookieId = $_COOKIE['AtlasPmaSignon'] ?? '';
        if (!is_string($cookieId) || !preg_match('/^[A-Za-z0-9,-]{16,256}$/D', $cookieId)) {
            return $lease;
        }

        session_id('');
        session_name('AtlasPmaSignon');
        session_set_cookie_params([
            'lifetime' => 0,
            'path' => $config['cookie_path'],
            'secure' => true,
            'httponly' => true,
            'samesite' => 'Strict',
        ]);
        session_id($cookieId);
        if (!session_start() || session_status() !== PHP_SESSION_ACTIVE) {
            return $lease;
        }

        $lastActivity = $_SESSION['last_activity'] ?? null;
        if (!is_int($lastActivity) || time() - $lastActivity > 900) {
            $candidateLeaseId = $_SESSION['lease_id'] ?? '';
            $validLeaseId = is_string($candidateLeaseId)
                && preg_match('/^[A-Za-z0-9_-]{32,128}$/D', $candidateLeaseId);
            if (is_string($candidateLeaseId)
                && $validLeaseId) {
                $expiredLeaseId = $candidateLeaseId;
            }
            $_SESSION = ['last_activity' => time()];
            if ($validLeaseId) {
                $_SESSION['lease_id'] = $candidateLeaseId;
                $_SESSION['lease_revocation_pending'] = true;
            }
            session_regenerate_id(true);
            return $lease;
        }
        $_SESSION['last_activity'] = time();

        foreach (['pma_user' => 'username', 'pma_password' => 'password',
                  'expires_at' => 'expires_at', 'lease_id' => 'lease_id'] as $key => $target) {
            $value = $_SESSION[$key] ?? '';
            if (!is_string($value)) {
                return ['username' => '', 'password' => '', 'expires_at' => '', 'lease_id' => ''];
            }
            $lease[$target] = $value;
        }
        if ($lease['username'] === '' || $lease['password'] === '') {
            $lease = ['username' => '', 'password' => '', 'expires_at' => '', 'lease_id' => ''];
            return $lease;
        }
        try {
            $expires = new DateTimeImmutable($lease['expires_at']);
        } catch (Throwable $error) {
            return ['username' => '', 'password' => '', 'expires_at' => '', 'lease_id' => ''];
        }
        if ($expires <= new DateTimeImmutable('now', new DateTimeZone('UTC'))) {
            $expiredLeaseId = $lease['lease_id'];
            sql_manager_clear_signon_credentials_keep_lease();
            if (preg_match('/^[A-Za-z0-9_-]{32,128}$/D', $expiredLeaseId)) {
                $_SESSION['lease_revocation_pending'] = true;
            } else {
                unset($_SESSION['lease_id'], $_SESSION['lease_revocation_pending']);
                $expiredLeaseId = '';
            }
            $lease = ['username' => '', 'password' => '', 'expires_at' => '', 'lease_id' => ''];
        }
        return $lease;
    } finally {
        if (session_status() === PHP_SESSION_ACTIVE) {
            session_write_close();
        }
        $iniRestored = true;
        foreach ($previousIni as $key => $value) {
            if (is_string($value)) {
                if (ini_set($key, $value) === false) {
                    $iniRestored = false;
                }
            }
        }
        if ($previousName !== '' && $previousName !== false) {
            session_name($previousName);
        }
        session_set_cookie_params($previousCookieParams);
        session_id($previousId === false ? '' : $previousId);
        if (!$iniRestored || ($wasActive
            && (!session_start() || session_status() !== PHP_SESSION_ACTIVE))) {
            throw new RuntimeException('signon_session_restore_failed');
        }
        if ($expiredLeaseId !== '' && preg_match('/^[A-Za-z0-9_-]{32,128}$/D', $expiredLeaseId)) {
            try {
                sql_manager_revoke_lease($config, $expiredLeaseId);
            } catch (Throwable $error) {
                // Keep only the lease ID in the private session for a synchronous retry.
            }
        }
    }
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

/** Store a validated broker lease in the private Signon session. */
function sql_manager_store_signon_lease(array $result): void
{
    if (session_status() !== PHP_SESSION_ACTIVE) {
        throw new RuntimeException('signon_unavailable');
    }
    session_regenerate_id(true);
    $_SESSION = [
        'pma_user' => $result['username'],
        'pma_password' => $result['password'],
        'lease_id' => $result['lease_id'],
        'expires_at' => $result['expires_at'],
        'resource_database' => $result['database'],
        'last_activity' => time(),
        'csrf' => bin2hex(random_bytes(32)),
        'PMA_single_signon_HMAC_secret' => bin2hex(random_bytes(32)),
    ];
}

function sql_manager_revoke_current_lease(array $config): void
{
    if (!sql_manager_revoke_session_lease($config, 'sql_manager_revoke_lease')) {
        throw new RuntimeException('signon_revoke_pending');
    }
}

/** Revoke this exact browser session's lease; retain only its ID if retry is needed. */
function sql_manager_revoke_session_lease(array $config, callable $revoke): bool
{
    $lease = $_SESSION['lease_id'] ?? '';
    if (!is_string($lease) || $lease === '') {
        unset($_SESSION['pma_user'], $_SESSION['pma_password'], $_SESSION['expires_at'],
            $_SESSION['resource_database'], $_SESSION['PMA_single_signon_HMAC_secret']);
        return true;
    }
    if (!preg_match('/^[A-Za-z0-9_-]{32,128}$/D', $lease)) {
        sql_manager_clear_signon_credentials_keep_lease();
        $_SESSION['lease_revocation_pending'] = true;
        return false;
    }
    try {
        $revoke($config, $lease);
    } catch (Throwable $error) {
        unset($_SESSION['pma_user'], $_SESSION['pma_password'], $_SESSION['expires_at'],
            $_SESSION['resource_database'], $_SESSION['PMA_single_signon_HMAC_secret']);
        $_SESSION['lease_revocation_pending'] = true;
        return false;
    }
    unset($_SESSION['pma_user'], $_SESSION['pma_password'], $_SESSION['lease_id'],
        $_SESSION['expires_at'], $_SESSION['resource_database'], $_SESSION['PMA_single_signon_HMAC_secret'],
        $_SESSION['lease_revocation_pending']);
    return true;
}

function sql_manager_revoke_lease(array $config, string $lease): void
{
    if (!preg_match('/^[A-Za-z0-9_-]{32,128}$/D', $lease)) {
        throw new RuntimeException('signon_unavailable');
    }
    $result = sql_manager_broker_post($config, '/v1/leases/revoke', ['lease_id' => $lease]);
    if (($result['status'] ?? null) !== 'revoked') {
        throw new RuntimeException('signon_revoke_pending');
    }
}

function sql_manager_clear_signon_credentials_keep_lease(): void
{
    unset($_SESSION['pma_user'], $_SESSION['pma_password'], $_SESSION['expires_at'],
        $_SESSION['resource_database'], $_SESSION['PMA_single_signon_HMAC_secret']);
}

/** Clear only the current Atlas Signon session and its scoped cookie. */
function sql_manager_destroy_signon_session(array $config): void
{
    if (session_status() !== PHP_SESSION_ACTIVE || session_name() !== 'AtlasPmaSignon') {
        throw new RuntimeException('signon_unavailable');
    }
    $_SESSION = [];
    if (!session_destroy()) {
        throw new RuntimeException('signon_unavailable');
    }
    setcookie('AtlasPmaSignon', '', [
        'expires' => time() - 3600,
        'path' => $config['cookie_path'],
        'secure' => true,
        'httponly' => true,
        'samesite' => 'Strict',
    ]);
    session_id('');
}
