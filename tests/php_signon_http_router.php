<?php
declare(strict_types=1);

require_once dirname(__DIR__) . '/flare_sql_manager/php/signon_script.php';

$sessionPath = getenv('SQL_MANAGER_PMA_TEST_SESSION_PATH');
$atlasSessionPath = getenv('SQL_MANAGER_PMA_TEST_ATLAS_SESSION_PATH');
if (!is_string($sessionPath) || $sessionPath === '' || !is_dir($sessionPath)
    || !is_string($atlasSessionPath) || $atlasSessionPath === '' || !is_dir($atlasSessionPath)) {
    http_response_code(500);
    exit;
}
ini_set('session.use_strict_mode', '1');
ini_set('session.use_only_cookies', '1');
ini_set('session.use_trans_sid', '0');
ini_set('session.save_path', $sessionPath);
ini_set('session.gc_maxlifetime', '900');

function start_test_session(string $name): void
{
    session_id('');
    session_name($name);
    session_set_cookie_params([
        'lifetime' => 0,
        'path' => '/',
        'secure' => false,
        'httponly' => true,
        'samesite' => 'Strict',
    ]);
    session_start();
}

$path = parse_url($_SERVER['REQUEST_URI'] ?? '/', PHP_URL_PATH);
if ($path === '/prepare' || $path === '/prepare-expired' || $path === '/prepare-idle-expired') {
    start_test_session('phpMyAdmin');
    $_SESSION['sentinel'] = 'pma-session-preserved';
    session_write_close();

    ini_set('session.save_path', $atlasSessionPath);
    start_test_session('AtlasPmaSignon');
    $_SESSION['pma_user'] = 'synthetic_signon_user';
    $_SESSION['pma_password'] = 'synthetic_signon_password_not_for_output';
    $_SESSION['lease_id'] = str_repeat('a', 43);
    $_SESSION['last_activity'] = $path === '/prepare-idle-expired' ? time() - 901 : time();
    $_SESSION['expires_at'] = $path === '/prepare-expired'
        ? '2000-01-01T00:00:00+00:00'
        : gmdate('Y-m-d\TH:i:s\+00:00', time() + 300);
    session_write_close();
    http_response_code(204);
    exit;
}

if ($path === '/phpmyadmin-auth') {
    $pmaCookie = $_COOKIE['phpMyAdmin'] ?? '';
    if (!is_string($pmaCookie) || $pmaCookie === '') {
        http_response_code(400);
        exit;
    }
    session_id('');
    session_name('phpMyAdmin');
    session_set_cookie_params([
        'lifetime' => 0,
        'path' => '/',
        'secure' => false,
        'httponly' => true,
        'samesite' => 'Strict',
    ]);
    session_id($pmaCookie);
    session_start();
    $_SESSION['sentinel'] = 'pma-session-preserved';
    $pmaIdBefore = session_id();
    $atlasCookieId = $_COOKIE['AtlasPmaSignon'] ?? '';
    $atlasFileExists = is_string($atlasCookieId)
        && is_file($atlasSessionPath . DIRECTORY_SEPARATOR . 'sess_' . $atlasCookieId);

    $lease = sql_manager_read_signon_lease_from_private_directory([
        'session_path' => $atlasSessionPath,
        'cookie_path' => '/',
    ], $atlasSessionPath);
    $credentials = [$lease['username'], $lease['password']];
    $restored = session_status() === PHP_SESSION_ACTIVE
        && session_name() === 'phpMyAdmin'
        && session_id() === $pmaIdBefore
        && ini_get('session.save_path') === $sessionPath
        && ($_SESSION['sentinel'] ?? '') === 'pma-session-preserved';
    $credentialMatch = $credentials[0] === 'synthetic_signon_user'
        && $credentials[1] === 'synthetic_signon_password_not_for_output';
    session_write_close();

    header('Content-Type: application/json; charset=utf-8');
    header('Cache-Control: no-store');
    echo json_encode([
        'pma_session_restored' => $restored,
        'credentials_match' => $credentialMatch,
        'credentials_empty' => $credentials === ['', ''],
        'atlas_session_file_exists' => $atlasFileExists,
    ], JSON_THROW_ON_ERROR);
    exit;
}

if ($path === '/post-login') {
    ini_set('session.save_path', $atlasSessionPath);
    session_id('');
    session_name('AtlasPmaSignon');
    session_set_cookie_params([
        'lifetime' => 0,
        'path' => '/',
        'secure' => false,
        'httponly' => true,
        'samesite' => 'Strict',
    ]);
    session_start();
    // This is the same lease-to-session operation used by the real POST handler.
    sql_manager_store_signon_lease([
        'username' => 'synthetic_signon_user',
        'password' => 'synthetic_signon_password_not_for_output',
        'lease_id' => str_repeat('b', 43),
        'expires_at' => gmdate('Y-m-d\\TH:i:s\\+00:00', time() + 300),
        'database' => 'synthetic_database',
    ]);
    $lastActivity = $_SESSION['last_activity'] ?? null;
    session_write_close();
    header('Content-Type: application/json; charset=utf-8');
    echo json_encode(['last_activity_is_recent' => is_int($lastActivity)
        && abs(time() - $lastActivity) <= 2], JSON_THROW_ON_ERROR);
    exit;
}

http_response_code(404);
