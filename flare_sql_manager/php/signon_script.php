<?php
declare(strict_types=1);
require_once __DIR__ . '/broker_client.php';

/* phpMyAdmin 5.2.3 SignonScript contract: return username and password only. */
function get_login_credentials($user): array
{
    try {
        $config = sql_manager_signon_config();
        sql_manager_signon_start_session($config);
        $expiry = $_SESSION['expires_at'] ?? '';
        $username = $_SESSION['pma_user'] ?? '';
        $password = $_SESSION['pma_password'] ?? '';
        if (!is_string($expiry) || !is_string($username) || !is_string($password)
            || $username === '' || $password === '') {
            return ['', ''];
        }
        $expires = new DateTimeImmutable($expiry);
        if ($expires <= new DateTimeImmutable('now', new DateTimeZone('UTC'))) {
            sql_manager_revoke_current_lease($config);
            return ['', ''];
        }
        return [$username, $password];
    } catch (Throwable $error) {
        return ['', ''];
    } finally {
        if (session_status() === PHP_SESSION_ACTIVE) {
            session_write_close();
        }
    }
}
