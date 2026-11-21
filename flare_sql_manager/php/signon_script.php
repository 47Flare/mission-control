<?php
declare(strict_types=1);
require_once __DIR__ . '/broker_client.php';

/* phpMyAdmin 5.2.3 SignonScript contract: return username and password only. */
function sql_manager_signon_credentials(array $config): array
{
    try {
        $lease = sql_manager_read_signon_lease($config);
        if ($lease['username'] === '' || $lease['password'] === '') {
            return ['', ''];
        }
        return [$lease['username'], $lease['password']];
    } catch (Throwable $error) {
        return ['', ''];
    }
}

function get_login_credentials($user): array
{
    try {
        return sql_manager_signon_credentials(sql_manager_signon_config());
    } catch (Throwable $error) {
        return ['', ''];
    }
}
