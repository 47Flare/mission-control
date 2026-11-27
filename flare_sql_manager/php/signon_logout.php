<?php
declare(strict_types=1);
require_once __DIR__ . '/broker_client.php';

header('Cache-Control: no-store, private, max-age=0');
header('Pragma: no-cache');
header('Referrer-Policy: no-referrer');
header('X-Content-Type-Options: nosniff');

function fail_logout_safely(): never
{
    http_response_code(503);
    header('Content-Type: text/plain; charset=utf-8');
    echo 'Não foi possível terminar a sessão SQL. Tente novamente.';
    exit;
}

try {
    if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'GET') {
        http_response_code(405);
        header('Allow: GET');
        exit;
    }
    $config = sql_manager_signon_config();
    sql_manager_signon_start_session($config);

    // The Gateway protects this endpoint. The broker revokes only the lease
    // referenced by this browser's private Signon session.
    if (!sql_manager_revoke_session_lease($config, 'sql_manager_revoke_lease')) {
        session_write_close();
        fail_logout_safely();
    }

    sql_manager_destroy_signon_session($config);
    header('Location: ' . $config['atlas_url'], true, 303);
    exit;
} catch (Throwable $error) {
    fail_logout_safely();
}
