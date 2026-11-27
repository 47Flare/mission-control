<?php
declare(strict_types=1);
require_once __DIR__ . '/broker_client.php';

header('Cache-Control: no-store, private, max-age=0');
header('Pragma: no-cache');
header('Referrer-Policy: no-referrer');
header('X-Content-Type-Options: nosniff');

function fail_safely(): never
{
    http_response_code(503);
    header('Content-Type: text/plain; charset=utf-8');
    echo 'A sessão phpMyAdmin não está disponível. Volte ao SQL Manager e tente novamente.';
    exit;
}

try {
    $config = sql_manager_signon_config();
    sql_manager_signon_start_session($config);
    if (($_SESSION['lease_revocation_pending'] ?? false) === true) {
        fail_safely();
    }
    $receipt = sql_manager_atlas_receipt();
    if (!in_array($_SERVER['REQUEST_METHOD'] ?? '', ['GET', 'POST'], true)) {
        http_response_code(405);
        header('Allow: GET, POST');
        exit;
    }
    if ($_SERVER['REQUEST_METHOD'] === 'POST') {
        $token = $_POST['csrf'] ?? '';
        $username = $_POST['source_username'] ?? '';
        if (!is_string($token) || !isset($_SESSION['csrf'])
            || !hash_equals($_SESSION['csrf'], $token)
            || !is_string($username) || !in_array($username, $_SESSION['principals'] ?? [], true)) {
            http_response_code(400);
            exit('Pedido inválido. Volte ao SQL Manager.');
        }
        // Re-authentication in the same browser session must retire only its
        // prior lease before a replacement can be issued.
        sql_manager_revoke_current_lease($config);
        $result = sql_manager_broker_post($config, '/v1/credentials', [
            'receipt' => $receipt,
            'source_username' => $username,
        ]);
        foreach (['lease_id', 'username', 'password', 'host', 'port', 'database', 'server_id', 'expires_at'] as $key) {
            if (!array_key_exists($key, $result)) {
                fail_safely();
            }
        }
        if (!is_string($result['lease_id']) || !preg_match('/^[A-Za-z0-9_-]{32,128}$/D', $result['lease_id'])
            || $result['server_id'] !== $config['server_id'] || $result['host'] !== $config['sql_host']
            || $result['port'] !== $config['sql_port'] || !is_string($result['password'])
            || !is_string($result['username']) || !preg_match('/^[A-Za-z][A-Za-z0-9_]{0,47}$/D', $result['username'])
            || !is_string($result['database']) || !preg_match('/^[A-Za-z][A-Za-z0-9_]{0,47}$/D', $result['database'])
            || !is_string($result['expires_at'])) {
            if (is_string($result['lease_id']) && preg_match('/^[A-Za-z0-9_-]{32,128}$/D', $result['lease_id'])) {
                sql_manager_broker_post($config, '/v1/leases/revoke', ['lease_id' => $result['lease_id']]);
            }
            fail_safely();
        }
        sql_manager_store_signon_lease($result);
        session_write_close();
        header('Location: ' . $config['pma_url'] . '?db=' . rawurlencode($result['database']), true, 303);
        exit;
    }
    $listed = sql_manager_broker_post($config, '/v1/principals', ['receipt' => $receipt]);
    $adminScoped = ($listed['admin_scoped'] ?? false) === true;
    if (!is_array($listed['principals'] ?? null)
        || (isset($listed['admin_scoped']) && !is_bool($listed['admin_scoped']))) {
        fail_safely();
    }
    $_SESSION['principals'] = [];
    foreach ($listed['principals'] as $row) {
        $validPrincipal = is_array($row) && is_string($row['username'] ?? null)
            && preg_match('/^[A-Za-z][A-Za-z0-9_]{0,47}$/D', $row['username']);
        if ($adminScoped && (!$validPrincipal || $row['username'] !== 'atlas_admin_scoped')) {
            fail_safely();
        }
        if (!$adminScoped && $validPrincipal) {
            $_SESSION['principals'][] = $row['username'];
        }
    }
    if ($adminScoped) {
        if (count($listed['principals']) !== 1) {
            fail_safely();
        }
        $_SESSION['principals'] = ['atlas_admin_scoped'];
    }
    $_SESSION['csrf'] = bin2hex(random_bytes(32));
    $csrf = $_SESSION['csrf'];
    $principals = $_SESSION['principals'];
    session_write_close();
    header('Content-Type: text/html; charset=utf-8');
    echo '<!doctype html><html lang="pt-PT"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">';
    echo '<title>Abrir base de dados</title><main><h1>Abrir no phpMyAdmin</h1>';
    if ($principals === []) {
        echo '<p>Não existe um utilizador SQL com privilégios para esta base.</p>';
    } elseif ($adminScoped) {
        echo '<p>A sessão Atlas está autorizada. O acesso SQL temporário ficará limitado a esta base e à operação aprovada.</p>';
        echo '<form method="post"><input type="hidden" name="csrf" value="' . htmlspecialchars($csrf, ENT_QUOTES, 'UTF-8') . '">';
        echo '<input type="hidden" name="source_username" value="atlas_admin_scoped">';
        echo '<button type="submit">Continuar com acesso administrativo limitado</button></form>';
    } else {
        echo '<p>Escolha a identidade SQL autorizada. A password temporária é emitida no servidor e não é apresentada.</p>';
        echo '<form method="post"><input type="hidden" name="csrf" value="' . htmlspecialchars($csrf, ENT_QUOTES, 'UTF-8') . '">';
        echo '<label for="source_username">Utilizador SQL</label><select required id="source_username" name="source_username">';
        foreach ($principals as $principal) {
            echo '<option value="' . htmlspecialchars($principal, ENT_QUOTES, 'UTF-8') . '">'
                . htmlspecialchars($principal, ENT_QUOTES, 'UTF-8') . '</option>';
        }
        echo '</select><button type="submit">Continuar</button></form>';
    }
    echo '<p><a href="' . htmlspecialchars($config['atlas_url'], ENT_QUOTES, 'UTF-8') . '">Voltar ao Atlas</a></p></main></html>';
} catch (Throwable $error) {
    fail_safely();
}
