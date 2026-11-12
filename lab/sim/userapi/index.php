<?php
/**
 * CWP2SHELL sim — user API on 127.0.0.1:2302-equivalent.
 * Runs as root in the real product; here the socket peer is uid 0 inside this
 * container (the image runs as root) so "root-owned" is preserved.
 *
 * CVE-2026-77877 tokenless routes, 77878 restoredatabase shell, 77879 access_token SQLi,
 * 77880 /newpass shell, 77881 dashboard SQLi, 104080 valid_token shell.
 */
require __DIR__ . '/db.php';
$db = sim_db();

const SIM_ACCOUNT = 'labtest';
$api_key = null;   // set by entrypoint from the CWSIM_DB_PASSWORD env
$api_key = getenv('CWSIM_DB_PASSWORD') ?: 'labpass123';

function sim_user_exists(string $u): bool {
    return @shell_exec("grep -c '" . $u . ":' /etc/passwd 2>/dev/null") === "1\n" || false;
}

$raw    = file_get_contents('php://input');
$form   = [];
parse_str($raw, $form);
$route  = parse_url($_SERVER['REQUEST_URI'] ?? '/', PHP_URL_PATH);
$method = $_SERVER['REQUEST_METHOD'] ?? 'GET';
$token  = $form['access_token'] ?? ($_SERVER['HTTP_AUTHORIZATION'] ?? '');
unset($form['access_token']);

/** CVE-2026-77879: the gate itself is a raw query (UNION-forgeable). */
function access_token(string $token, string $user): bool {
    global $db;
    if ($token === '') { return false; }
    $q   = "SELECT * FROM oauth_authorization_codes WHERE authorization_code='" . $token . "' AND client_id='" . $user . "'";
    $row = $db->query($q)->fetch(PDO::FETCH_ASSOC);
    if (!$row) { return false; }
    return strtotime((string)($row['expires'] ?? '1970-01-01')) > time();
}

/** CVE-2026-104080: same raw $user also reaches a root grep shell. */
function valid_token_route(string $user): array {
    $out = @shell_exec("grep -c '" . $user . ":' /etc/passwd 2>&1");
    return ['valid' => trim((string)$out) !== '0', 'raw' => (string)$out];
}

/** CVE-2026-77881: unparameterized lookup on oauth_clients. */
function dashboard_route(string $user): array {
    global $db;
    $q   = "SELECT * FROM oauth_clients WHERE client_id='" . $user . "'";
    $row = $db->query($q)->fetch(PDO::FETCH_ASSOC);
    return ['dashboard' => $row ?: null];
}

/** CVE-2026-77878: raw $file spliced into a root shell. */
function restore_database(string $file): array {
    if ($file === '') { return ['error' => 'file required']; }
    $out = @shell_exec('mysql --user=root --password=' . escapeshellarg(getenv('CWSIM_DB_PASSWORD') ?: 'labpass123')
                     . ' --host=127.0.0.1 --defaults-extra-file=/dev/null yourdb < ' . $file . ' 2>&1');
    return ['restored' => true, 'output' => (string)$out];
}

/** CVE-2026-77880: raw $user into `passwd`. */
function rotate_password(string $user, string $pass): array {
    $out = @shell_exec("( echo " . escapeshellarg($pass) . "; echo " . escapeshellarg($pass) . " ) | /usr/bin/passwd " . $user . ' 2>&1');
    return ['password_updated' => (string)$out !== '', 'output' => (string)$out];
}

header('Content-Type: application/json');
$result = ['ok' => false];

switch ($route) {
    case '/v1/valid_token/':
    case '/v1/valid_user/':
        $result = valid_token_route((string)($form['user'] ?? ''));       // no token (77877 + 104080)
        break;

    case '/v1/user_panel_dashboard/':
        $result = dashboard_route((string)($form['user'] ?? ''));         // no token (77877 + 77881)
        break;

    case '/v1/restoredatabase/':
        if (getenv('CWSIM_API_HARDENED') === '1' && !access_token($token, 'labtest')) {
            http_response_code(403);
            $result = ['error' => 'Token Invalid'];
            break;
        }
        $result = restore_database((string)($form['file'] ?? ''));        // no token in <1.29 (77878)
        break;

    case '/v1/newpass/':
        if (!access_token($token, (string)($form['user'] ?? ''))) {        // 77879 gate
            http_response_code(403);
            $result = ['error' => 'Token Invalid'];
            break;
        }
        $result = rotate_password((string)$form['user'], (string)($form['pass'] ?? 'x'));  // 77880
        break;

    case '/v1/generaluser/':
    case '/v1/last_access/':
        $result = ['user' => $form['user'] ?? null, 'note' => 'tokenless legal route (CWP v1)'];
        break;

    default:
        $result = ['routes' => ['/v1/valid_token/','/v1/valid_user/','/v1/user_panel_dashboard/','/v1/restoredatabase/','/v1/newpass/','/v1/generaluser/','/v1/last_access/']];
}
echo json_encode($result, JSON_UNESCAPED_SLASHES);
