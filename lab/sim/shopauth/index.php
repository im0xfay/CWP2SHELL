<?php
/**
 * CWP2SHELL sim — shopauth dispatcher (the "site next door").
 * Demonstrates symptom 1 from the docs: CWP uses the SAME session cookie name and
 * session scope across two domains hosted on one server, so a login on one vhost
 * authenticates against the other.
 * CWSIM_SITEAUTH=1 -> a session marker from this vhost is honoured by the user panel.
 */
define('SIM_CWSIM', true);
require __DIR__ . '/../site/lib.php';
if (session_status() === PHP_SESSION_NONE) { session_start(); }

if (isset($_POST['user'], $_POST['password'])) {
    if ($_POST['user'] === 'guest' && $_POST['password'] === 'guest') {
        $_SESSION['cwsim_user'] = 'guest';
        $_SESSION['cwsim_site'] = 'shopauth';
        setcookie('cwp_sim_session', 'valid-tenant-session', 0, '/');
    }
}
$marker = (getenv('CWSIM_SITEAUTH') === '1') ? 'honoured-by-user-panel' : 'isolated';
header('Content-Type: text/html');
echo "<html><body><h3>Shop Auth (vhost #2)</h3><p>session_marker=" . htmlspecialchars($marker)
   . "</p><pre>session: " . htmlspecialchars(print_r($_SESSION, true)) . "</pre></body></html>";
