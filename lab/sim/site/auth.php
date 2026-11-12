<?php
/** CWP2SHELL sim — authentication gate (simulates CWPAuth::isAuthenticated()). */
if (session_status() === PHP_SESSION_NONE) { session_start(); }

class CWPAuth {
    public static function isAuthenticated(): bool { return sim_authenticated(); }
}

function sim_login_page(): void {
    header('Content-Type: text/html');
    echo "<html><head><title>CWP Login</title></head><body><h3>Login</h3>"
       . "<form method=post><input name=user><input name=password type=password>"
       . "<button>Sign in</button></form></body></html>";
}
