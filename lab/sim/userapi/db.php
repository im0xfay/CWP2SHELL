<?php
/** CWP2SHELL sim — user API: oauth tables + a "crown jewels" row to exfil. */
function sim_db(): PDO {
    $f = '/tmp/cwsim.sqlite';
    $fresh = !file_exists($f);
    $db = new PDO('sqlite:' . $f);
    $db->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_SILENT);
    $db->setAttribute(PDO::ATTR_DEFAULT_FETCH_MODE, PDO::FETCH_ASSOC);
    if ($fresh) {
        $db->exec("CREATE TABLE oauth_clients (client_id TEXT, client_secret TEXT, scope TEXT)");
        $db->exec("CREATE TABLE oauth_authorization_codes (authorization_code TEXT, client_id TEXT, scope TEXT, c TEXT, expires TEXT)");
        $db->exec("INSERT INTO oauth_clients VALUES ('labtest','cl13nt-s3cret','admin')");
        $db->exec("INSERT INTO oauth_authorization_codes VALUES ('real-code','labtest','admin','','2020-01-01 00:00:00')");
    }
    return $db;
}
