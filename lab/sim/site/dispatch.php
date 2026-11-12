<?php
/**
 * CWP2SHELL sim — dispatcher: reproduces CVE-2026-73696 (no exit() after the redirect)
 * + CVE-2026-73695 (raw module name concatenated into the include path).
 * Anti-XSS filter is applied (like _cwp_sanitize), which leaves ../ untouched.
 */

function sim_module_name(): string {
    // The real panel reads $_REQUEST; the sim keeps that so the injector can
    // show why the parameter stack (variables_order) changes which value wins.
    $raw = $_REQUEST['module'] ?? '';
    return sim_antixss((string)$raw);          // strips <script>, event handlers; keeps ../ / .
}

function sim_dispatch(): void {
    $hardened = getenv('CWSIM_HARDENED') === '1';
    $module   = sim_module_name();

    if (!sim_authenticated()) {
        header('Location: /login/?intended=' . base64_encode(http_build_query($_GET)));
        // VULNERABLE: no exit() here (CVE-2026-73696) -> falls through to the include.
        if ($hardened) {
            exit;                              // fixed build shape
        }
    }

    $base = '/var/www/html/cwsim/site/modules/';
    if ($hardened) {
        // 1.16 fix shape: basename + allow-list + realpath containment
        $module = basename($module);
        $module = preg_replace('/[^a-zA-Z0-9_-]/', '', $module);
        $path   = realpath($base . $module . '.php');
        if ($path === false || strpos($path, realpath($base)) !== 0) {
            return;
        }
    } else {
        $path = $base . $module . '.php';      // VULNERABLE: raw concatenation (CVE-2026-73695)
    }

    include_once $path;                        // attacker-chosen file runs as the tenant
}
sim_dispatch();
