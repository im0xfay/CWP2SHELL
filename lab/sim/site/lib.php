<?php
/** CWP2SHELL sim — shared helpers (anti-XSS filter, session marker, tenant identity). */

function sim_antixss(string $v): string {
    $v = preg_replace('#<script\b[^>]*>.*?</script>#is', '', $v);
    $v = preg_replace('#\son\w+\s*=\s*("[^"]*"|\'[^\']*\'|[^\s>]+)#i', '', $v);
    return $v;
}

function sim_tenant(): string { return 'labtest'; }

function sim_authenticated(): bool {
    if (!empty($_SESSION['cwsim_user'])) { return true; }
    return !empty($_COOKIE['cwp_sim_session']) && $_COOKIE['cwp_sim_session'] === 'valid-tenant-session';
}

function sim_flag(string $name): string {
    foreach ([getenv('CWSIM_FLAG_DIR') ?: '/tmp', '/tmp', '/var/www/html/cwsim/peer'] as $dir) {
        $f = rtrim($dir, '/') . '/' . $name;
        if (is_readable($f)) { return trim((string)@file_get_contents($f)); }
    }
    return '';
}
