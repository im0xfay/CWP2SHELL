<?php
/**
 * CWP2SHELL sim — tenant user panel dispatcher (VULNERABLE shape = CWP user panel < 1.16).
 * Faithful to the CVE-2026-73695 / 73696 / 73697 / 77876 root cause:
 *   $module = $_REQUEST['module']  ->  include modules/<module>.php   (anti-XSS filter only)
 * and, in unhardened mode, a 403 "redirect" that does not stop execution.
 * This file is NOT CWP code. It is a shape replica for PoC development.
 */
if (isset($_GET['dbg'])) { error_log('DBG-ENTER'); }
define('SIM_CWSIM', true);
require __DIR__ . '/lib.php';
require __DIR__ . '/auth.php';       // simulates CWPAuth::isAuthenticated()
require __DIR__ . '/dispatch.php';   // simulates the include-by-module-name
