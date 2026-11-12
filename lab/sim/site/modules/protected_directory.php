<?php
/**
 * CWP2SHELL sim — protected_directory module.
 * CVE-2026-77876: acc=deletedp -> shell_exec("sed -i '...' " . $_POST['file'] . '.htaccess')
 */
$acc = (string)($_REQUEST['acc'] ?? '');

if ($acc === 'deletedp') {
    $file = (string)($_POST['file'] ?? '');
    $out  = @shell_exec("sed -i '/deny/d' " . $file . '.htaccess' . ' 2>&1');
    header('Content-Type: text/plain');
    echo "sed executed\n" . ($out ?? '');
    return;
}

header('Content-Type: text/html');
echo "<h3>Protected Directory</h3><p>acc actions: deletedp</p>";
