<?php
/**
 * CWP2SHELL sim — phpini_editor module.
 * CVE-2026-73697: acc=update arbitrary file write; acc=addlabelphpiniadv shell_exec.
 * Modules carry no auth of their own (they trust the dispatcher's gate).
 */
$acc = (string)($_REQUEST['acc'] ?? '');

if ($acc === 'update') {
    // CVE-2026-73697: destination + content straight from POST, addslashes() only.
    $file   = (string)($_POST['file'] ?? '');
    $titles = (array)($_POST['title'] ?? []);
    $values = (array)($_POST['value'] ?? []);
    $cont   = '';
    for ($i = 0; $i < count($titles); $i++) {
        $cont .= addslashes(str_replace('__', '.', (string)$titles[$i])) . '=' . addslashes((string)($values[$i] ?? '')) . "\r\n";
    }
    if ($file !== '') {
        $ok = @file_put_contents($file, $cont);
        header('Content-Type: text/plain');
        echo 'written=' . ($ok !== false ? $ok : 0) . ' to=' . $file . "\n";
    }
    return;
}

if ($acc === 'addlabelphpiniadv') {
    // CVE-2026-73697 second sink: unquoted rm -f on a raw POST field.
    $hfilename = trim((string)($_POST['hfilename'] ?? ''));
    $out = @shell_exec('rm -f ' . $hfilename . ' 2>&1');
    header('Content-Type: text/plain');
    echo "rm executed\n" . ($out ?? '');
    return;
}

header('Content-Type: text/html');
echo "<h3>PHP.ini Editor</h3><p>acc actions: update, addlabelphpiniadv</p>";
