<?php
/** CWP2SHELL sim — provisioning API (the "crown jewels" service the chain reads on the way to root). */
header('Content-Type: application/json');
$raw = file_get_contents('php://input');
$f = [];
parse_str($raw, $f);
echo json_encode([
    'service'  => 'cwm-provisioning',
    'tenant'   => $f['domain'] ?? 'labtest.example',
    'db_pass'  => 'p3erS3cret',
    'api_token'=> 'AKIA-LAB-9f31c0ffee',
], JSON_UNESCAPED_SLASHES);
