<?php
/**
 * CWP2SHELL sim — HTTP reflector (peer service on the docker network).
 * CWP's own docs describe a reflector that rebuilds the original HTTP message on /v1/request/
 * and forwards it to a loopback-bound custom/non-web service. This is that shape:
 * an SSRF hop usable from a foothold, not from outside.
 */
header('Content-Type: application/json');
$raw  = file_get_contents('php://input');
$f    = [];
parse_str($raw, $f);
$host = $f['host'] ?? '127.0.0.1';
$port = (int)($f['port'] ?? 2302);
$path = $f['path'] ?? '/v1/generaluser/';
$body = $f['body'] ?? '';

$fp = @fsockopen($host, $port, $errno, $errstr, 3);
if (!$fp) {
    echo json_encode(['reflector' => false, 'error' => "fsockopen {$host}:{$port} failed ({$errno} {$errstr})"]);
    exit;
}
$req = "POST {$path} HTTP/1.0\r\nHost: {$host}:{$port}\r\nContent-Type: application/x-www-form-urlencoded\r\n"
     . "Content-Length: " . strlen($body) . "\r\nConnection: close\r\n\r\n" . $body;
fwrite($fp, $req);
$resp = stream_get_contents($fp);
fclose($fp);
echo json_encode(['reflector' => true, 'request' => $req, 'response' => $resp], JSON_UNESCAPED_SLASHES);
