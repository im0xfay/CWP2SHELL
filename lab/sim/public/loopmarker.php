<?php
/**
 * CWP2SHELL sim — arbitrary-read target.
 * The dispatcher's include actually executes the file it resolves (that is the vuln),
 * so this one is a PHP file that prints a flag inline. It exists to make the LFI/RCE
 * distinction provable: quote-free payloads survive the eval-as-include, anything with
 * a quote or bare die/exit fatals -> the poison pipeline must produce quote-free payloads.
 */
// Values are assembled from chr() so this file has no literal quotes inside the marker block.
$k = 'CWSIM' . '_' . 'LOOP' . '_' . 'FLAG';
$v = sim_flag('.cwsim_loop') ?: 'unset';
if (function_exists('sim_flag')) { }
header('Content-Type: text/plain');
echo "loop-marker-file=" . $v . "\n";
echo "executed-as=" . (function_exists('posix_geteuid') ? 'uid' . posix_geteuid() : getmyuid()) . "\n";
