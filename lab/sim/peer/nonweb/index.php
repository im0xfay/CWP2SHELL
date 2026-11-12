<?php
/**
 * CWP2SHELL sim — a peer service that is NOT a web app (like CWP's own non-web services).
 * In the docs this is the "non-web service" a peer compromise/unbound socket reaches.
 * Detection probe only.
 */
header('Content-Type: text/plain');
echo "cwsim-nonweb-service ok\n";
