# CWP2SHELL — Self-attack (10 ways this PoC fails in the wild)

Run after the lab went green. Each row: is it load-bearing? fixed?

| # | Wild failure | Load-bearing? | Status |
|---|---|---|---|
| 1 | **Account name unknown.** Everything depends on `/labtest/`. | YES — it is the chain's only precondition | Handled: `--account`, `--enumerate-accounts` (302-vs-404 oracle), `--accounts-file`. Residual: no zero-input account dump (advisory says there is none either). |
| 2 | **Build >= 1.12** (exit() added, session gate on include). Detect returns SAFE; exploit aborts. | YES | Handled: detect reports SAFE with reason; **no authenticated mode yet** — a real 1.12–1.16 box needs a session to reach the same modules. **GAP.** |
| 3 | **curl/wget absent or `shell_exec` disabled** on the hosting account. Relay silently fails. | YES | Handled: three relay transports (phpini sink, pdir sink, planted webshell). Residual: if PHP `shell_exec` is disabled *and* no webshell can execute, stage 2 dies — untested (no such lab variant). |
| 4 | **`open_basedir`** blocks writes outside the account home. | YES | Partial: `plant_webshell` has a `/tmp` candidate and a webroot candidate, but no *discovery* of the account's real `public_html`. **GAP.** |
| 5 | **WAF** filtering `..` or the `module` param. | YES at scale (CWP is a hosting appliance behind proxies) | Partial: 8 encodings in the ladder; not lab-tested (no WAF variant built). **GAP.** |
| 6 | **Relayed curl has no timeout** -> PHP worker blocks -> caller hangs. | YES (bit me during development: a 300s hang) | Fixed: every relay carries `-m 12`. Failure-mode #19. |
| 7 | **`include_once`/opcache caching** — re-reading the same stage path returns empty. | YES | Fixed: every read stages to a **unique** filename. Failure-mode #17. |
| 8 | **Module value must not carry `.php`** (the dispatcher appends it). | YES | Fixed in `read_via_traversal`. Failure-mode #18. |
| 9a | **Quote-bearing webshell corrupted by `addslashes()`** | YES | Fixed: quote-free `array_values($_GET)` shell. Also fixes the PHP-8 `$_GET[cmd]` undefined-constant 500. |
| 9 | **2302 not reachable** (no loopback listener, or account's PHP cannot open sockets). | YES — root stage dies | Handled: three root edges, each independently verified; detect probes `/v1/generaluser/` first and reports reachability honestly. Residual: no SSRF-pivot variant if the foothold cannot open sockets. |
| 10 | **Indicators**: every stage drops files in `/tmp` and writes `/etc/shadow` copies. Noisy on a real IR-monitored host. | Depends on goal | Handled: `--i-know-what-im-doing` gates the most invasive actions; markers are small and named. **Not** stealth-optimized: cleanup of planted files/shells is not implemented. **GAP.** |

## Additional real-world gaps (not in the top 10, still open)
- **No reverse shell.** The advisory's tool caught a root reverse shell; this PoC reaches root by proof-of-concept command execution (marker + `/etc/shadow` read). A `--lhost/--lport` reverse-shell payload is parsed but not wired. **GAP.**
- **No 77881 extractor.** Blind SQLi is documented but no per-bit extractor is implemented. Outcome duplicates the forged-gate DB read. Low priority.
- **No authenticated mode.** For builds 1.12–1.16, all module sinks are still live *for a logged-in hosting account*; this tool has no `--user/--pass`. **GAP (highest value next).**
- **No version fingerprint.** The tool infers patch level behaviourally per CVE but never reports a build number. CWP does not expose one on 2083 (the advisory implies per-route inference is the only way), so this may be inherent.
- **HTTPS/SNI quirks.** Apache vhosts answer on many names; the tool uses the literal host. Untested against a vhost that requires a specific `Host:`.
- **Clipboard of target list.** `targets.txt` falls back only in the current working directory.
