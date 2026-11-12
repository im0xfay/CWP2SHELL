# CWP2SHELL — knowledge notes (10 CVE, Control Web Panel < 1.29)

## The pattern worth remembering

An **Execution-After-Redirect** (`header('Location: …')` with no `exit()`) is a full
authentication bypass for anything that runs *after* the redirect in the same script.
The redirect is a *response header*, not control flow. Search pattern:

```bash
grep -rn "header(.*Location" --include=*.php | while read l; do
  f=${l%%:*}; n=${l#*:}; n=${n%%:*}
  sed -n "$((n)),$((n+6))p" "$f" | grep -q "exit\|die" || echo "EAR? $f:$n"
done
```

Then look at what the file scope does next — a bare `include`/`require` with a
request-derived path is the follow-on bug (here CWE-98).

## The compounding design fault

Sinks inside modules/controllers that trust the dispatcher's auth check. Once the
dispatcher's gate falls, **every sink it guards falls at once** — one bug becomes N.
CWE-306 (missing auth on an internal API) has the same shape at the service layer: the
socket binding (loopback) is treated as if it were authentication.

**Lesson:** when auditing a control panel (or any multi-privilege product), draw the
privilege boundary first (port → pool → uid), then ask per boundary: *who enforces this?*
Loopback is not a boundary if the attacker already has local execution.

## Verification patterns that mattered

1. **Oracle-first reconnaissance.** `302`-on-exists vs `404`-on-missing is a free account
   dump. Always test whether the app distinguishes existence from absence.
2. **Marker-file evidence over response codes.** A `302` says nothing; a file you read back
   containing `uid=0(root)` is proof. Never mark `VULN` from a status code.
3. **Stage uniques for read-back.** Opcode caches (`opcache`, `include_once`) fingerprint the
   path, not the content. If reads must be repeatable, write to a **fresh filename each time**.
4. **Extension-appending includes.** `include $base . $mod . '.php'` → the module value must
   never carry `.php`. An LFI read of `x.php` silently resolves to `x.php.php`.
5. **Every relayed HTTP call needs a timeout.** A relayed `curl` without `-m` blocks the PHP
   worker until `max_execution_time`; the caller sees a hang, not an error. Cost: 300s of
   lab time.
6. **Gate one edge to test the next.** Fallback layering is only proven by disabling the
   primary path — otherwise you have three functions and one verified path.

## Environment notes (this workstation)

- Docker needs `sudo` for the `fayrieren` user (in group `docker`? no — group not present), and
  **`docker compose` v2 is not installed**, only `docker-compose` v1 which is absent too.
  Use plain `docker run` with an explicit `--network`.
- `docker build`'s context cannot reach `/home/fayrieren` (daemon permission on the home dir),
  so keep a root-owned copy of the project at `/opt/<PROJECT>` for builds, or `docker cp` after.
- A `docker exec` into a container whose entrypoint tails a file can **hang for 300s** if the
  command reads a growing stream. Always wrap `docker exec` in `timeout`.
- The lab sim's PHP files must start with `<?php` on **line 1** of the served entry point; a
  leading comment before the tag makes Apache serve the source.

## CWP specifics (from the advisory, not independently verified)

- User panel 2083 (shared page as `login` user, each account as its own uid), admin 2031/2087,
  root-owned user API on `127.0.0.1:2302` (talks MySQL as `root@localhost`).
- The admin dispatcher *does* `exit()` and allow-lists the module name — the user panel is the
  same code with the keyword missing.
- `checkIfModuleExists()` exists but is only called from `setModuleVars()`, which the pre-auth
  path never reaches.
- Builds before 1.12 exposed panels return `403` to the old CVE-2025-48703 PoC and still run
  commands through the module next door — "the PoC no longer fires" ≠ "fixed".
- Fix landed in stages: 1.12 (exit + session), 1.16 (modules, two API sinks), 1.27/1.29 (user API).
