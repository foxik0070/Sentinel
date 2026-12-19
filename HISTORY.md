# Change history

## v2026.12.151

- **Fix, "Resolved automatically" notification:** an `ok` report for a finding that is not open is no longer counted as resolved. Alert sends such a report every minute (the state of its GeoLite2 databases), so the summary on the phone held ten identical lines every ten minutes. Only findings that were really open go into the summary now.
- **Agents list:** the button **Approve selected** approves several machines that wait for approval at once. Only the waiting ones are approved, after a confirmation that names them; superadmin only, each approval is logged as before.
- **Finding text:** the Alert finding about a backup that cannot be restored is shown in Czech and English.
- **Tests:** the packaged sudo rule for the user `sentinel` is checked to allow exactly `systemctl restart sentinel` and nothing else.

## v2026.12.150

- **Status for dashboards:** `GET /api/v1/status` returns numbers only (open findings by severity, machines online and offline, version, time) for any API key with the `read` scope or a login. No machine names and no finding texts, so a leaked key reveals how many problems there are, not what the infrastructure looks like; it follows the machine scope of the key.
- **Backup verification:** once a week (`selfcheck.backup_verify_days`, default 7) the newest backup is checked the way a restore reads it, every file's checksum and SQLite's `integrity_check`, on a copy in a temporary directory; the live data are untouched. A backup that does not verify opens the high-severity finding `backup_unverified` and the finding stays open until the next weekly check passes. Backups over 2 GB are skipped; a missing backup is still `backup_old`'s business.
- **Finding text:** the report of an agent update (old and new version, how the first cycle went) is shown in Czech and English.
- **UI:** the event centre has a collapsible *Changes in 24 h* list (from `/api/digest/changes`: findings opened and closed, new and quiet machines), and the vulnerabilities window has an **SBOM** button (all machines, and one machine in its detail). Checked in a browser, Czech and English.
- **Finding text:** the Alert finding about missing or old GeoLite2 databases is shown in Czech and English.
- **SBOM export:** `GET /api/sbom/cyclonedx` (administrators) returns the package inventories and the vulnerabilities found as CycloneDX 1.5 JSON, for every machine you may see or for one (`?host=`). Machines are `device` components that depend on their packages (package URLs), vulnerabilities point at the affected packages. Checked against the official CycloneDX 1.5 schema.
- **What changed:** `GET /api/digest/changes?hours=24` lists findings opened and closed (with reason, note and author) and machines that joined or went quiet, as plain data without AI, limited to the caller's machine scope. Packages and ports are not part of it (Sentinel keeps no history of them).
- **Close several findings at once:** the button **Close** in the bulk bar of the findings window closes the selected findings as handled, with a required note (`/api/issues/bulk_resolve`, admin, up to 200). Each finding keeps who closed it and why; the event centre shows the note next to the name.
- Finding text of the agent check `agent_containers`, Czech and English.
- Finding text of the agent check `agent_backup_repos`, Czech and English.
- Finding text of the agent check `agent_service_restarts`, Czech and English.
- **Event centre:** a closed finding shows who closed it next to the reason (`resolved_by` is in `/api/issues/history`).
- Finding text of the agent check `agent_self_admin` (administrator protected from bans), Czech and English.
- **Wrong clock of an agent:** a refusal for a time that is too far off now carries Sentinel's time (`reason: skew`, `server_time`), so the agent can correct its signature; the finding is texted in Czech and English.
- **Weekly database maintenance:** after `VACUUM` the planner statistics are refreshed (`PRAGMA optimize`).
- **Self-check `restart_loop`:** the restart a deployment causes (the version differs from the previous start) is no longer counted, so a day of upgrades does not look like a restart loop. Only restarts of the same version count; starts recorded by older versions still do.

## v2026.12.149

- **Startup message about static files:** the service (an unprivileged user) no longer reports `Static assets: 0 minified (Permission denied)`; files the install script already produced are recognised as current. The install script rebuilds them with `--force`, so a downgrade cannot leave bundles of a newer version.
- **Notification of self-check findings:** the finding passes its severity to the notification, so a user who wants only high severity is told about machines waiting for approval (before, the severity was set after the notification had been decided).
- **Self-check `agents_unsigned`:** a finding lists machines whose last report was not signed (the token travels in the clear). Alert and the hardware sensors are left out; nothing is shown when signing is off.
- **Ingest limit per agent:** 30 requests/min per authenticated agent (`security.rate_limit_ingest_host`) and a flood guard of 600/min per source address (`security.rate_limit_ingest`, was 120/min). Many agents behind one NAT or relay are no longer refused together.
- **Self-check `process_cpu`:** a finding when the Sentinel process keeps more than `selfcheck.cpu_warn_pct` (default 150 %) of one core busy between two checks. The agents' own load metrics (`agent_cpu_pct`, `agent_rss_mb`, `agent_threads`) are not evaluated as anomalies.
- **A burst of events no longer starts hundreds of threads:** notifications, auto-remediation, issue sync and the analysis of Aegis alerts run in small bounded pools (`sentinel/background.py`: 4, 2, 2 and 3 workers, queue of 200, a task that does not fit is refused and logged). Before, each event started its own thread.
- **Systemd unit (package):** `Nice=5`, `CPUWeight=50`, `IOWeight=50`, `MemoryHigh=60%`, `MemoryMax=75%`, `TasksMax=1024`.

## v2026.12.148

- **Fix for 147 on machines with HTTPS:** the web server runs as the user `sentinel` and could not read the TLS key (`root:root 0640`), so it failed to start. The install script now gives the key (in `/etc/sentinel/tls` and the one named by `https.key_file`) the group `sentinel` and group read.

## v2026.12.147

- **Runs as an unprivileged user.** The package creates the user `sentinel` on install and on upgrade, hands over what the service writes, keeps the agent's files in `/var/lib/sentinel` with root, makes the config readable by the group and adds a sudo rule for restarting itself when none exists. If the user cannot be created, the service stays on root and the install says so. Also fixed: a fresh installation did not create `/var/log/sentinel/logs`, so the service failed in a loop with the sandbox of 145.

## v2026.12.146

- **A new machine can register while its agent signs requests** (`sign_requests: auto` or `only`). The signature was checked only against tokens of machines already known, so a new machine with the shared registration token got `401 signature bad` and never appeared. A machine without a token of its own may now sign with the shared token; it is issued its own on the first report, and from then on the shared token is refused. Unknown machines with a wrong signature are still rejected.
- **A machine that registers itself waits for approval.** With the shared registration token a new machine gets its own token, but its reports are not accepted until a superadmin approves it in the agents list; a finding (`agent_pending`) shows who waits. Machines registered by hand and all existing ones are approved.

## v2026.12.145

- **Stronger systemd unit** (`systemd-analyze security` 8.0 → 4.0 on a Raspberry Pi 5): read-only system and home directories except Sentinel's own (`/etc/sentinel`, `/var/lib/sentinel`, `/var/log/sentinel`, `data`, static assets), private `/tmp`, only network and netlink sockets, no namespaces, the `@system-service` syscall set, and no `CAP_SYS_ADMIN` / `CAP_SYS_PTRACE` and other unused capabilities. `NoNewPrivileges` stays off (the unit may run as an unprivileged user that calls `sudo` and `ping`).

## v2026.12.144

- **Single sign-on to Sentinel Alert:** with `sso.enabled`, `alert_url` and a secret shared with Alert, the user menu has *Open Alert*. Sentinel signs a short-lived one-time ticket (user, role, expiry, unique id; HMAC-SHA256) and redirects the browser to Alert, which starts its own session without another login. `admin` and `superadmin` become admin in Alert, everybody else a viewer. No call between the servers is needed; a secret under 32 characters keeps the feature off. Issuing a ticket is recorded in the audit log.

## v2026.12.143

- **Code cleanup, no change in behaviour:** removed functions nothing calls (an old thread worker replaced by the async workers, helpers for parsing model answers, a root-audit logger, a Mann-Kendall helper), about 60 lines of HTML buttons assembled and thrown away in the issue card builder, 85 unused imports, unused variables and `global` names. The lint step of the CI is blocking now and the ruff rules (`pyproject.toml`) no longer hide unused imports.
- **The four largest files are split by topic, no change in behaviour:** `routes/issues.py` (3 600 lines) into `issues_*` modules, `routes/system.py` (3 500) into `system_*`, `state_issues.py` (3 200) into `state_issues_*` and `chat_service.py` (2 800) into `chat_*` mixins. Every route (416) and every module-level name stays where it was; the entry modules re-export them.
- **Repository:** the interactive installers `install.sh` and `sentinel_init.py`, `setup.py` and `check.sh` are gone (install from the package, or from source with a virtual environment as in INSTALL.md); `allowed_commands_home.json` (an unused export with notes about one installation) is removed; README, INSTALL and CONTRIBUTING match the code (Python 3.10+, real module map, current related modules).

## v2026.12.142

- **A restart of the agent is no longer invisible.** Agent 2026.12.064 tells how it was stopped; the finding *Agent restarts* now says so: *stopped and started again by hand* (warning, with who was logged in at that moment) or *restarted by a package update* (version old to new, informational). A system shutdown stays silent. Czech and English texts added.

## v2026.12.141

- **Permissions and machine scope** (off by default, `user_scope`): 12 permissions and a scope of machines and clusters per user, set by a superadmin in the users window. A user with a scope sees only their machines everywhere: findings, agents, vulnerabilities, Security Center, root audit, overview, live events and notifications; what cannot be split by machine is closed. New users start with the minimum, existing users keep their behaviour. `incidents.act` lets a viewer acknowledge, comment and tag. API keys can carry a machine scope too. Every route is classified (a test fails otherwise) and a crawl of every GET route proves that nothing of another machine leaks.
- **Self-check of Sentinel's health:** 14 hourly checks (disk, database size, WAL, integrity, backups, audit chain, vulnerability data, webhooks, AI gateway, certificate, memory, threads, restart loop, stuck queue), each with a text in both languages and the fix.
- **Security fix:** `join_private` let any logged-in user join the rooms `auth` and `root` by name and receive ROOT events; it no longer does. Live events that went to every connection now go only to those that may see them.

## v2026.12.140

- **Vulnerabilities:** filter by fix status (can be fixed / no fix yet / all, with counts) in the machine list, by CVE, the machine view and the Security Center; clickable overview tiles; one finding per row with the CVE description and `installed → fixed`; severity bar per machine; grouping by package. The machine view is now shared by both windows.

## v2026.12.139

- **CVE page:** every CVE id (vulnerability lists, machine window, new **By CVE** view) opens a page with severity, EPSS, KEV, the description (fetched on demand from OSV and cached; `vulnerabilities.fetch_details`), fixed versions per distribution, the machines affected here, and buttons to cve.org and NVD.
- **Vulnerabilities window:** tabs Machines / By CVE, search, sorting, severity filters with counts, CSV, loading more rows, totals, sticky headers. **Security Center:** the whole row opens the machine, filters survive closing the window.

## v2026.12.138

- **Personal data (GDPR)** in the Backups and retention window: export everything held about a Sentinel user (secrets masked) and erase a user (personal records deleted, the name elsewhere replaced by one pseudonym; tables found from the schema). The audit log is left unchanged by design. Refuses the config account, yourself and the last superadmin.
- **Retention** of telemetry, findings and finding history can be changed from the window (superadmin, with confirmation, persisted to the config).

## v2026.12.137

- **Backups and retention** window (superadmin): create, verify (checksums + database integrity), download and delete backups of all Sentinel databases; optional scheduled backups (`backup:`), config left out by default. Restore is an offline step: `python -m sentinel --restore-backup FILE`. The window also shows how long each kind of data is kept.

## v2026.12.136

- **Audit** (superadmin, menu Security): a log of changes of settings and users, actions on findings, logins and sessions and the reading of sensitive data, where every record carries the hash of the previous one; **Verify integrity** finds an edited, inserted or deleted record, and an hourly checkpoint in the application log catches records cut off the end. Search, filter, paging, safe CSV.
- **Sessions:** log a person out everywhere, log everybody else out; both recorded in the audit.

## v2026.12.135

- **Machines without an agent** in the Security Center (`agentless_scan`, off unless configured): a plain TCP connect to common ports, no login; online or offline, open ports and the risky ones marked. Only addresses inside `allowed_ranges`, never a machine that has an agent.

## v2026.12.134

- **Menu:** the group *Security* (was *Security & audit*) now holds Security Center, Vulnerabilities, Aegis, Reactions waiting for approval, Audit and forensic analysis and AI users; Infrastructure keeps the rest.
- **Security Center, the list:** search, sorting by column, filters (level, system, cluster, weak spot), grouping by cluster, CSV and a printable report, selection with bulk actions (accept a risk with a required note and a time limit, ignore a finding, copy a list).
- **Security Center, one machine:** a window per machine with an overview (posture, each weak spot with why it matters and the commands that fix it), vulnerabilities (search, filters, sorting, CSV), packages (search), findings and a timeline of the posture, and an AI analysis with a prioritized plan. A Security Center finding card has a button that opens the machine.
- Accepted risks are recorded in the audit and can be revoked.
- The failed-logins card names the sources banned in fail2ban.

## v2026.12.133

- The card of a failed-logins finding shows **Blocked in fail2ban** with the addresses that the agent has banned (they are named in its ban finding), so a blocked source is visible where the failed logins are reported.

## v2026.12.132

- **Security Center findings and notifications** (hourly): one finding per machine and weak spot; critical ones (another UID 0, empty password) go to Security immediately, the rest to the new category *Security Center* (daily summary by default). A finding closes itself when the weak spot is gone. `security_center.exclude_hosts` leaves machines out. A vulnerability without a fix is no finding.

## v2026.12.131

- **Security Center** (administrators): posture of every machine with an agent (end of support of the system, firewall, fail2ban, effective SSH settings, accounts without a password, restart waiting) joined with the vulnerability results into one table with a risk level, tiles and filters per weak spot. Menu **Infrastructure → Security Center**, API `/api/security_center`. No findings are created from it.

## v2026.12.130

- **Fix: LDAP login did not work with `ldap.use_ssl: true`.** The host was given the `ldap://` prefix, which switches TLS off, so Sentinel spoke plain LDAP to the TLS port and every login failed. The prefix now follows `use_ssl` (an explicit `ldap://` or `ldaps://` in the config is kept).

## v2026.12.129

- **Vulnerabilities:** every machine with an agent is listed, also those that have not sent a package list (they say so). Severity falls back to the CVSS 3.x score when the distribution rates nothing (about half of the entries that showed "unknown"); the rest reads "not rated". Data are downloaded again once so that the new rating applies.

## v2026.12.128

- The card of an Aegis finding shows the router block of its source also when the block was made for another signature (for example a blacklist), so a blocked attacker is visible on every finding of that source.
- Autonomous updates leave a machine that is switched on only now and then alone: an offline agent is not tried, an update that fails because the machine cannot be reached is only logged, a failed try waits `failure_cooldown_hours` (12) and a real failure is announced in one readable line instead of the raw ssh error.

## v2026.12.127

- The finding *Blocked attack sources* from agent bans is closed **only by a person**: not by the agent's OK, not by the stale-finding clock, not by the automatic re-check. Texts and display name in Czech and English.

## v2026.12.126

- Vulnerabilities window: the severity marker in the machine detail no longer shows a stray "1".

## v2026.12.125

- **Vulnerabilities** (administrators): the package inventory sent by agents is matched against offline OSV advisories, the CISA KEV list and EPSS scores, which Sentinel downloads itself once a day into a separate database file. Window **Infrastructure → Vulnerabilities** and API `/api/vulns/*`. Debian, Ubuntu, Rocky Linux and Red Hat Enterprise Linux; only the running kernel is judged; no finding per vulnerability. Package version comparison (rpm and dpkg rules) in pure Python.

## v2026.12.124

- **Fix:** `--check-config` accepts `web.password_hash` (a bcrypt hash alone is a password); it used to report the default password and fail the deployment check.

## v2026.12.123

- **Known external access** (`root_known_external` in config.yaml: key owner pattern and source address or network). A root session that matches both is recorded in the root audit and announced once, and opens no finding as long as every open session on that machine is such an access. Another session on the machine, or the same key from another address, keeps the finding as before.

## v2026.12.122

- Names and Czech/English texts for the findings of the agent hardening (agent 2026.12.053): tampering with the agent, log integrity, the record of reactions, paused checks.

## v2026.12.121

- The Aegis entry in the tools menu appears only where a probe has reported, like the icon in the header (before, the menu offered an empty window on instances without Aegis).

## v2026.12.120

- **Reactions waiting for approval:** an agent set to `response.approval.mode: require` sends its planned reaction as a proposal. The window *Infrastructure → Reactions waiting for approval* lists them (host, trigger, steps; everything from the agent shown as text) and an administrator approves or rejects; a finding on the host says that something waits. Approving only names the proposal, the agent runs the plan it holds. API: `GET /api/agent_proposals`, `POST /api/agent_proposals/<host>/<id>/<approve|reject>`. Undecided proposals expire after 48 hours.
- **Limits per API key:** requests per minute per key and scope (read 600, read:root 60, write 300, admin 300; `security.api_key_rate_limits` changes them, 0 = unlimited). A key over its limit gets 429 with `Retry-After`; other keys and users are unaffected.

## v2026.12.119

- **Signed agent requests** are verified (`agent_protocol.signature`: `off`, `verify` (default: checked when present, a request without one is still accepted) or `require`). A signed request needs no bearer token, a changed, old or repeated one is refused (a nonce is remembered for ten minutes, the memory is bounded), and a request that carries a signature must have a good one even if it also carries a valid token.
- **Token rotation** (`agent_protocol.token_rotate_days`, 0 = off, the default): after that many days an agent that announces the capability gets a new token; the previous one works for an hour, and an agent that still reports with it is simply given the current one again. Agents on the shared registration token are not rotated.
- **Emergency pause** (`agent_protocol.pause_reactions: true`): every agent that understands it stops acting and only reports its plans; a reload of the configuration is enough.
- Agents announce their capabilities with every report; the server uses a feature only for an agent that announced it in its last report.

## v2026.12.118

- Findings of the agent's own self-protection checks (files of its package changed, configuration changed, unit weakened, unclean stop) have names and Czech/English texts.

## v2026.12.117

Securing the installation: no default password, listen address by interface, self-check.

- A fresh installation no longer accepts `admin/admin`. With no web password configured, or a placeholder (`admin`, `CHANGE_ME`, `password` …), a random password is generated and written once to `/var/lib/sentinel/initial_admin_password` (root only); the log names only the file. A viewer account with a placeholder password does not exist. **Upgrade note:** an instance whose `viewer_password` is still `viewer` loses that account.
- With no `config.yaml` at all the web interface listens on `127.0.0.1`. `web.host` (and Alert's `[server] host`, `[honeypot] host`) accepts an address, a host name or the name of a network interface (`eth1`); an unresolvable name falls back to the loopback address.
- New findings `SENTINEL|insecure_install|…` (checked at start and every hour): initial password in use, plain HTTP on a network address, readable password, configuration or secret files readable by others, open data directory, LDAP without TLS. Each says how to fix it.
- Package: `sentinel-tls` makes a self-signed certificate and prints the configuration lines (it changes nothing itself); `/usr/share/sentinel/firewall/` holds sample nftables and firewalld rules that nothing activates.
- The plaintext password comparison is constant-time.

## v2026.12.116

Security audit: hardening, dependencies, link to Alert.

- The API key of the mobile app and REST clients is compared in constant time, and there is no built-in default key any more (a missing key used to fall back to a fixed string that would have been accepted as superadmin).
- The session cookie gets the `Secure` flag whenever the request came over HTTPS (directly, or through a trusted proxy that sets `X-Forwarded-Proto`); plain HTTP installations are unchanged. New optional `hsts_seconds` adds `Strict-Transport-Security` over HTTPS; it is off by default because HSTS also forbids clicking through a certificate warning.
- Dependencies: Flask 3.1.3, requests 2.33.0 and dnspython 2.9.2 (2.8.0 on Python 3.10) fix published advisories; `paramiko` (an advisory of its own, and never imported) is removed.
- The packaged unit has a light sandbox (kernel, cgroup and clock protection, no SUID, no realtime). `NoNewPrivileges` is left out because Sentinel can run as an unprivileged user and uses `ping` and `sudo systemctl restart`.
- New optional `alert_url`: an "In Alert" button next to every IP address in an incident detail opens Sentinel Alert on that address.

## v2026.12.115

Link from Alert: an address opens the related findings.

- The address `/#find/<text>` opens the list of all incidents filtered by that text (an IP address, a host, a detector). Sentinel Alert uses it for its "Findings in Sentinel" item in the address menu. The text only fills the filter; it is limited to 120 characters and is not sent anywhere.

## v2026.12.114

Active root sessions in the ROOT window; pending updates are no longer "low".

- The ROOT window ("Session audit: active ROOT terminals") now lists every active root session above the reports: who (key owner, VPN user or "unknown person"), from where (IP with PTR and type), on which machine, the terminal and the key with its fingerprint. It reads the same data as the session audit, so it shows all open sessions, not only those that have a report. A button opens the full audit.
- A maintenance finding with the WARNING status (a pending security update with an Important advisory, a kernel update) is shown as medium severity instead of low. INFO stays low.

## v2026.12.113

Root audit: the machine view is tidy like the person view.

- Under each machine only active sessions and the last 3 ended ones are shown; the rest is behind **Full history**, which opens a window of that machine (search, dates, active/external only, paging, CSV). The window is the same one as for a person, just filtered by machine. The source view stays complete.
- The group header and the "and N older" line show the real number of sessions of the machine (the list itself is loaded capped per machine); the window summary shows the newest session, not the start of an active one.
- Fix: the button in the footer of the window showed an unfilled `({n})` because one translation key carried two texts; the footer has its own key now.

## v2026.12.112

Repository cleanup.

- **One place for the minified static files:** `sentinel/assets.py` (`python -m sentinel.assets`). Startup, the package's postinst and `make build` used three different lists — `make build` (and so CI) produced only four of the eleven scripts. A new script is now picked up automatically.
- `make test` runs the full suite (it used to run nine groups out of 121 test files); CI no longer installs terser/uglifycss.
- The knowledge base timer unit (`deploy/systemd/sentinel-kb.service`) runs `build_kb.py --auto` from the virtual environment; without `--auto` it fell into the interactive menu.
- Removed what no longer applies: the direct Hailo tool and the local Ollama/AI HAT installer (direct Hailo and local Ollama were removed in 085), the old build script and MANIFEST, hand-made unit files (the package generates the unit), the old documentation copy in `docs/` (it lives in sentinel-docs), the completed AI TODO list, an unused ESLint config and test runner.
- README and INSTALL describe installation from packages; CONTRIBUTING covers the two changelogs, `_jsArg()` and the role rules.

## v2026.12.111

Security audit, part 2.

- **Raw logs only for admins.** A viewer could read every file in the log directory (log viewer, live tail, AI analysis of a file or group, log context in chat), including ROOT data the UI hides from viewers. The same applies to the log tail in an incident analysis; a ROOT incident cannot be analysed by a viewer at all (as its detail).
- **Allowed commands only for the superadmin.** A rule in the allowlist lets a command run as root on the hosts, so an admin could have allowed themselves anything. Reading stays for admins; the UI says why a change was refused.
- **The HW proxy never sends the Sentinel account to a device.** It used to log into every sentinel-hw device with the superadmin name and password from the config, over plain HTTP. The device now gets its own login, `hw.web_user` / `hw.web_pass`; without it the proxy does not log in.
- **RT certificate verified.** Ticket edits and comments sent the RT login and password with certificate verification turned off. It is now on; `rt.ca_bundle` adds an internal CA, `rt.verify_tls: false` turns it off for a self-signed RT.
- **The shared registration token no longer hands out a stored token.** For an agent or overwatch reporter that was registered but had not used its own token yet, the shared token returned the stored one — anyone with the shared token got it silently. A fresh token is issued instead.

## v2026.12.110

Security audit, part 1.

- **An admin can no longer raise themselves to superadmin.** Downloading, diffing and restoring the full config (with its secrets, including the key that grants superadmin) and config snapshots are now superadmin only. So is changing the settings that decide who logs in and where data and remote commands go: LDAP, the SSH key, user and jump host, the log directory, the AI address, and the MQTT/SMTP server and credentials. Re-saving the settings form with unchanged values still works for an admin.
- **Logout and session revocation hold after a restart.** The session cookie is signed on the client; until now a revoked session (logout, revocation by an admin, password reset, a disabled account) was remembered only in memory. A session is now valid only while its login is in the database, so a copied cookie stops working also after a restart.
- **CSRF:** admin actions under `/api/sentinel-alert/…` and `/api/sentinel-hw/…` (register, revoke token, set URL, delete) were exempt from the CSRF check by path prefix; the exemption is gone (devices send data with their own token, it never applied to them). The session cookie is `SameSite=Lax` and `HttpOnly`.
- **HW registration** no longer takes over an agent or another device with the same name (its token and category used to be overwritten); the name and the web address (http/https only) are validated, also when an Alert's address is set. Device rows in the UI are escaped.
- The SSH connection test uses the same safe command as real remote commands (known hosts, no `StrictHostKeyChecking=no`) and validates the host.
- The API audit records the client address from `X-Forwarded-For` only from a trusted proxy. The main API key is compared in constant time. A leftover copy of the HW login code with default credentials was removed.

## v2026.12.109

- **Root audit: a session is no longer recorded again with every report.** When the agent added a note about the address ("no PTR", the DNS name), the login time after it was lost, the report time was used instead, and each report closed the session and opened a new one. The history therefore filled with hundreds of one-minute "sessions" of a single terminal.
- **The root login finding names the person.** Each active terminal in the finding text now says who is behind it, the same as the root audit: the key owner, a VPN user, an unknown key, or a password login.
- **Session history by person.** The history window lists people; each shows its active sessions and the last three ended ones. "Full history" opens a window with all sessions of that person, a summary (count, servers, first and last session), filters (server, IP, date range, search, active only, external only), paging and CSV export. The main root audit window grouped by person shows the same cut. New endpoint `/api/root_audit/people`, `/api/root_audit/history` accepts `person=` (an exact person).

## v2026.12.108

- **Predictions window works again.** Since 106 `/api/predictions/overview` failed with an error (a parameter renamed in the function was not renamed at the call), so the window showed nothing. A route test now covers both sources.
- Log correlation with the incident timeline (`/api/correlate`) always failed on the `window` parameter (wrong argument names); fixed and covered by a test.

## v2026.12.107

- **AI answers in the UI language.** Chat, log analysis, incident analysis, runbook, postmortem, capacity planning and the other AI features answer in Czech or English according to the language switch in the UI (the UI sends it in the `sentinel_lang` cookie; `?lang=` and a `lang` field in the request take precedence). Until now chat and log analysis always answered in English and the other features in Czech. Background jobs (daily digest, escalation) are unchanged.
- `/api/v1/issues` also carries `text` (a readable sentence in the language of `?lang=cs|en`, the same catalog as the issue cards) and `detector` (the detector name). `last_line` is unchanged.
- Changelog in two languages: `HISTORY.md` in English, `HISTORY.cs.md` in Czech; the history window shows the one matching the UI language.
- Finding texts: user VPNs and tunnels from the agent and address notes (`no PTR`, `PTR mismatch`, `unknown tool`) in Czech.

## v2026.12.106

- **Devices → Overwatch as an agent table.** Overwatch reporters have the same columns as agents: status, version (compared with the majority of reporters, a different version shown in orange), OS, node count (with faulty ones), incidents in the color of the worst severity, and response time. Rows are grouped by cluster/infrastructure, shown as cards on a phone; a click opens the host detail, and the button on a row opens the inventory. Search and "problems only" in the window also work on this tab.
- Code, comments, logs and internal names are in English (interface unchanged: config keys, API, DB, issue keys and translation keys stay). The plugin manager message about an unloaded detector is now "not found in:".
- Fixes found during the conversion: the `/api/issues/<key>/changes` endpoint always failed (wrong import), and the protection against a loop of repeated automatic fixes never worked (missing import). A new test for undefined names (pyflakes) also runs in CI.

## v2026.12.105

- **Blocking without a router — on the Aegis probe bridge.** The Blocking tab has a new "Where to block" option: router (via Sentinel Alert), Aegis probe bridge, or both. The default is the router; when no router is configured, blocking happens on the probe itself, and vice versa. The probe (sentinel-aegis 2026.12.002+) receives the full list of blocked addresses in the response to its report, only when it has changed, and drops their traffic on the bridge (nftables). The tab shows where blocking currently happens and whether the probe has picked up the list. Unblocking removes the entry everywhere.
- Blocking texts (issue card, confirmation, notifications) no longer say "on the router", because blocking can also happen on the bridge.
- **Public dashboard `/status` and `/status.json` removed**, together with the button in the bar. The Overview shows the same data.

## v2026.12.104

- **Everything behind login:** `/status` and `/status.json` require login (or an API key). The link to the public dashboard was removed from the login page, and the button in the bar is called "Service status". Only ingest from agents and webhooks (with a token), `/metrics` (scrape token), login, the PWA manifest and service worker, and actions from Home Assistant (key + one-time token) remain accessible without login.
- **Home Assistant (MQTT) receives the same numbers as the UI.** Issue counts are computed by a single function for both the bar and MQTT (previously MQTT sorted by `channel_type` and the numbers differed); new `infra_issues` and `rt_issues`, and `active_issues` is the total. The count sensors are `measurement` (previously `total_increasing`, even though the count decreases).
- New Aegis sensors based on the Aegis window: alerts in 24 h excluding muted, severe in 24 h, muted in 24 h, and the number of active blocks on the router.
- Fix: the system monitor panel showed the Security/Root/Agent counts as permanently 0 (comparison with lowercase `channel_type`).

## v2026.12.103

- **Severe Aegis alerts are blocked automatically** (new switch, on by default): an external attacker (source of inbound traffic) and an external target in a critical category (C2, trojan). Other outbound severe alerts, e.g. remote access tools, are only offered. The block arrives in Home Assistant as a message with **Analyze** and **Unblock** buttons.
- Every severe Aegis alert goes to Home Assistant with an **Analyze** button (the AI analysis of the alert is sent back as another notification in the user's language) and, for an external address that is not yet blocked, a **Block** button. The message respects the user's notification filters and replaces the generic notification for the same issue (so it does not arrive twice).
- Actions from HA go to `POST /api/aegis/ha/<block|unblock|analyze>/<token>` and require, in addition to the one-time token, a static key in the `X-HA-Key` header (`aegis_blocking.ha_key`). Without the key nothing is executed. The path `/api/aegis/block/offer/<token>` from v2026.12.102 was removed.
- The Aegis **issue card** shows what is blocked on the router because of it (address, until when, origin).

## v2026.12.102

- **Aegis — blocking on the router.** New Blocking tab in the Aegis window: enabling, offers in Home Assistant, automatic blocking of blacklists, block duration (default 30 days, 0 = permanent), a list of everything on the router's `blocked_ips` list with its origin (blacklist / from Home Assistant / manual / other source), manual blocking and unblocking. Default state: everything enabled. The alert detail has a "Block … on the router" button for an external address.
- Blocking is done by sentinel-alert (the only writer to the router, with the list shared with the honeypot); Sentinel calls it with a service token (`aegis_blocking.service_token` = the alert's `[mikrotik] service_token`, since alert 2026.12.020). Only public addresses are blocked; `aegis_blocking.never_block` adds networks that must never be blocked.
- **Blacklists** (signatures ET DROP / CINS / COMPROMISED / DSHIELD / 3CORESEC) are blocked automatically for inbound traffic from a public address, at most 120 addresses per hour.
- A **severe alert** (severity 1) with a public address sends admins a Home Assistant notification with a "Block" button. The button calls `/api/aegis/block/offer/<token>`; the one-time token is valid for 24 hours and only for that single address. The same address is offered at most once per 24 hours, and at most 10 offers per hour in total. The webhook receives the `actions` and `token` fields in addition to `title` and `message`.

## v2026.12.101

- **Infrastructure instead of "Cluster nodes".** The overwatch window shows infrastructure units: a cluster with all its reporters (a server without a scheduler check is assigned to the cluster of its domain) or a standalone server. The card has a status (OK / problems / not reporting), reporters with a dot, a node health bar, issues by area and the version; units that are not reporting or have the worst issues are sorted first. The sub-window has the tabs Issues (with a host label when there are multiple reporters), Nodes and Servers (each reporter separately).
- Bar badge: instead of "faulty/total nodes", a reporter status dot (red only when some reporter is not reporting) and the number of active overwatch issues in the color of the worst severity; details in the tooltip.
- Issue texts and chart names in the overwatch window are in the UI language (the issue catalog also knows overwatch messages).
- Aegis: the window no longer overflows the edge on a phone (tables wrap), decimal numbers follow the language (comma in Czech), Suricata categories in Czech.

## v2026.12.100

- **Aegis — network probe in the UI.** New ingest `/api/aegis/ingest` (token of the agent on the same host in the `X-Aegis-Token` header) for the sentinel-aegis daemon, which reads Suricata output on the L2 bridge. Its own tables: probe status, per-minute samples (7 days), IDS alerts (30 days, cap 200 thousand), devices on the network, daily summaries of flows and names (DNS/TLS/HTTP), mutes and commands. An alert with severity 1 creates the issue `AEGIS|<probe>|sid:<SID>` in the security channel (critical for the trojan, C2 and privilege-gain categories), which resolves itself after 6 hours of silence.
- The Aegis window (a bar badge with a status dot and the number of significant alerts in 24 h, also in the Infrastructure menu): Overview and traffic (tiles, download/upload traffic, alerts per hour, packets and dropped, most frequent signatures and sources), IDS alerts (filters, grouping by signature, detail with IP information, AI explanation, muting a signature or only for a source), Devices on the network (traffic, peers, DNS/TLS names, new devices), HW and NPU (temperatures, memory, CPU cores, ports, charts), Tools (IP or domain lookup, rule updates on the probe, mute management). Reading alerts, devices and tools is for administrators only.
- **Overwatch — new window.** A card for each cluster/server (reporter online/offline, nodes OK/faulty/ignored, active issues by area, version); the cluster sub-window has the tabs Issues (by area, a click opens the detail), Nodes (filter, ignored ones grayed out at the bottom, a click opens the node sub-window with related issues) and Server (status, version, OS, host card, Root Audit). New endpoint `/api/overwatch/detail`.
- Nodes outside the scheduler (overwatch 004: `ignore_reasons`, `ignore_nodes`) are stored as healthy with the `ignorovany` flag and are not counted as faulty.
- Devices window: only a reporter that is not communicating lights up red; faulty cluster nodes are a neutral figure (they are issues, not a reporter failure).

## v2026.12.099

- License changed from MIT to PolyForm Noncommercial 1.0.0: use and modification for non-commercial purposes, commercial use only with the author's written permission. Third-party libraries keep their licenses.

## v2026.12.098

- Root sessions: the full key fingerprint (not truncated) and a button to copy it, also in the group header.
- Event center: instead of the unread count (which was lit permanently), only a small red dot when the unread items include an active high or critical issue.
- New ports: the issue text also advises on `allowed_port_owners` (allowing by process or account) and translates "shortly after host boot" (agent 042).
- Agent ingest: a reporter built on top of the agent code sends `kind: overwatch` and is classified under overwatch, not agents; other values are ignored. The Devices window also shows reporters without a node inventory.

## v2026.12.097

- Connection status is again a badge in the bar ("Online" with a signal icon) instead of just a dot: green = live connection, orange = polling only, pulsing red = offline with a seconds counter; the tooltip with response time and version remains.

## v2026.12.096

- Devices window: the tiles are also the switcher (the duplicated row of tabs is gone); toggling offline monitoring no longer jumps to the top of the list and no longer opens the detail for collaborators; texts and dates follow the UI language (the window is redrawn after switching language); table headers translated.
- More generic overwatch descriptions in the UI.

## v2026.12.095

- **Overwatch: automatic registration.** The ingest `/api/overwatch/ingest` also accepts the shared `auto_register_token`: it registers a new host (category `overwatch`) and returns its own token (`issued_token`), which overwatch stores; the shared token is not valid for a host that has already reported with its own token. Same rules as for agents.
- Overwatch instances are not counted among agents (agent list, overview, chat); they have their own tab in the Devices window.

## v2026.12.094

- **Local accounts in the UI** (user menu → Local accounts, superadmin only): creating an account with a role and a note, a password generator (length 16–32, with/without symbols, without ambiguous characters) with a strength indicator, new password, disabling / enabling and deleting. Passwords are stored only as bcrypt hashes and are not shown again after creation; a manually entered password must have at least 12 characters and 3 character classes (or 20+ characters) and must not contain the account name. Password reset, disabling and deletion log out all sessions of the account. Roles of local accounts are managed together with the others in role management. The account from `config.yaml` remains the mandatory superadmin and emergency access — it cannot be changed from the UI and its name cannot be used for a local account. `bcrypt` is now among the dependencies.
- When opening the HW device web, fallback default credentials are no longer tried.

## v2026.12.093

- **Connection status as a dot next to the instance name** instead of the "Online" badge: green = live connection (WebSocket), orange = polling only ("polling only"), pulsing red = disconnected with a seconds counter. Tooltip: status, server response time, version; a click opens the server status window.
- **Notifications and integrations in the user menu** instead of the bell in the bar (the bar keeps a single bell — the event center): "My notifications" and "Integrations" with an MQTT status dot; on an integration error a red dot also lights up on the menu button.

## v2026.12.092

- **Devices — one icon and one window.** Instead of two icons (agents, satellites) there is a single one in the top bar: online/total for agents, overwatch, Alert nodes and collaborators, with a red dot when something monitored is offline; the tooltip shows the breakdown by kind. The window has summary tiles at the top (a click switches the view) and a new **Overwatch** view with reporter instances (last report; offline after 15 min without a report). Alert nodes, collaborators and overwatch share a common search and a "problems only" filter. API `/api/overwatch/reporters`.

## v2026.12.091

- **Root audit — new window.** For each session: who it was (key owner according to `authorized_keys`, VPN user, or "unknown key" / "password"), the login method and key fingerprint (from agent 2026.12.041), information about the source address (DNS name, VPN user, internal / VPN / external, country and provider for external ones) and whether it came through a jump host (`root_audit_jump_hosts`: IP, CIDR or name pattern). Tiles (active, in 24 h, persons, external entries, unknown keys, password logins), grouping by person / host / source, filters and search. "All sessions" opens a sub-window over the entire history with filters, pagination and CSV export (`/api/root_audit/history`).
- Fix: editing an action's command after writing failed on a missing import.

## v2026.12.090

- New listening ports: the issue text states who holds the port (process, user, systemd unit, "package service") when the agent (2026.12.040+) sends it.

## v2026.12.089

- Fix: the hover preview on the counts in the top bar sorted issues differently than the bar and the windows. RT tickets showed up under Log records and the RT preview reported "no active incidents". `/api/v1/issues` now carries the field `seznam` (security / root / agent / infra / rt) from a single sorter, and the preview sorts by it.

## v2026.12.088

- More generic examples in code comments and in `config.yaml.example`.

## v2026.12.087

- Fix of the regression from 085: a syntax error in `script-ui.js` after removing the old queue window knocked out the whole file, so the windows defined in it (AI window, settings and others) did not work in the UI. A new test `test_js_syntax.py` checks the syntax of all UI scripts (`node --check`).

## v2026.12.086

- Fix of the regression from 085: a model request without an explicit `max_tokens` gets a cap again (the context size). Without it, a small model on CPU generated endlessly and the AI analysis ended with an error after 180 s.

## v2026.12.085

- **AI only through the OpenAI interface.** Sentinel calls the model through a single path: `/v1/chat/completions` at `ollama_url` (with `ai_gateway` to the AI gateway) and embeddings via `/v1/embeddings`. Removed: direct Hailo calls (branches in chat, analyses and the queue, the Hailo model switch, `/api/hailo-ollama/*`), embeddings on the AI HAT+ card, the native Ollama format (`/api/generate`, `/api/chat`) and launching the local `ollama` binary. Backend selection, the fallback path and backend quirks are in [sentinel-ai-gateway](https://github.com/foxik0070/sentinel-ai-gateway). The `hailo_ollama` and `ai_hat` sections are ignored and `--check-config` reports them as deprecated.
- Chat and file analysis always send the system and user messages separately. The fix proposal requests `response_format: json_object`.
- AI window: the queue and the knowledge base are permanently in tabs, the old separate windows are gone. The installer offers the AI gateway or a direct OpenAI API.
- Fix: `/api/v1/ingest/bulk` failed with a 500 error on every call (missing import).
- The RPM package also accepts Python 3.13.

## v2026.12.084

- AI window: the "Running" label for the gateway backends (the translation key collided with an existing one) and spacing in the error and fix-scope texts.

## v2026.12.083

- **AI gateway.** New section `ai_gateway` (`enabled`, `url`, `api_key`): Sentinel then sends all model calls, i.e. chat, analyses and knowledge base embeddings, to [sentinel-ai-gateway](https://github.com/foxik0070/sentinel-ai-gateway). Backend selection, failover, the queue and backend quirks (Hailo) are handled by the gateway. Without the section nothing changes.
- **AI window in the top bar** instead of the queue and knowledge base badges. Tabs: Overview (mode, gateway status and its backends: availability, running and waiting requests, average time, errors; AI behavior), Backend (enabling the gateway, address, key write-only, connection test with a model list; only the superadmin can change it), Queue and Knowledge base. The button shows the number of waiting requests.
- API: `GET /api/ai/overview` (admin), `POST /api/ai/gateway` and `POST /api/ai/gateway/test` (superadmin).

## v2026.12.082

- **More information about IP addresses.** After an address in issue and notification texts, for connected clients, active sessions and in the user audit, what is known about it is shown: the DNS name (PTR, verified by a reverse lookup — otherwise "PTR mismatch"), the VPN user derived from the name (`vpn-<login>.…`), the address type and, for public addresses, the country and ISP from the local GeoLite2. By default the DNS name is looked up only for internal addresses: a reverse lookup of a public address would end up at the attacker's DNS server (`ip_info.ptr_public` enables it). The UI does not wait for DNS, the lookup runs in the background; notifications look the information up immediately. Settings `ip_info` (`enabled`, `ptr_public`, `vpn_user_pattern`, `vpn_networks`) and `geoip_asn_db`.
- **Root accesses are visible to admins too** — counts in the bar, lists, overview, notifications in the Root category and new issues via Socket.IO. Until now only the superadmin saw them.
- **My servers in notifications.** Everyone sets in My notifications the servers they take care of (a name or a pattern, e.g. `web-*`) and, for each one, what they want to receive from it (categories, minimum severity); these take precedence over the default settings. For other servers, everything below High (or below Critical) can be suppressed. Critical reports always arrive unless they are turned off completely.

## v2026.12.081

- AI analysis: numbered sections of the answer ("1. What happened") are rendered as headings with their own number; previously each section after a paragraph started again from 1.

## v2026.12.080

- **Closing a window no longer logs you out.** The window history manager ("Back closes the window") could, when closing a window, call a step back one more than it had added itself, and the browser then left the application for the previous page — the login form. The step back is now called only when the current history entry is its own and no other step back is pending.
- **The AI analysis window is always in front.** Windows created at runtime stayed under the window they were opened from (the ordering manager watched only the windows existing at page load).
- **New look of the incident AI analysis:** labels with the issue, the log source and the duration, a waiting progress indicator, a readable answer (headings, bold text, code, lists instead of literal asterisks), actions Copy / Analyze again / Close.
- **`new_issue` event over Socket.IO:** a new issue is sent to logged-in clients (the ROOT channel only to superadmins) — so the application can notify even in the background.

## v2026.12.079

- Ingest from agents unpacks a gzip-compressed body (`sentinel_api.gzip: true` in the agent used to end with a 401 error).
- Removed remote sending of config to agents (`POST /api/agents/<host>/config`, the `config_update` field). The agent never accepted it and agent config is managed by the package and configuration management; it was just another way to blind an agent.
- Pinned python-engineio version (4.15.1) in the dependencies.

## v2026.12.078

- **Alert and HW devices do not close their own issues.** They send one event at a time, not the whole state; Sentinel nevertheless treated whatever was missing from the report as resolved, so the bridge heartbeat closed its earlier issues after three reports. Reports with `partial: true` or from a device of category alert/hw are therefore no longer evaluated.

## v2026.12.077

- **An agent that stopped reporting is an issue.** After the limit expires (default 180 s), an issue "Agent not reporting" is created in the Agents category with high severity and a notification is sent according to the filters; when the agent returns it resolves itself. Previously only the status was switched to OFFLINE. Agents with "ignore offline" and agents in maintenance are not reported.
- **A manual stop is recognized.** On shutdown the agent (since 2026.12.036) announces "stopping" together with the reason (service stop / system shutdown); the issue then distinguishes a manual stop from disappearing without a goodbye (crash, network, powered-off host). A restart during a package update returns before the limit expires and reports nothing.

## v2026.12.076

- **Swagger UI (`/api/docs`) finally shows something.** The specification `/api/openapi.json` is assembled from the registered routes, so it matches the actual API and version. The previous hand-written file had become outdated and was not even valid JSON.

## v2026.12.075

- **Socket.IO only after login.** The connection carries alert texts and private messages; until now anyone could connect, read them and join someone else's room. Now a valid session, an API key (the `X-API-Key` header or `auth: {api_key}`) or a username and password (Basic) is required; private messages can be sent only by an admin. Only requests from the same origin are allowed (`socketio_allowed_origins` for exceptions).
- **Root login overview** (`/api/root_audit`) only for admin, superadmin and the `read:root` key — the same as the ROOT channel. Until now a viewer could read it as well.
- **Autofix does not pretend.** A match with an "auto_execute" rule is only recorded and the action waits for approval (previously a simulation was written as "executed"). Old such records are relabeled to "simulated" once. An empty allowlist now lets nothing through. Manually queueing a proposal from chat asks for the target host (previously it targeted the Sentinel server).
- **Pattern Editor works:** an enabled custom pattern is matched against the log lines of its detector and, on a match, creates an issue in the chosen channel.
- **No third-party services:** the agent map has a bundled base layer (country outlines) instead of tiles from the internet, and the location is determined from the local GeoLite2 database (`geoip_db`) instead of sending agents' IPs to ip-api.com. Highlight.js, Leaflet and Swagger UI are bundled, CSP without CDNs.
- Fixes: the `notify: false` flag of a detector finally takes effect; "agent takes precedence" also works for built-in detectors; the aggregate audit (`/api/admin/audit_trail`) no longer ends with an error; the message about inbound webhooks advises the correct parameter.

## v2026.12.074

- Documentation on a phone: a readable Contents button, a light chapter panel, diagrams at a readable size with horizontal scrolling instead of shrinking to the display width.

## v2026.12.073

- The documentation has its own sans-serif font (previously it inherited the UI's monospace font), a light chapter panel and scrollbars, indented lists.

## v2026.12.072

- **Built-in documentation in a light modern look** — a light background even in Sentinel's dark theme, more readable typography, color-coded notes (info / tip / warning / danger), tiles on the start page.
- **Diagrams in the documentation** — `mermaid` blocks are rendered as diagrams (data flows, issue lifecycle, notification decision-making). The library is bundled locally and loaded only when the page needs it.

## v2026.12.071

- **The issue card shows severity and the full text.** At the start of the card is a severity label with an icon and text (Critical / High / Medium / Low) in the severity color and a left stripe of the same color; next to it a neutral category label (Security, Agents, Maintenance, Prediction…). The issue text is no longer truncated to 120 characters ("…"), long lines wrap. RT tickets and new items in the overview also have the full subject.

## v2026.12.070

- **Predictions also for infrastructure sensors** (metrics outside agents). Raw telemetry is kept only for days, so there was no data for a trend — now **daily summaries of all sensor metrics** are stored (365 days, backfilled once from the data that already exists). The Predictions & Trends window has a **Agent hardware / Infrastructure sensors** switch.
  - What each metric is and how it is grouped is determined by **rules in the config** (`metric_kinds`: pattern → `drop_bad` / `rise_bad` / `trend` / `ignore`, optionally a unit and a change threshold; `metric_groups`: pattern → group name). Without rules, only the change is tracked.
  - **What will happen** for `drop_bad` / `rise_bad` metrics: "outside the normal range" or "will fall/rise outside the normal range in ~N days". The normal range is **derived from history** (5th–95th percentile of daily averages, starting from 14 days) — no manual limits.
  - **What is changing** compared with last week for all metrics (default ±10 %, or `change_abs` / `change_rel` in a rule). Zero (unconnected) and **frozen** sensors — the same value and significantly fewer samples than usual — are excluded.
  - New predictions are issues in the **Prediction** category (evaluated once per hour).

## v2026.12.068

- **The overview has an RT tickets tile** — the number of critical ones (past SLA or with high priority) out of the total; a click opens the RT list. Since v2026.12.066 RT tickets are not in the Critical tile (the incident window does not show them), so they were missing from the overview entirely.

## v2026.12.067

- The overview does not count satellite devices (alert, hw) among agents — the same as the agent list ("5/13 offline" versus "5 of 12").

## v2026.12.066

- **Numbers in the bar, overview and windows match.** Every place sorted issues its own way: the overview counted RT tickets among incidents (123 critical lit up, the window showed nothing), the bar counted maintenance from agents among agent reports (13, in the window 4). Now a single function decides (`kanaly.seznam`); maintenance and predictions from agents are in the agent list, RT only in RT.
- **Overview and chat separated:** tabs Overview / Chat. The overview has its own scrollbar and does not jump on load; a new chat reply shows as a badge on the Overview tab, and sending a message switches to the chat. The last tab is remembered.
- **Concise overview:** "Since last visit" and "Hosts × categories" as a single row with counts, details in a window on click.
- "Resolved in 24 h" opens the history of issues resolved in 24 h (previously an empty window of active ones). "Agents offline" opens the list with the offline filter.
- The agent list says "Showing 8 of 13" when a filter, search or collapsed group hides something, with a Show all button.

## v2026.12.065

- **History of sent notifications.** Sent messages used to be stored nowhere, so it was impossible to verify afterwards what arrived to whom or why something did not arrive. The notification window has an **Sent notifications** button: time, recipient, destination (e-mail, Home Assistant, Teams), kind (incident, daily summary, reminder of ignored, detector message), category, title, text and result including the error. The actual sending is recorded (including grouped messages and every attempt of the retry queue). An admin sees their own messages and the instance channel, a superadmin sees everything. It is kept for 30 days in its own file next to the main database, so that writing never slows down saving issues.
- The notification window has a label for the Prediction category.

## v2026.12.064

- Collector duplicates that were already created are resolved by an hourly cleanup (and a minute after startup). Collector detectors do not save an unchanged issue again, so the suppression from v2026.12.063 did not reach old records.

## v2026.12.063

- **No agent × collector duplicates — the agent is the primary source.** A restart, an update, a full disk, failed services, temperature and ports were reported for the same host by both the agent and the collector, so two cards were created for one thing. An issue from the detectors in `agent_primary_detectors` (default audit, capacity, services, temperature, port) is not created for a host with an agent that reported within the last `agent_primary_minutes` (30), and an already created one is resolved. When the agent falls silent, the collector reports again. System log errors and availability (ping) remain — the agent does not cover those.

## v2026.12.062

- **Prediction notifications — a new "Prediction" category** (disks, wear, trends). By default they go into the daily summary like Maintenance; whoever wants them immediately switches the category to "On". Prediction issues come from the same calculation as the Predictions & Trends window (previously different code with different rules), have a severity according to the forecast (high within 7 days or growing sectors, medium within 30 days, otherwise low) and a text in the user's language. In lists they are among the agent records.
- Predictions & Trends window: title without "(last 24h)", human-readable SMART and ECC metric names, percentages always on a 0–100 axis (a stable disk no longer looks like steep growth), unchanged metrics only as a row instead of a chart.
- "Added in a week" is computed from the last value at least 7 days old — with gaps in the data the increase is not missed.

## v2026.12.061

- **New Predictions & Trends window.** Previously only a list of hosts with collapsed "stable metrics" for 24 h and no forecast. Now from daily hardware summaries (180 days):
  - **What will happen** — forecasts sorted by what comes first: disk full in N days, end of SSD life, growing bad sectors, growing corrected memory errors. Each has a sentence, severity (icon + text), a minigraph and the confidence of the estimate based on the number of days of data.
  - **What is changing** — a marked shift compared with last week (disk usage, temperature, SSD wear).
  - **Stable only as a summary** — one row instead of a collapsed section for each host; filter by host and by horizon 7/30/90/365 days.
  - **Host detail** — metric charts for 7/30/180 days with a dashed forecast into the future and a tooltip.
  - While there is little data (less than a week), the window says so and does not guess.
- New APIs `/api/predictions/overview` and `/api/predictions/host`.

## v2026.12.060

- **Failed units by severity:** text for the new report of agent 2026.12.031 — "Failed systemd units — high: munge.service; low: dnf-makecache.service. The cause is shown by: systemctl status munge.service". The issue severity is the highest of the units, so a routine task alone (dnf-makecache) arrives as low.

## v2026.12.059

- **The card shows how long an issue has lasted** ("lasting 16 days", the time of first occurrence in the bubble) instead of "×23967" — the count grew with every agent confirmation, so it said nothing.
- Older unusual temperatures have the real host as their host, not "Hardware" (one-time data fix).
- Decimal comma in Czech texts for percentages, degrees and volts.

## v2026.12.058

- **Fixed "recurring" issues.** Recurrence was computed from confirmations — the agent confirms an issue every minute, so every ongoing issue got the #recurring label and high severity after three minutes (on a larger instance 180 out of 180 active, with 2 truly recurring). Now an issue is recurring when it arises again and was resolved at least twice in the last 24 h; the severity does not change as a result. A one-time migration deletes the false labels and restores the severity of issues that had it raised only because of this.
- **Understandable unusual values:** "Temperature on proxmox02 is 67 °C, usually around 58.5 °C — significantly higher than normal. This is an unusual trend, not a limit being exceeded." instead of "Hardware: Unusual value proxmox02: 67.00 ↑". The issue shows the real host, not the metric category.
- **Texts for all frequent reports** based on a review of all issues over 30 days on both instances: Icinga/Nagios check outputs, port changes, failed services, disk capacity, availability, restart, old agent report shapes; awkward sentences fixed (a command with a specific unit, sector types, Czech in counts, port list).
- **The notification title says what and where** ("Temperature — proxmox02"); category and severity are at the end of the text.

## v2026.12.057

- **Agent cycle time:** a name ("Agent cycle time") and a Czech/English sentence for the new report of agent 2026.12.030, which measures how long one round of checks takes and reports when it exceeds the limit, including the slowest checks. The metrics `agent_cycle_sec` and `agent_check_sec:*` are not evaluated as unusual values — they fluctuate periodically and the agent reports slowdowns itself.

## v2026.12.056

- **Detectors without new data are reported** (`SENTINEL|stale_input`, infra, medium). The load check recognizes only a detector that did not load — not one whose data stopped arriving. After log collection was switched off, six detectors read the same files for two days and Sentinel reported OK. Now once per hour it is verified that at least one input log of every loaded detector changed within the last `input_stale_hours` (default 24). For a detector the threshold can be overridden by `stale_hours`; the value 0 turns the check off (sources that write only on an event). A detector that has no file yet is skipped.

## v2026.12.055

- **Teams: retry also for detector reports.** Messages that detectors send directly (`api.notify_teams`) were only logged and discarded on error — during the seven-minute outage on 4 Dec, 32 reports disappeared. They now go into the same retry queue as other notifications (further attempts after 30 s, 2 min and 5 min).
- **Connected clients without a request to a third party:** the window tried to determine the provider of clients' IP addresses by a request from the browser to ip-api.com. The Content Security Policy always blocked it (the feature never worked, it only caused console errors) and users' IP addresses would otherwise be sent to a third party. Removed, only the local network label remains.

## v2026.12.054

- **Log without repeated confirmations:** the agent confirms an active issue every minute and every confirmation produced an INFO-level line (tens of thousands per day on a larger instance). Now only a new issue or a change of state or message is logged at INFO; an unchanged confirmation goes to DEBUG.

## v2026.12.053

- **Human-readable detector names** on cards, in the incident detail, in the notification filter and in summaries (e.g. "Disk wear and sectors" instead of AGENT_SSD_WEAROUT_MONITOR), in Czech and English. A detector from another package carries its name itself (`display_name`) and can also supply its own understandable texts (`popis(zprava, jazyk)`).
- **Summaries in the user's language:** the daily summary and the summary of automatically resolved issues are built in the language from the notification settings.
- **Texts also for log detectors:** honeypot, fail2ban, host outage, system log errors, unusual metric values, service availability, login attacks.
- **Ignored issues:** the Ignored window shows the detector name, host, how long it has been ignored, whether the issue is still being reported and its latest text. Once a month a reminder arrives for issues that have been ignored for more than 30 days and are still being reported.
- **Fixed:** the "Stop ignoring" button stopped ignoring only in memory; in the database the entry remained and returned at the next synchronization.
- Notification filter: the Maintenance category offers "Daily summary" instead of the misleading "critical only".

## v2026.12.052

- Reassigning old maintenance records from the SECURITY category did not work: channels are in uppercase in the database and the migration looked for lowercase. Case no longer matters.

## v2026.12.051 — understandable reports and the Maintenance category

- **Issue texts in the user's language.** English agent messages ("Attackers plant these after CVE exploitation…") are converted into a short sentence what · where · what to do, in Czech or English. Notifications are sent in the language chosen in the notification settings (a new option), cards and the incident detail in the interface language. It also works for older agents; file changes from agent 2026.12.028 carry details (which keys, accounts or lines were added and removed, when and who was logged in).
- **Maintenance category.** Pending updates, the need for a restart, needrestart, unattended-upgrades, kernel CVEs and certificates are no longer a security incident. By default they go only to the daily summary until the user enables them. Open records are reassigned at startup.
- The notification title carries the category and severity in words (e.g. "Agents · medium") and an icon according to severity.

## v2026.12.050

- **Hardware wear trend.** Agents (2026.12.027+) send disk usage, SMART (reallocated and pending sectors, media errors, SSD wear), correctable ECC errors and CPU temperature every 10 minutes. Sentinel keeps a daily summary of them for 180 days (telemetry only days) and reports: a disk that, by the trend, will fill up within 14 days; an increase in bad sectors or ECC errors over 7 days; an SSD that will reach the end of its life within 180 days. The report carries an estimate and closes itself when the condition passes. The values are also visible in the host card charts.
- These metrics are excluded from anomaly detection (sigma): sector counters and disk filling are evaluated by the trend.

## v2026.12.049

- **Permanent config change instead of repeated confirmation.** When the same agent issue appears at least 3 times in 30 days, the incident detail proposes a specific change of `agent_config.yaml` (Ansible role variables) as a YAML snippet with a Copy button: allowed ports, ignored addresses for root, a service started by a timer, ignored failed units (including the defaults that the option replaces), exceptions for service accounts with SSH keys, the DNS test domain and temperature thresholds. The rules are fixed according to the format of agent messages, without AI; nothing changes by itself. The data are taken from all occurrences in the window, not just the last one.

## v2026.12.048

- **Automatic fix proposals only where someone reads them.** Over a month more than a thousand proposals were created for ordinary incidents and none was approved — they expired. New option `auto_remediation_scope`: `critical` (default) proposes only for critical and security incidents, `all` restores the original behavior.
- **The same proposal is not repeated.** The duplicate check watched only a pending proposal; after it expired, a new one was created at the next occurrence (one node drain 171× in a month). For the same incident a new proposal is created no sooner than after `auto_remediation_repeat_hours` (24 h). This also applies to proposals requested directly by detectors.

## v2026.12.047

- A long list of incidents is displayed in batches of 50 cards with a "Show more" button. The number shown survives automatic refresh, a new channel starts again from 50. The severity and category filters count over the whole list; with text search batching is turned off so that a found card does not stay hidden.

## v2026.12.046

- Chat: at the top a shortened description of Sentinel Commander, under it the whole Overview and then the messages. The Overview used to hang above the chat with a fixed maximum height, so it was not fully visible and covered the greeting. Now it scrolls with the messages and returns to its place after the chat is cleared.
- Top bar: the button with the instance name leads to the Sentinel repository on GitHub. The documentation remains only under the book icon (two links to the same thing were confusing).

## v2026.12.045

- New option `lifecycle.sys_err_ignore_patterns_extra`: custom log noise patterns **in addition to** the default set. Until now the set could only be overridden entirely, so for the sake of a single pattern all the defaults had to be copied into the config.
- Ignored patterns are recomputed from the default set on every config load: a pattern removed from the config previously stayed in effect until restart.

## v2026.12.044

- Agent table: action buttons stacked under each other (the global button style is block), so the row was 90 px high and the Actions column fell out of the window. A shorter heading "Response".
- On a phone, agent cards were wider than the display (the general min-width rule for tables in windows) and actions stayed off screen.

## v2026.12.043 — UI stage 6: agents, grouping, PWA

- **Agent table:** columns Status, Version, OS, Incidents and Last response (relative, exact time on hover). The version is compared with the majority of the fleet: a different one is highlighted. Incidents show the count in the color of the most severe (ROOT only for admin). Sorting by clicking the header, search and quick filters All / Online / Offline / With incidents / Different version. On a phone rows turn into cards. The view settings are remembered.
- **Fixed:** the table header had one column fewer than the rows, so labels from "Reports" onwards sat above other columns' data. The CPU/RAM minigraphs were always empty (agents do not send these series), yet telemetry was downloaded separately for each agent because of them. The graphs are gone and the list loads with a single query.
- **Grouping by cluster** (or agent group), collapsible, with the number of online and incidents. It is not shown when there is a single group.
- **Install as an app (PWA):** manifest, icons and a service worker. The worker stores only versioned static files; never pages or API, so stale data cannot pass as current. Without a connection, a message that the server is unavailable is shown instead of an empty page.
- Event center: the browser does not render items outside the screen.

## v2026.12.042

- Ctrl+K opened both the older search and the new palette at the same time (two windows on top of each other). The shortcut now opens only the palette, `/` still works.
- Esc in an open window closed two layers at once (for example the host card and the palette under it). Now it closes only the topmost one.

## v2026.12.041 — UI stage 5: navigation

- **Ctrl+K palette** (also `/` or the magnifier in the bar, also on a phone): a single field for commands, hosts, incidents and documentation pages, controlled with arrows and Enter.
- **Host card** (from the palette, heatmap, incident detail): agent status, version, OS, group, AI sessions, active incidents and **24 h telemetry charts** for that host (`/api/host/<host>`). Agents so far send only some metrics continuously (temperatures, AI sessions); CPU/RAM/disk are reported only as an exceeded threshold.
- **Left panel as an icon bar:** a button at the bottom collapses the panel to icons with labels on hover, the state is remembered.
- **Event center:** filter All / Open / Resolved, unread highlighted, the unread count on the icon and "Mark all as read".

## v2026.12.040

- On desktop, the incident detail opened under the incident window — the panel is now placed above the topmost open window. "Delete all in category" is not shown in the list of all incidents.

## v2026.12.039 — UI stage 4: incidents

- **All incidents in one list** (left panel, a sheet on a phone, overview tile): filter by severity and category, count of displayed items, an empty state with "Clear filter" and **saved views**. Tiles and heatmap cells open the list directly with a filter. It also works in channel windows.
- **Detail in a side panel** (an icon on the card, "since last visit" items): text, category, detector, first/last occurrence, count and actions; the list stays visible. On a phone full screen.
- **Incident timeline:** creation, repetitions, confirmations, earlier occurrences and their resolution, comments, proposed and executed actions, fix attempts and autonomy interventions (`/api/issues/<key>/detail`).
- **Undo instead of confirmation:** ignore, resolve and delete without a prompt — the card disappears immediately, the action is sent to the server after 8 s and until then it can be undone. This also applies to the swipe gesture on a phone.
- On a phone the overview is collapsed to tiles by default.

## v2026.12.038 — UI stage 3: overview

- **Start overview** above the chat (collapsible, state remembered): tiles Critical, Security, Agents offline, Autonomy interventions / Resolved in 24 h and a trend of new reports per hour. A click opens the corresponding list. A single query `/api/overview`; severity is derived the same way as for notifications, ROOT is visible only to the superadmin.
- **Since last visit:** how many were added and removed and the most severe new items.
- **Heatmap of hosts × categories** with the worst severity (color + icon), the worst hosts at the top.
- **Smarter badges:** hovering (on a phone, holding) a channel badge shows the 5 most severe reports.
- **Connection status:** when the connection to the server is lost for more than 5 s, a bar at the top; after it is restored, a message and data reload.
- Phone: a long window title no longer pushes the close button to the next row.

## v2026.12.037

- Phone: the sheet started under the page header (title and first row hidden) — modals are above the header on a phone. Back closed a window created at runtime only on the second try (the first Back left the application).

## v2026.12.036 — UI stage 2: phone

- **Bottom bar** on a phone: Chat, Incidents (with the count and channel overview), Agents, Tools — all within thumb reach; the hamburger in the header is gone. The bar hides when the keyboard is open.
- **Modals as sheets:** full screen on a phone, a sticky header, a larger close button, content scrolls inside.
- **Back closes the window:** the system Back (Android, gesture, browser) closes the topmost window instead of leaving the application.
- **Gestures on issue cards:** swipe right = resolve, left = ignore; touch targets at least 44 px.
- **Chat:** quick commands in a single scrollable row, a more compact input.

## v2026.12.035 — UI stage 1: foundations

- **Toasts:** `showToast` did not exist at all — calls silently vanished or ended with a JavaScript error (~30 places). Now a single implementation in `script-base.js`: messages stacked, a type with an icon, an optional action (e.g. Undo), announced to screen readers. All 114 blocking `alert()` calls replaced with toasts.
- **Design system:** tokens (spacing, rounding, sizes, severity colors, 44 px touch target) and components `.btn`, `.field`, `.card`, `.chip`, `.sec-title`.
- **Severity** by color, icon and text (`sevBadge`) — it is not carried by color alone.
- **Times:** relative ("5 min ago") with the exact time in the title, refreshed automatically (`timeHtml`).
- **Modals from the keyboard:** Esc closes the topmost window with its own button (it also stops refreshing), Tab stays within the window, focus returns after closing.
- **Accessibility:** visible focus when using the keyboard; contrast of all themes verified against WCAG AA (muted text fixed in the dark theme and in sepia).
- **Follow system:** a new default theme preset for accounts without their own choice — light/dark according to the device, changing live. It respects "reduce motion".

## v2026.12.034

- The standalone documentation website was removed — the documentation is only built in (the `sentinel-docs` package). `documentation_url` is empty by default, so the documentation window no longer links to a nonexistent site.

## v2026.12.033

- **Daily notification summary.** A detector in "What I receive" has a fourth state *Daily summary*: ordinary reports are collected and once a day (config `notify_digest_hour`, default 8:00) one message arrives with counts per detector and the latest example. Critical goes immediately anyway. Useful for expected events (honeypot, fail2ban). If sending fails, the items stay in the queue for next time.
- **Telemetry: normal ranges.** A value within a metric's absolute normal range is not an anomaly even if it statistically deviates from the average. Default: mains voltage 207–253 V (230 V ±10 %) — previously 45 of 62 anomalies in a week were a normal voltage. Config `telemetry_normal_ranges`.

## v2026.12.032

- **Appearance per user.** In the user menu "Appearance": presets Dark, Light, Midnight, Terminal, Sepia and High contrast and custom colors (accent, background, panels, text, muted text, border, fields, cards) with a live preview. It is saved to the account on the server, so it applies on every device; the server embeds the theme directly into the page, so the default does not flash on load. Only hex notation and known variables pass into the CSS.

## v2026.12.031

- "What I receive": the button in the settings modal saves immediately — previously "Save" in the panel was also needed, and without it the choice was silently lost.

## v2026.12.030

- **"What I receive" — a clear notification modal.** Every category and every detector (including agent parts) has three states: *On* (according to the minimum severity), *Critical only* (the default for unselected — critical does not get lost) and *Off* (nothing, not even critical). Turning off completely is a conscious choice for a specific item. Previously a detector could only be muted and critical always passed through — that is why, for example, Icinga from work, which has its own alerting and reports CRITICAL often, kept arriving.

## v2026.12.029

- **Phone:** the user menu slid off the screen (the tools wrapped to the left, the menu was anchored to the right). Now it spans the full width under the button, and the tools stay in the first row on the right.
- **Documentation on a phone:** a "Contents" button with a label, the menu as a slide-out panel over the text with dimming (it shows itself on first open), smaller font in code blocks.
- **Errors after development (a pass through all captures):** LDAP was not re-initialized after a config reload ("Working outside of application context" — the watcher thread has no application context); the self-check filled the log with the InsecureRequestWarning warning every 30 s (~2,900 lines per day); `dnspython` was missing from the dependencies, so DNS checks in the package did not run; ignored `imklog` noise in LXC and the systemd warning about the intentional 0640 permissions of the Sentinel units.

## v2026.12.028

- Top bar: status badges are no longer clipped at the start on overflow (centering via margins instead of `justify-content: center`). Below 1300 px the status goes to a second row spanning the full width, and on a phone the fade at the edge hints that the row continues. Verified at widths 1920–412 px.

## v2026.12.027

- **Notifications are grouped.** For each personal target (user × HA/e-mail) the first message goes out immediately, further ones within 2 minutes are collected and sent as one ("📦 N reports"). Critical ones go instantly, but at most 3 per window — even a wrongly marked flood gets grouped. Reports are not grouped.
- **Top bar in three zones in one row:** identity on the left, status badges in the middle, on the right the event center, documentation and the user menu (role, settings, theme, language, browser notifications, sound, logout). On a phone the status with the clock goes to a second row, which scrolls sideways instead of wrapping.

## v2026.12.026

- Documentation: a chapter panel next to the text with the currently read chapter highlighted (collapsed above the text on a phone), a notice when a page is not translated and is shown in another language, and a direct link to a chapter `#docs/<page>:<chapter>` (can be sent, survives page reload).

## v2026.12.025

- Translation: the greeting and the hourly summary in the chat are redrawn after switching language; the last Czech texts in Server info and "Stable" in predictions were added (found by walking through all modals in English).

## v2026.12.024

- **The whole UI in Czech and English.** About a thousand hard-coded Czech texts (template, scripts, issue cards assembled by the server) go through translations; ~1,000 keys were added. HTML from the server carries `data-i18n` with the Czech text as a fallback and is translated in the browser upon insertion. Switching language immediately redraws lists. The test `test_i18n_klice` ensures every used key exists in both languages and the variables match.
- **Built-in documentation.** The book icon in the header (and the instance badge) opens a modal with a menu, full-text search, images and tables in the UI language. The source is the `sentinel-docs` package (`/opt/sentinel-docs`), the menu from its `mkdocs.yml`. Path `docs_dir` in config.yaml. A standalone documentation website is no longer needed.
- **Home Assistant only through a webhook, without an access token.** A long-lived token cannot be restricted in HA and gave the Sentinel server full control over the HA user. Now `/api/webhook/<id>` is called — whoever obtains the ID can only trigger a single automation. Stored tokens are deleted once at startup and HA is turned off for the affected accounts until they enter the webhook ID. A guide with the automation YAML is in the notification settings. Sending does not follow redirects.
- The default notification categories are `security` and `autonomy` — root sessions are an audit record, not a reason to wake up a phone. Whoever wants them enables them.

## v2026.12.023

- Fix: the RT table did not show a link to RT. `get_active_issues` returns `rt_url` directly in the item, not in `details`.

## v2026.12.022 — RT tickets as a table

- RT tickets are no longer full issue cards but a compact table (`rt_view.py`):
  - **summary:** ticket count, unassigned, past SLA, new and oldest;
  - **filters:** queue, status, "unassigned only", "past SLA only" and search in the subject, owner and number;
  - **ticket row:** number with a link to RT, status, queue and subject, owner, age and SLA (exceeded in red, otherwise the remaining time);
  - **sorting:** tickets past SLA first, then by severity and age;
  - the full card with actions expands on a click on the row;
  - on a phone the subject has its own row.

## v2026.12.021

- Autonomy: the interval between updates of a single host is also checked right before launch. A host queued twice (two reports) used to be updated twice in a row.
- Autonomy: hosts above the batch cap (`max_hosts_per_run`) are returned to the next batch. Previously they were only logged as "deferred" and lost.

## v2026.12.020 — API security, forensics

- **Security: the shared registration token could be used to impersonate any host.** For an already registered hostname its stored token was substituted and verification passed. Anyone who knew `auto_register_token` (it is in the config of every agent) could send data for any host, e.g. "OK", and thereby close real security issues. Now the shared token registers a new host and issues it its own token (`issued_token` in the response, the agent stores it since 2026.12.016). For a registered host the shared token is valid only until it first reports with its own token (new column `agents.token_issued`). Registration with the shared token verifies the hostname format.
- **Security: `/api/patterns/test` removed.** It ran an arbitrary regular expression from anyone logged in, even viewers, without limits (ReDoS). The Patterns tab is no longer in the UI.
- `/metrics`: the Prometheus token is compared in constant time.
- **Forensics:** a custom from–to window (`since`/`until` in the API, limits all sources from above too), window statistics (hosts, actors, warnings, histogram of events over time) and tabs side by side instead of stacked.

## v2026.12.019

- Fix: the *Detectors* window opened under the notification window it is launched from.

## v2026.12.018

- **Detectors in personal notifications:** for every category in *My notifications* there is a *Detectors* button with a switch for every detector that reported something in the last 30 days (e.g. root login only for the record). A disabled detector sends no ordinary reports; records are still stored.
- **Critical always arrives:** it passes even through a disabled category, a disabled detector and quiet hours. Only visibility (ROOT only superadmin) and the host restriction apply. The "critical in quiet hours" option is gone, critical now always passes in quiet hours.
- Fix: the summary of automatically resolved security issues was never sent. The channel was read from the key `AGENT|host|plugin` (the third part is the plugin) and the row in `problems` was already deleted. The channel and duration are now taken from `issue_history`. Only an issue that lasted at least 10 minutes goes into the summary, not a flapping one.

## v2026.12.017 — public status page

- **`/status` rewritten** (new module `status_page.py`, plus `/status.json`). It shows only non-sensitive data: the overall status and the status of categories (infrastructure, monitored hosts, security) by the highest severity, counts by severity, agents online out of the total, unavailable ones, the time of the latest data and a 24 h trend (new and resolved, an hourly chart). CS/EN (`?lang=`, otherwise according to the browser), light and dark mode, phone, refreshed every minute.
- Fix: the page called the nonexistent `state.get_agents_health`, so it always showed 0 agents. It summed all issues into a single number (it was constantly red), showed the process uptime as "uptime" and disclosed the version and host names. Now it does not show host names, addresses, report texts, versions or the ROOT and RT channels.
- Left panel: quick actions take the full height (the space after the log groups used to stay empty).

## v2026.12.016 — clearer left panel

- **Quick actions in groups** (expandable, state remembered): Incidents, Security and audit, Infrastructure, Automation and AI, Tools.
- **Log groups** no longer take up space in the left panel. They are behind a button in Infrastructure and open in a modal window that closes itself after an analysis is launched.
- **Correlation** moved to *Audit and forensic analysis* as *Comparison with the attack timeline*.
- Removed from *Monitoring & Tools*: Compare, Plugin statistics, Changelog, Graph, Config diff, Map, AI Trend, Capacity, Comparison, Patterns, Suppression, Runbooks, Dep Graph, Wiki. What remains is Agent Health, Alert Timeline, Analytics, Maintenance Windows, KB, History and False Positive.

## v2026.12.015 — Autonomy

- **Autonomous reactions** (`autonomy:` in config.yaml, off by default). Unless enabled, nothing is launched autonomously and the *Autonomy* menu item is missing.
- **Updates as a reaction to a security report** (`SEC_UPDATE|…`, `agent_security_vulnerability_scan`): Sentinel runs `/usr/local/sbin/sentinel-update` on the host over SSH (new `deploy/sentinel-update`). All packages are updated, without a restart, and the `sentinel` user has sudo only for this script. Reports are collected into a batch. Each host is updated at most once per `cooldown_hours` and can be excluded via `exclude_hosts`. After startup, already active reports are also queued into the batch.
- **A new notification category "Autonomy"**: an update batch goes as **a single message** for all servers (number of packages, errors, who needs a restart). For users who have security enabled, the category is turned on automatically.
- *Autonomy* in the menu: a history of interventions with their output.
- **BEHAVIOR CHANGE:** a one-off automatic fix (service restart, `mount -a`) is now launched only with autonomy enabled. Previously it always ran, because the code did not read `auto_remediation_enabled`.
- *Actions & AI Proposals* is shown in the menu only with `auto_remediation_enabled: true` (default state unchanged).

## v2026.12.014

- **Only critical incidents are confirmed manually.** A lapsed security issue with low, medium or high severity resolves itself, for example when the agent reports that updates are installed. Previously every one waited for manual confirmation. At startup, those that are already hanging this way are also resolved once.
- **Automatic resolutions arrive as a single summary message** for all servers (a 10-minute window), not as a separate notification per server.

## v2026.12.013 — per-user notifications

**BEHAVIOR CHANGE — read before upgrading.**

- **Each user sets up their own notifications** (roles admin and superadmin): Notifications → *My notifications*. Targets: their own Home Assistant (address, notify service, token) and e-mail. Filters: categories (security, root, agents, infrastructure), minimum severity, quiet hours with an exception for critical, and hosts/clusters (patterns, e.g. `login*`). Subscription to reports (daily, weekly, AI overview) delivered by e-mail, or to HA. A user receives only what they are allowed to see in the UI (the ROOT channel only superadmin) and the role is verified on every send.
- **The Home Assistant token is stored encrypted** (Fernet, key from `/var/lib/sentinel/secret_key`) and the API never returns it. New dependency `cryptography`.
- **A single sending path** (`notifier.notify`): new issue, agents, reports and escalations. Previously there were two paths, so a security incident from an agent reached HA **twice**, and a third path (`notifier.py` with 13 channels) was never called at all.
- **The global Home Assistant from `config.yaml` is converted on first start** to a personal target of the first superadmin (security and root categories). The `homeassistant` section in the config is then no longer read.
- **Removed channels:** Slack, outgoing webhook (including the issue lifecycle webhook), PagerDuty, Opsgenie, Grafana annotations, ntfy, Gotify, Telegram, Discord, Matrix and the global HA including the HA action. Their keys in `config.yaml` do no harm, they are just ignored. `api.notify_webhook` remains for detectors as a function that does nothing. Inbound webhooks (Grafana, Alertmanager, Zabbix) unchanged.
- **Instance channels remain:** Teams (categories from `notify_channels`) and MQTT. SMTP is an instance server for personal e-mails, set by the admin.
- Global channel switches (`notify_channel.*`) and the HA integration switch are gone. They applied to everyone, so whoever toggled them toggled them for others. That is how mobile notifications were unnoticeably turned off on rpi5.

## v2026.12.012

- Fix: on desktop the icons after the clock disappeared from the header — language switch, settings, theme, notifications, sound, event center and logout. The bar scrolled horizontally with a hidden scrollbar, so it was not apparent they were there. The bar now wraps and the header grows.

## v2026.12.011

- Phone (~360 px): the clock with the date has its own row in the header. Previously the "badges icon only" rule hid it entirely and an empty frame remained.
- The page is no longer wider than the display: `#chat-panel` is a flex item and without `min-width: 0` wide content stretched it to ~490 px. The query row wraps on a phone (the field and send button on top, secondary buttons below it), the role in the badge is shortened to an icon.
- Issue card on a phone: actions under the text, without a drag handle. The text used to break by words into a narrow column.
- Fix: the AI notification claimed "processes were terminated" even when the reaction ran only as a dry run (dry_run). The `acted` flag is now set only on an actual intervention.

## v2026.12.010

- Example addresses and names in comments and tests replaced with neutral ones. No change in behavior.

## v2026.12.009

### Fixed
- **A comment with the model's analysis was displayed in full in the card** — hundreds to thousands of characters covered everything else. A comment longer than 160 characters is now collapsed to a preview with the option to expand; a short one stays inline.
- **An expanded comment closed by itself after 3 seconds.** The incident list is redrawn every 3 s and the refresh remembers state only for elements
  `details[data-group-key]`. A collapsed comment did not have that key, so
  the refresh closed it. The same trap was already hit with a comment being typed (v2026.11.008)
  and with the action menu (v2026.11.014) — so a test now guards it, which
  goes through ALL `<details>` rendered into the card and requires the key.
- **The list of captured records** had the same defect and closed the same way.

## v2026.12.008

### Fixed
- **The analysis window broke the interface.** It was built the wrong way round: `.modal` is
  in this UI THE BOX ITSELF, not an overlay, and `.modal-box` does not exist at all.
  The window therefore did not stand across the screen but in the normal document flow —
  it pushed the chat away, pushed the list below it and anchored itself bottom right. Now
  `.modal-overlay > .modal` like the other windows, i.e. centered, closed
  by clicking outside and by the icon. The same fixed for the correlation window.

## v2026.12.007

### Changed
- **The forensic list has a column header and no longer overflows.** There were five
  unlabeled fields (when, kind, host, who, detail), so it was impossible to tell
  what each meant or what "—" in an empty one stands for. The columns also had a fixed
  `min-width` without wrapping, so on a narrower screen the row overflowed.
  Now a grid with a sticky header; below 1100 px the "who" column gives way
  (it is usually mentioned again in the detail), below 760 px the row wraps.
- **Severity does not rest on the left stripe alone** — a colored dot by the time was added.
  A thin edge is easy to overlook.

## v2026.12.006

### Fixed
- **"Analyze with logs" ended with `_analyzeIssue is not defined`.** The code was
  deployed, but the service was NOT RESTARTED after the package upgrade, so the old process
  kept running and the old minified JS bundles were served. The fix is
  in the packaging: `postinst`/`%post` now does `daemon-reload` and restarts
  the service if it is already running or enabled. A first installation does not start the service.
- **The result of the analysis went to `alert()`.** It was not read paragraph by paragraph, and until
  it arrived, the click did nothing for minutes. The modal now opens IMMEDIATELY, shows the
  elapsed time and then the result split into paragraphs and bullets, including which
  log was used. Errors are printed in the modal, not in a system dialog.
- **The date and time in the header overflowed off the screen.** The row of badges
  scrolls horizontally with a HIDDEN scrollbar, so whatever did not fit vanished
  without a trace. The clock now yields in stages (first seconds, then the date)
  and on narrow screens the row wraps instead of overflowing. The full value
  remains in the tooltip.

### Changed
- `ANALYZE_LOG_CHARS` (default 3000) — how many characters from the end of the log go to the model.
  A lower value on purpose: on a weak backend a longer prompt means minutes
  of waiting and the action seems broken.

## v2026.12.005

### Added
- **"Mark as resolved" button** on an incident. WHO and WHEN is recorded,
  the incident disappears from the reports and moves to history. It differs from ignoring:
  when the problem persists, the detector creates it again — ignoring is for permanent silence.
  It is first in the menu, as the natural end of an incident.
- **"Analyze with logs"** — the incident goes to the model INCLUDING the end of the log it
  points to. From the summary line alone it is often impossible to tell what happened.
  The result is stored as a comment so it does not end up only in the window.
- **Correlation of a foreign timeline** (`timeline_match`, the Correlation button):
  a report from elsewhere is uploaded, addresses, accounts, nodes, key fingerprints
  and times are extracted from it and compared with the root audit, API audit, issues, history
  and sessions. **The NO MATCH indicator is reported separately — it is a gap
  in coverage, not good news.** A private address is marked as probably
  mistranslated NAT, not an attacker.

### Fixed
- **The year was missing in the timeline.** `.slice(5,16)` of an ISO string produced "06-04
  06:57", so under a December incident a June date shone without
  explanation (tags hang on the key, not on the occurrence, so an event can be
  older than the occurrence). The time is now formatted via `fmtTs`, which converts
  the zone — slicing an ISO string showed UTC as local time.
- **It was impossible to tell who reports an issue.** For cluster grouping `host`
  is the CLUSTER name; the only pointer to the node was the log name, which
  was not displayed. The records table now shows the source, the time of the last
  occurrence and a column header. The detector writes `types`, the card read `type`,
  so the type column stayed empty.

## v2026.12.004

### Fixed
- **Access from the host itself does not create a security issue.** A report
  "from: 127.0.0.1" points to no one in particular and own traffic
  (internal checks, scripts, a reverse proxy without `X-Forwarded-For`) would
  ring constantly. The RECORD however remains in the security log and in the audit, so
  after poking around from inside the host there is a trace — and it cannot be bypassed with a tunnel.
  Switchable via `alert_loopback`.
- **A failure of the API call audit no longer stays silent.** The failure was written to nothing,
  so an audit that stopped recording did not report it. An audit that
  is silent about its own failure is worse than none: people rely on records
  that are not being created.

## [2026.12.003] - 2026-12-01

**Summary:** The forensic view lost the entire history on every log rotation.

After a rotation it showed **zero automatic reactions**, even though there had been dozens the day before. Cause: only the current file was read, and after rotation it is empty — everything lay in `security.log-YYYYMMDD`.

Now **rotated** files are read as well, including compressed ones, starting from the newest and with a cap across files. Rotation is normal operation, not an exception.

Verified against live data: from 92 lines the volume read rose to 6,615 and 6 records of automatic reactions that were missing from the view were found.

Tests 1,483 → **1,505**.

## [2026.12.001] - 2026-12-01

**Summary:** An AI finding on a host is shown prominently in the UI and is also written into the chat.

The agent can detect AI processes and now also react to them. Via `new_alert`, however, such a finding would **blend in with an ordinary report**, and it is something a person should see right away.

### A dedicated event

Ingest sends `ai_alert` separately, only for `agent_ai_session_monitor` and `agent_ai_response` and only for a status other than `ok`/`resolved`. It carries `acted`, so the UI can distinguish **found** from **acted on** — these are not the same thing and should not look the same.

### In the UI

A prominent full-width bar in the color of the fault, with the host, time and message, which can be dismissed. A toast. And an entry **in the chat window**, so it stays in history even after the bar is closed.

The same finding is not repeated on every agent report — only once per ten minutes per key.

### Escaping

The message from the agent is **untrusted text**: it comes from a host where the user can influence it through a tool name or a command line. It is therefore deliberately **not inserted into the chat via markdown** (`_mdRender` would let HTML through) but as escaped HTML. A test ensures that every field from the agent goes through escaping and that it does not get into the chat via `appendMessage`.

Tests 1,432 → **1,447**.

## [2026.11.031] - 2026-11-30

**Summary:** A screen for cluster nodes — a badge in the header and a modal with states per cluster.

Complements the ingest from v2026.11.030. There was already somewhere to store the data; what was missing was a place to look at it.

### The badge and the modal read the same numbers

The badge carries the **number of faulty** nodes (`faulty/total`), because that is the number you can do something with. The modal takes the same numbers from `/api/overwatch/summary`, i.e. from the **same aggregate** — it deliberately does not sum the rows it downloaded.

This is not cosmetic: this is exactly how the security incidents badge once diverged from its modal. The badge counted from the full table, the modal from a capped selection, and a different number lit up in the header. A test holds this structurally, not just by agreement.

Until overwatch sends anything, the badge is **not shown** — an empty zero would look like a fault.

### An inventory, not a list of faults

The modal also shows healthy nodes, because that was the whole point of choosing a table. Tiles per cluster carry `faulty/total`, color is only an addition — **the cluster name is always spelled out**, so identity does not rest on color.

An expanded cluster survives refresh (`data-group-key` + state), just as AI session groups and issue comments already do.

### Escaping

`uzel`, `stav` and `duvod` go into HTML only via `_escape`. `duvod` is text from SLURM that cluster administrators write into it (`scontrol update … reason=…`), so its content is determined by a person on the other side. The free-text guard in the UI is extended to `duvod`.

Both new guards are verified by mutation: they fail after removing the escaping and after swapping the source of the numbers.

Tests 1,421 → **1,432**.

## [2026.11.030] - 2026-11-30

**Summary:** Ingest of reports from the new component `sentinel-overwatch`, which reports cluster state from a management node.

Until now the cluster state was obtained by a double SSH hop: from the monitoring server to the management node and from there `ssh <node> <command>` onward. Overwatch runs on that management node and reads everything locally, so it needs no SSH at all.

### The inventory has its own table, not issues

`overwatch_nodes` holds the cluster nodes and their states, **including healthy ones**. If the state were sent only as an issue, healthy nodes would be nowhere — status `ok` goes through `mark_resolved` and nothing remains of it. It is the same limitation the AI sessions overview ran into.

The identity is `(cluster, node)`, both columns `NOT NULL DEFAULT ''`: two `NULL`s are not equal in a UNIQUE index, so a node without a cluster would not be deduplicated and every report would add a row. A repeated report only updates the existing row.

A node that is missing from one snapshot is **not deleted**. For sessions closing makes sense, because the process ends; a node does not vanish from a cluster just because one report did not mention it. Vanished nodes are handled by retention based on `last_seen` (14 days, `overwatch_node_retention_days`).

### Findings take the usual path

Faults are created via `save_problem` as `OVERWATCH|<cluster>|<key>`, so channel assignment, ignoring and repeat suppression apply to them.

Overwatch sends **only faults**, so the disappearance of a finding is the only signal that the problem ended. The report therefore also carries a list of the **areas** it evaluated and closes only within them — otherwise the fast lane (5 min) would close findings of the slow one (30 min) merely because it did not mention them.

### Authentication

The token is verified against the agent table (`verify_agent_token`), so revocation stays in one place. Preferably from the `X-Overwatch-Token` header, in the body for reporters that cannot set headers.

The read endpoints `/api/overwatch/summary` and `/api/overwatch/nodes` require login; the inventory is an infrastructure overview, so a viewer may read it as well.

Tests 1,399 → **1,421**.

## [2026.11.029] - 2026-11-30

**Summary:** Text from a monitored host was inserted into HTML without escaping in one place.

Fields such as `last_line` carry content **from the monitored host** — file paths, command lines, log lines. A user on that host can influence them; it is enough to name a file so that the name contains HTML.

In the issue dependency list `host` and `last_line` were interpolated **without** `_escape`, even though elsewhere in the same file they are escaped. Fixed.

I also went through the other candidates and the rest is fine: AI session command lines are escaped, the issue summary for a model query is **text**, not HTML, and messages from the configuration are inserted via `textContent`.

### A guard that is targeted

`tests/test_ui_escaping.py` guards only fields with **free text** (`last_line`, `cmdline`, `subject`). A naive scan of all fields gives hundreds of false findings — the hostname is validated on the server, URLs go through `encodeURIComponent`, i18n texts are static — and the real finding gets lost among them. That is exactly what happened: the one unescaped listing was not visible among them.

The test also handles nested template literals, where the `${...}` capture stops at the first `}` and does not see the escaping further along the line. Verified by mutation: the test fails after removing the escaping and passes after restoring it.

Tests 1,372 → **1,376**.

## [2026.11.028] - 2026-11-30

**Summary:** The forensic modal did not refresh and it was impossible to tell how old the data it showed was.

### Live refresh with a status and pause

The modal loaded data on opening and afterwards only on a manual click. It was therefore impossible to tell whether you were looking at the state of a minute ago or an hour ago — and in an investigation that makes a difference.

It now refreshes itself and the header shows a **status**: a green dot and the time of the last load; the dot changes color while loading. A click **pauses** the refresh and resumes it; the pause is visible so it is not confused with nothing happening.

The interval is 15 s, so slower than in other modals, and deliberately: the timeline is assembled from five sources and a log file is read for it, so refreshing every three seconds would be wasteful with no benefit.

Three things to keep in mind with automatic refresh, all solved:

- **The interval is cancelled on close.** Without that it would keep querying even after the modal is closed.
- **The content is not wiped to a spinner on refresh.** A list flickering under your hand is worse than data fifteen seconds older.
- **The search view does not redraw itself.** The query is launched by the user and should not change on its own.

### Controls by view

The controls grew to six and some of them did nothing in a given view — for automatic reactions the filter and the grouping choice could be moved without any effect. Controls are now **hidden** by view, so only what affects the displayed data is visible.

In addition: the active tab is highlighted and has `aria-current`, empty states say what to try (a longer window, clear the filter) instead of just "nothing here", the footer description changes by view and **Esc closes** the modal.

### New tests

`tests/test_forensics_ui.py` verifies that the modal and its script match: every ID the script looks for exists in the modal, every handler the modal calls is defined, and every view has an entry in the controls table. This mismatch is silent — the element is not found, the view is not rendered and there is no error anywhere.

Tests 1,362 → **1,372**.

## [2026.11.027] - 2026-11-30

**Summary:** In dry-run mode it was not visible what an intervention would do and to whom. And the time was displayed in a foreign format.

### An unexecuted intervention said nothing useful

The intervention plan was written to the permanent history only for **executed** interventions. For unexecuted ones only the rejection reason remained, so the view essentially showed "nothing happened" — which is exactly the information that is useless.

In `dry_run` mode, however, an unexecuted intervention is **the only record of what would have happened**, and the whole point of that mode is to decide from it whether to turn it on. Without the account, trigger and steps it cannot be decided.

The plan is now written for an unexecuted intervention too: the playbook, trigger, account, the steps that would run, and the steps the plan skipped (for example when the user was not logged in, so there was nothing to block). In the UI an unexecuted one says **"would have"** instead of "steps", so it is clear at first glance that nothing happened.

The finding itself is also displayed — without it it was impossible to tell what it was about.

Older records do not contain the plan; the view accounts for that and does not fail on them.

### Time was formatted by the browser, not by the UI

`toLocaleString()` without a locale follows the browser settings, so a Czech UI could show an American format with AM/PM — and two different formats mixed in one table. The formatters and the clock in the header now use the UI language.

Tests 1,360 → **1,362**.
## [2026.11.026] - 2026-11-30

**Summary:** Repeated confirmations were flooding the permanent history. And the modal gained three tools.

### Repeats are now throttled

Every source cycle re-confirms an ongoing finding, and up to v2026.11.025 that meant another row in the permanent history. The records that matter — creation, going quiet, closing — made up a tiny fraction of the file and were practically impossible to find in it. The file also grew by an order of magnitude faster than necessary.

A repeat is now written only when the **text of the finding changes**, or **once per hour**. The evidence that the finding persisted is retained. Creation, going quiet, closing and automatic intervention are never throttled.

### Three tools in the Audit and forensic analysis modal

**Automatic responses** — a dedicated view of playbook interventions. It shows both executed and **rejected** ones, which is essential: in `dry_run` mode a rejection is the only record of what would have happened. Each entry shows the trigger, account, steps, rejection reason and the path to the unlock script.

Until now this information was not visible in the UI at all — the field was in the data, but the security history view rendered only the event type, key, host and message.

**Cross-source search** — enter an account, IP or hostname and the modal shows all occurrences across root sessions, issues, actions, logins, AI sessions and the security history, grouped by source. An investigation starts from a single piece of information, and until now it had to be searched for in each view separately, so a source was easily forgotten.

**Incident export** — a single file with everything for a given window and host: timeline, security history, interventions and summary. The existing CSV export covered only the currently open view, so the incident report had to be assembled by hand from several exports.

All three endpoints are admin-only.

Tests 1 344 → **1 360**.

## [2026.11.025] - 2026-11-30

**Summary:** An automatic intervention can be traced even when the issue no longer exists.

The agent can intervene on a security finding by itself (see the agent documentation). When it does, the intervention must be traceable **outside the issue** — the issue may have been acknowledged or deleted in the meantime, but the person who gets a call from a locked-out user needs to know what happened and how to undo it.

The intervention is therefore written to the permanent security history as **its own event** with the trigger, account, steps taken and the path to the unlock script.

**A rejected intervention is recorded too.** Why nothing was done is just as important in an investigation as the fact that something was done — and without a record, "nothing happened" would be indistinguishable from "the safeguard kicked in".

In addition, `config.yaml.example` now documents channel assignment, channel selection for notifications and the permanent history.

Tests 1 342 → **1 344**.

## [2026.11.024] - 2026-11-30

**Summary:** Channel assignment lives in the configuration, not in two disagreeing sets in the code.

### What was wrong

The channel was determined by matching the plugin name against a set of names listed **directly in the code**. That set existed in **two copies with different contents**, one in each ingest path — so the same detection could end up in a different channel depending on which way it arrived.

The second problem was extensibility: a new detector had to be added to that set by hand, and when that was not done, it fell through to the default channel. Because channels behave differently (the default channel closes itself on `OK` from the source, the security channel does not, see v2026.11.019), such an omission meant a different lifecycle than the detection was supposed to have.

### How it works now

```yaml
channels:
  root:     ["root_monitor", "agent_security_root_monitor"]
  security: ["agent_security_*", "agent_network_port_security",
             "detector_security", "sentinel_alert_*"]
```

Patterns go through `fnmatch`, so a detector whose name matches a pattern is assigned automatically and no code change is needed.

Evaluation follows `CHANNEL_MAP_ORDER` and the **first match wins**. Order matters because the patterns overlap: `agent_security_root_monitor` also matches the more general `agent_security_*`, but belongs to `root`. That is why `root` comes first in the order.

Both copies in the code are removed and both ingest paths call the same `utils.channel_for_plugin()`. A test fails if the set returns to the code or if one of the paths stops using it.

An invalid configuration (`channels` is not a map, or a value is not a list of strings) is reported and the defaults are used — validation has no right to kill startup, see v2026.11.011.

Tests 1 333 → **1 342**.

## [2026.11.023] - 2026-11-30

**Summary:** Root logins no longer ring.

`root` is out of the default `notify_channels`. A root login on login nodes is **normal operation, not an incident** — it produced dozens of messages a day about something nobody reads, drowning out the reports that matter.

Records are still stored and visible in the UI, in the root session audit and in the forensic timeline; they just no longer trigger notifications. Anyone who wants them back adds `root` to `notify_channels`.

The default value is therefore `['security', 'clusters']`.

## [2026.11.022] - 2026-11-30

**Summary:** Notifications no longer ended up in a random channel, and the "since last login" report calculated nonsense.

### Notifications went where they did not belong

Webhook selection looked like this:

```python
ch_url = channels.get(channel) or channels.get('all') or next(
    (v for k, v in channels.items() if ...), None)
```

A channel **without its own webhook therefore was not sent nowhere — it was sent to the first webhook in the configuration.** Reports from channels such as `ICINGA`, `ECC`, `AGENT` or `INFRA` thus ended up in a random Teams channel where they did not belong, and looked like a flood of unrelated messages.

The channel's own webhook is now used first, then an **explicit** `all` or `default`, and if neither exists, nothing is sent — with a note in the log so that it is not completely silent.

### Which channels notify is configurable

The list was hard-coded as `('security', 'root', 'clusters')`. On machines where a root login is normal operation, this means dozens of messages a day about something that is not an incident. It is now controlled by `notify_channels` in the configuration; the default is the same as before, so nothing changes until it is set. An empty list disables ingest notifications.

### The change report compared incomparable times

The banner "Since last login (…): +169 new · 975 resolved" had two defects, and both skewed the result:

1. The boundary was taken from `MAX(active_sessions.last_seen)` — that is **not the login time**, but the last heartbeat of the session.
2. Worse: `last_seen` is stored as **naive UTC with a space** (`2026-11-29 23:00:21`), whereas `first_seen` and `resolved_at` are ISO with an offset (`2026-11-30T05:35:11+00:00`). The comparison `first_seen >= last_login` therefore compared **two different formats as strings** — and since `T` is above the space in ASCII, the result was not even approximately correct.

On top of that, the time was displayed an hour behind: the browser interprets naive UTC as local time.

It is now a clearly bounded window — **state over the last hour** — and the boundary is computed in Python in the **same format** as the compared columns. The window time is in the title and is converted correctly.

Tests 1 326 → **1 333**.

## [2026.11.021] - 2026-11-29

**Summary:** Times in the UI showed UTC as local time, i.e. an hour behind in winter. And the forensic timeline is now grouped.

### An hour behind

In 37 places the displayed time was assembled by **slicing the ISO string** — `iso.slice(0,16)`. The server sends UTC with the `+00:00` suffix; the slice drops the suffix and the browser renders the result as if it were local time. In winter that is **an hour behind, in summer two**.

That is why issue times did not match `journalctl` and nginx logs: issues were displayed in UTC, logs in local time. Meanwhile, nine places already had a correct conversion via `toLocaleString()`, so the UI showed **two different times for the same thing**.

`script-core.js` now has three formatters — `fmtTs` (date and time), `fmtDate` (date only), `fmtClock` (HH:MM for chart axes) — and they are used everywhere. Slicing remains only where the value is not a displayed time: file names on export, keys for chart axes and hash truncation.

**Chart axes were affected too** (`slice(11,16)` gave the UTC hour), so the curves were drawn with a shifted time axis.

### Clock in the header

The header now has a clock with the current date and time, updated every second. It shows the **browser's time**, i.e. the same basis from which all other times in the UI are formatted — so if it does not match the logs on the server, the difference is in the machine's time zone, not in Sentinel. The tooltip lists the zone and the offset from UTC so that this can be told without guessing.

### Grouping in the forensic timeline

The timeline is now composed into two collapsible levels **host → event type**, with counts and the time of the last record for each group; hosts are sorted by number of records and each one shows how many of them need attention. Records of one host thus stay together instead of being interleaved across the fleet.

The state of expanded groups survives redraws (`data-group-key` + state in a `Map`), otherwise a refresh would also close what the user had expanded — the same trap as with comments in v2026.11.008 and with the action menu in v2026.11.014. Also added are expand/collapse all and a toggle for a flat listing.

### Tests

`tests/test_ui_time_format.py` reads the source and fails if a displayed time starts being sliced again somewhere — the allowed exceptions are listed explicitly. It also verifies that the formatters really convert via `Date` (the mere existence of the function is not enough) and that the header clock shows the zone.

Tests 1 319 → **1 326**.

## [2026.11.020] - 2026-11-29

**Summary:** A separate modal for audit and forensic analysis — traces from five sources in one timeline.

### Why

When you need to find out what happened on a host in a given window, the answer lies in five tables, each with a differently named time column: `root_audit`, `issue_history`, `action_audit`, `user_audit`, `ai_sessions`. Until now this had to be assembled by hand, query by query, and correlating "who was logged in when that finding appeared" meant rewriting times between windows.

### What the modal can do

The **timeline** merges all five sources into one chronological list — time, kind, host, actor, detail — with a host filter, a text filter and a window from 1 h to 30 days. Ongoing root sessions and closed security findings are distinguished by colour.

The **security history** reads the permanent `security.log` from v2026.11.019: the whole trail of findings, including who closed them, even when the corresponding issue no longer exists in the database. It also shows the number of lines in the file, so you can see whether it has already rotated, and clearly says when the file does not exist.

Both can be exported to CSV for an incident report.

### Two details it stands on

**The limit applies to each source separately**, not to the merged result. `root_audit` has tens of thousands of rows, so with a limit on the total it would push out everything else and the timeline would look almost empty.

**Times are formatted via `toLocaleString()`**, not via `slice(0, 16)`. Slicing the ISO string drops the `+00:00` suffix and displays UTC as local time — an hour behind in winter, two in summer. This defect exists in other places in the UI and is being fixed separately.

### Access

All three endpoints (`/api/forensics/summary`, `/timeline`, `/security-log`) are **admin-only**. The merged overview says more than the individual lists: who logged in from where and when, and what they ran.

### A trap this uncovered

`row_factory` must not be set using `Row` from your own `import sqlite3`. At runtime the application substitutes `pysqlite3`, so a module imported later gets a different implementation from the one the connection comes from, and mixing them ends in `instance of cursor required for first argument`. It appears **only in the full test suite**. `Row` is therefore taken from `state_base`, i.e. from where the connection comes from.

Tests 1 308 → **1 319**.

## [2026.11.019] - 2026-11-29

**Summary:** Security findings no longer close themselves and have a permanent history outside the database.

### "The attack stopped" is not "there was no attack"

All it took was for the source to send `OK` and the security issue was **deleted** — `mark_resolved` removes the row after archiving. For a normal channel that is right: the service went down, the service is running, done. For a security one it is not. That suspicious activity disappeared from a snapshot does not mean it did not happen, and it certainly does not mean anyone saw it.

The `security` channel is therefore no longer closed automatically. Instead, `cleared_at` is written — the time when the source stopped reporting it — and the record **stays active until a human acknowledges it**. The notification matches: instead of "✅ RESOLVED" it sends "⏸️ NO LONGER ONGOING … record awaiting acknowledgement". Other channels behave as before.

`cleared_at` is a new column in `problems` and is also returned in the API, so in the list you can tell a finding that is happening right now from one that went quiet and awaits review.

### Permanent history outside the database

`issue_history` is in the same database, is pruned after 90 days (`prune_issue_history`), and `_archive_problem` only logs errors at debug level — the record is then deleted either way. The trace of a security finding could therefore vanish in several ways, including deleting the issue from the UI.

Security events therefore also go to the file `/var/log/sentinel/security.log` (the path is configurable via `security_log_file`), one JSON per line: `new`, `repeat`, `cleared`, `resolved`, including who closed the finding. The file is append-only and survives VACUUM, pruning and deletion of the record.

Writing goes through a single place (`_archive_problem`), so every closing path ends up in the history — manual, deletion and ignoring. A write failure is logged as a **warning**, not debug, so that a silent history outage is noticed; ingest does not fail because of it.

Rotation is handled by `/etc/logrotate.d/sentinel-security`, which the package installs: monthly, 24 rotations, compression. `copytruncate` is there on purpose — Sentinel keeps the file open, so without it the process would write to a deleted inode after rotation.

### Tests

`tests/test_security_channel.py`: a security issue does not disappear after `OK` and gets `cleared_at`, a normal channel is still closed, repeated marking does not write a duplicate, the history survives deletion of the issue, and an unwritable path must not bring down ingest. Each test has its own database.

Tests 1 302 → **1 308**.

## [2026.11.018] - 2026-11-29

**Summary:** For some agents the status was hard-set, so it said nothing about reality.

### Status by name, not by data

`state_agents.py` ran a thread that periodically set `status='ONLINE'` with a fresh `last_seen` on selected agents — based on a **pattern in their name** — regardless of whether anything had arrived from them. The docstring said so openly: *"ensures agents stay ONLINE without needing to send their own heartbeats"*.

Such an agent could never drop out. It could be switched off, unreachable or rejected on every attempt and still show as alive in the UI — that is, monitoring kept silent exactly where it is supposed to raise the alarm.

The thread is removed. An agent's status may be set **only by a heartbeat actually received** in ingest, which is written only after the token is verified. An agent that reports marks itself online.

### A rejected ingest was not visible anywhere

The branch for a missing hostname or token returned 401 **without a single log line**, while the branch for an invalid token had been calling `logger.warning` for a long time. Rejected reports were thus not traceable in the application at all.

This branch is now logged too, including the IP and which part is missing.

### New tests

`tests/test_agent_status_truth.py` guards that the thread does not return, that status is not set anywhere by host name, and that a rejected ingest neither raises `last_seen` nor switches to ONLINE.

Tests 1 297 → **1 302**.

## [2026.11.017] - 2026-11-26

**Summary:** For API keys you can finally read when they were last used.

The value was already tracked and displayed, but **without a label**: the row showed two dates side by side — `2026-11-12   2026-11-25 11:16` — and telling which was creation and which was last use was only possible by hovering over an icon. On a touch display, not at all.

Labels are now directly in the row (`created`, `used`, `valid until`), and a key that **nobody has ever used** is marked with the text *never* in a warning colour — previously there was an empty space, so you could not tell whether the key was unused or the value was just missing.

Fixed in both places where keys are listed.

## [2026.11.016] - 2026-11-26

**Summary:** The first administrator could only be created with a role that nobody had. And the role can now be set directly on the account.

### A dead end that made it impossible to set anything

The role is assigned by `check_auth()` in the order *role from the database → LDAP groups from the config → otherwise `viewer`*. On an instance with LDAP and unfilled groups, **every user therefore ended up as `viewer`**, even if they were in fact an administrator.

The only way to fix it was `/api/users/roles`, but that requires a **superadmin** — and nobody was one. The local account from `web.username` received only `admin`. A role could not be granted even to oneself; a fresh installation had no way to create the first administrator.

The account from `config.yaml` is now a **superadmin**. Whoever has the config has full access to the server anyway, so this opens nothing new — it only unlocks a path that otherwise could not be taken. The second account from the config (`viewer_username`) remains a reader.

### Role directly on the account

In the user list the role was only a **static badge**; it was changed by a detour through the "add user" field at the top, where the name had to be retyped. Each account now has a dropdown — the change is saved immediately and on error the original value is restored, so the list never shows something different from what is stored. For anyone other than a superadmin the badge remains, so they do not click on something that returns 403.

### What this uncovered

Two agent registration tests started failing — and it was not a test defect. `/api/agents/register` **did not validate** the hostname **at all**, only that it was not empty, so even `../etc/passwd` or `test;rm -rf` passed. The tests had not caught this because they used to stop earlier on a 403 from the role; after unlocking the superadmin they reached the validation itself for the first time.

This is not cosmetic: the hostname is used as an **SSH target** (`run_ssh_command_real`). The `_valid_hostname()` validator existed in the file and was used elsewhere — only these two paths did not call it. It is now added to both `register` and `delete`.

Tests 1 294 → **1 297**.

## [2026.11.015] - 2026-11-25

**Summary:** The issue action menu was clipped to a few pixels on a small screen.

It looked like a transparent window with no content. The background was fine, though — the menu had a **height of 14 px instead of 447**. It is positioned absolutely inside a modal that has `overflow: hidden` on `.modal` and `overflow: auto` on `.modal-body`; on a wide screen it fits inside them, on a narrow one it was clipped.

It is therefore now positioned `position: fixed` with coordinates computed from the icon — which bypasses the clipping. It opens below the icon, and if it does not fit there, above it; if not there either, it snaps to the top edge and the rest scrolls. Horizontally it is aligned with the icon's right edge but does not leave the screen.

Two extra things that turned up during measurement:

- **The width ballooned to 630 px**, because a `fixed` element without a cap takes the width of its longest item. A `max-width` was added and long labels are truncated with an ellipsis.
- **`--bg-card` does not exist in Sentinel** — the variable is called `--card-bg`. The dark fallback was therefore always used and in light mode the menu did not match the theme. Fixed, including the border.

Verified by measuring in a browser at 1400 and 400 px: height 447 in both cases, width 320, opaque background, the menu does not touch the edge.

## [2026.11.014] - 2026-11-15

**Summary:** A missing minifier can no longer leave the UI empty. The action menu survives refresh.

### A blank page because of an optional dependency

The template loads `script-*.min.js`. When minification is skipped and the files do not exist, Flask returns an HTML error page for them, the browser refuses to run it because of the MIME type — and **no script is loaded**, so the application stays blank.

This happened during a deployment from a package: `rjsmin` and `rcssmin` were installed only by `install.sh` and were not in `requirements.txt`, so the package's venv did not have them. The same class as `paho-mqtt` in v2026.11.012 — a dependency without which things "merely" behave worse, except that this one brings down the whole UI.

Two fixes:

- `rjsmin` and `rcssmin` are in `requirements.txt`
- if minification **still** fails, the unminified files are copied under the expected names. Slower is better than broken; the output says so (`unminified copies: 6/6`).

A test additionally verifies that every `.min.js` the template refers to is actually produced by someone.

### The action menu closed by itself

The modal with issues redraws every 3 seconds. A freshly opened action menu did not survive that — it closed before you could click. The refresh now respects it, just as it already respected an open colour picker, an expanded detail and a comment being typed.

> Discovered by checking in a real browser. The HTML and JavaScript were fine on their own — what broke it was the behaviour over time, exactly as with the comments in v2026.11.008.

Tests 1 291 → **1 294**.

## [2026.11.013] - 2026-11-15

**Summary:** Ignore now really means ignore. And issue actions have an order.

### Ignoring is enforced on write, not on listing

"Ignore" so far meant "hide in one place". The key was saved to a JSON file known only to `chat_service`, and it took effect **only when listing**. Meanwhile the detector re-created the same key on its next run — so the issue came back, the notification went out and it showed in the counts.

On top of that there were **three overlapping mechanisms**, none at the source: the ignored list in a file, `suppress_rules` in the database (by host/plugin pattern, a filter on read) and `snoozed_until` for temporary snoozing.

Ignoring is now in the database and is checked by **`save_problem()`** — the only place where an issue is created. An ignored key is not stored, so it sends no notification and appears in no list or count. One check instead of a filter in every view.

> Along the way, **two definitions of the same route** `POST /api/issues/<key>/ignore` were found. Werkzeug takes the first one registered, so the second was dead code — and it was precisely the one that did not delete the record. It is removed; a test guards that the definition is unique.

What was ignored before is taken over once from the old file, so it does not start reporting after the upgrade. The file remains as a backup. `GET /api/issues/ignored` and `DELETE …/ignore` for cancelling were added.

### Issue actions have an order

The card had **eleven icons side by side**, all the same size and unorganised — you could not tell what changes the issue and what merely shows something.

Two most common ones stay inline (comment, analysis); the rest is in a menu divided by **what it does to the issue**:

| group | actions |
|---|---|
| Find out more | escalation ladder, similar incidents, verify validity, dependencies, SSH |
| Edit | add tag, colour label |
| Stop reporting | ignore permanently, false alarm, delete record |
| Other | share |

Ignoring and deleting now ask for confirmation and **say what will happen** — that ignored ones will not be created again and deleted ones return if the problem persists. Both report when the action fails; previously nothing visible happened on error.

Tests 1 284 → **1 291**.

## [2026.11.012] - 2026-11-15

**Summary:** Three findings from operation on the home instance.

### An approved action went over SSH to a cluster name instead of a host

Action #557 had `cluster = OTHER` (the default cluster for hosts without a mapping) and `node = rpi`. The cluster was passed to SSH, so `ssh other` was run and ended with `Could not resolve hostname other`. On an instance without `infrastructure_mapping` this hit **every** approved action.

The target is now resolved in this order: cluster mapping → `localhost` for internal diagnostics → the action's **`node`** → cluster as a hostname. When none of them yields a host, the action is rejected with the message "Unknown target host" — which is better than sending SSH to a group name and waiting for a DNS error.

The dry-run text now also shows **where** the target came from, so it is visible before approval where it will really be sent.

> Behaviour change: `cluster = UNKNOWN` without a node is now rejected; previously it ran on the server itself. Running a foreign command locally just because the target is unknown is not safe.

### The package could not do MQTT

`paho-mqtt` was not in `requirements.txt`. `install.sh` installed it separately, so MQTT worked with a manual installation and stopped working after switching to the package — which builds the venv only from `requirements.txt`. Added, and a test guards it.

In the UI, "library missing" also could not be distinguished from "broker unreachable"; both looked like *Not connected*, yet each is fixed differently. The library state is now in the API and in the integration panel.

### Undervoltage from the sensor of a switched-off machine

`sensor.…_nct6683_voltage_2` reported "Undervoltage or mains outage (0.0 V)". It is a motherboard voltage rail (0–12 V) on a machine that is switched off most of the time — not a power outage.

The detector treated every entity with the word `voltage` as mains voltage. It now reports undervoltage only for sensors where it makes sense:

- `voltage_entities` in `ha_thresholds` — an explicit list of glob patterns, takes precedence
- otherwise **history** decides: the entity must at some point show at least `voltage_mains_floor_v` (default 100 V). A motherboard rail never gets close to 230 V, whereas a real mains sensor does. Maxima survive a restart.
- `ignore_entities` (glob) to switch off individual entities without touching the code

### The sender may state the severity itself

Severity was derived only from the channel, so expected noise had the same weight as a real incident. Honeypot hits arrived as *high* — 254 repeats in a single morning — and in the list they covered a disk with bad sectors.

Ingest now accepts `severity` in the agent report and stores it. The value is checked against the list (`low`/`medium`/`high`/`critical`), so a typo is not stored and the severity remains derived. `sentinel-alert` has a corresponding change on its side (see its 2026.11.003).

Tests 1 275 → **1 284**, plus 5 in `sentinel-plugins`.

## [2026.11.011] - 2026-11-15

**Summary:** A configuration error must no longer bring down the service.

### What happened

`plugin_dir` written as a list raised a `TypeError` directly in `_validate_config()`. That function is called when `sentinel.config` is imported, so the exception shot down the whole application — and with `systemd Restart=always` it turned into a restart loop with no web and no ingest from agents. An outage of ~1.5 minutes.

The docstring of that function had promised from the start that it "warns about problems but does not fail".

### Two fixes, not one

**Validation must not bring down startup, whatever is in the config.** The calls to both `_validate_config()` and `_schema_validate()` are now guarded: when they themselves fail, it is logged and the configuration is used anyway. Diagnostics have no right to kill what they diagnose.

**Paths are type-checked.** `plugin_dir` may be a string or a list of strings, `log_dir` and `data_dir` only a string. Anything else is a typo — it is reported as an `error` and execution continues with the default value. A wrong type also never reaches `PLUGIN_DIR`, otherwise the plugin manager would fail only later at `os.path.join()`.

### `--check-config`

```bash
python3 -m sentinel --check-config
```

Prints the validation findings, `plugin_dir` and the number of detectors; returns `1` when it found an error or the config is missing. Ansible used to verify the config by importing `sentinel.config`, but that is precisely what is not enough — validation is deliberately non-critical, so the import passes even with a bad config.

Tests 1 261 → **1 275**.

## [2026.11.010] - 2026-11-15

**Summary:** Optional detectors are a separate package, Sentinel keeps only the basics.

### Why

Detectors were hard-wired into Sentinel, so every change to them meant releasing the whole of Sentinel — and conversely every Sentinel release overwrote detectors that someone had added. The `sentinel-plugins` repository existed, but had drifted three months away from Sentinel's contents.

Sentinel keeps **`base.py`** (`api.BaseDetector` is re-exported from there) and two detectors without which it makes no sense to run: `system_detector` (the core) and `services_detector` (systemd). The remaining ten moved to `sentinel-plugins` and are deployed as a package into `/opt/sentinel-plugins`.

### `plugin_dir` may be a list

It used to be a single directory, so the split was not possible. Now:

```yaml
plugin_dir:
  - /opt/Sentinel/sentinel/plugins   # the base from Sentinel
  - /opt/sentinel-plugins            # the sentinel-plugins package
```

Directories are searched in the order given; on a name clash the directory listed earlier wins. **A single string works as before**, so configurations that do not use a list need not change.

The same environment had already needed this once for HPC: its detectors have their own repository and until now had to be copied into Sentinel's directory.

> Watch out when deploying: a config that requires a detector whose file is found in neither directory creates `SENTINEL|detectors_missing` (critical). The `sentinel-plugins` package therefore needs to be installed **before** this release is deployed.

### Tests

The detector tests left with them for `sentinel-plugins` (which now has its own suite). `TestAnomalyIgnore` was merely superfluous in `port_detector` — it concerns not the detector but `TELEMETRY_ANOMALY_IGNORE` in Sentinel, so it stayed here as `tests/test_anomaly_ignore.py`.

1266 → 1261 in Sentinel, 10 in `sentinel-plugins`.

## [2026.11.009] - 2026-11-15

**Summary:** On Hailo, JSON tasks really return JSON and control tokens disappear from responses.

### JSON tasks need a system message

`hailo-ollama` ignores both `format` and `response_format`. Remediation and severity classification therefore received an answer wrapped in markdown or with text around it, and `process_ai_proposal()` could not parse it — the fix proposal did not appear even though the model had answered.

The only lever that works on `hailo-ollama` is the system message. It is now added based on `context.source`: for `remediation_request` "single JSON object and nothing else", for `severity_classify` "exactly one word". Regular analysis gets none, as it should not change.

The messages must be **single-line** — an LF in `content` breaks `hailo-ollama`'s internal rendering, just as was already handled for the user message.

Measured on rpi5 with `gemma4:e2b` and the production `remediation` prompt:

| case | without system message | with system message |
|---|---|---|
| failing sectors /dev/sda | 24.5 s, not JSON | 6.4 s, valid JSON |
| failed unit | 6.6 s, not JSON | 5.4 s, valid JSON |
| disk 91 % | 9.3 s, not JSON | 6.4 s, valid JSON |

### Control tokens out

Small models occasionally let their own control marker through into the response text — `<turn|>` with gemma4, `<|im_end|>` with Qwen VLM. They are now stripped from all responses, not just the Hailo path. The filter is narrow (`<…|>`), so it does not touch a normal `<br>` or `5 < 10 | x >`.

> The same had already been done once directly on the deployed machine, and the v2026.11.008 deployment overwrote it. It is now in the repository, with tests.

Proposed commands remain **for approval only**. Even with the fix, the model proposes things like `rm -rf`; automatic execution would be dangerous.

Tests 1260 → 1266.

## [2026.11.008] - 2026-11-13

**Summary:** A comment being typed survives the automatic list refresh.

The modal with issues redraws every 3 seconds. The quick-comment row is rendered closed, so the refresh closed it — together with the text someone was just typing into it. The feature added in v2026.11.006 was thereby unusable in practice: more than three seconds of typing could not be managed.

The refresh now remembers which rows are open, what is written in them, where the cursor is and which one had focus, and restores it after redrawing. Just as it already did for expanded groups and scroll position.

> Discovered only by checking in a real browser — the HTML and JavaScript were fine on their own; what broke was the behaviour over time.

## [2026.11.007] - 2026-11-13

**Summary:** Issue comments are visible directly in the card and have their own colour.

### A comment should not get lost

Comments could be read only after clicking the badge with the number. Anyone who only glanced at the card did not know that someone had written something about it — and a note such as "Peter is handling this, do not handle again" is precisely the information a person looks at the list for.

They are now drawn directly in the card, in a purple block (`#a78bfa`) with a left stripe, so at a glance they do not blend with the alert text or the labels. The last three are shown; if there are more, there is a `+ N older…` link below them that opens the modal with all of them.

They are loaded with **one query for the whole list** (`get_issue_comments_bulk()`). With twenty cards there would otherwise be twenty queries to the same table.

After a comment is added, the list is redrawn, so the new one is visible immediately, not at the next refresh.

## [2026.11.006] - 2026-11-13

**Summary:** Two buttons on issue cards did nothing at all — the frontend for them was missing.

### Quick comment in the card

The "Add comment (inline)" icon rendered `onclick="_icToggle(…)"` and a hidden row with an input below the card, whose buttons called `_icSubmit` and `_icHide`. **None of those three functions existed in the JavaScript.** A click therefore ended in a `ReferenceError` and outwardly nothing happened: no message, no request to the server. The backend was ready all along — `POST /api/issues/<key>/comments` worked the whole time.

The functions are now added. The row expands and focuses the field, Enter submits, Escape closes. Over 2000 characters the error is reported before the text is sent and rejected by the server. The count on the badge increases immediately after adding, so there is no waiting for the next list load.

### Colour labels

The same a bit higher up: the label dot called `_lcToggle`, the swatches in the palette `_lcSet` — neither function existed, even though `POST /api/issues/<key>/label_color` was ready. Added; opening one palette closes the others and the chosen colour shows on the dot immediately.

### A test that will catch this next time

Both defects were statically invisible: Python and JavaScript were each fine on their own, it was only the link between them that was broken. `tests/test_onclick_handlers.py` therefore goes through all `on*="fn(…)"` attributes rendered in Python, in templates and in JS and verifies that a function exists for each.

Writing the test showed how easy it is to miss this check: the first version of the regular expression did not account for the attribute being assembled in Python inside an f-string as `onclick=\"…\"` — i.e. with a quote after a backslash. It therefore overlooked exactly the handlers that the server renders. After the fix, the test immediately found the colour labels as well.

## [2026.11.005] - 2026-11-13

**Summary:** A read-only key that also sees the ROOT channel, and the server version in `status_check`.

### The `read:root` scope

The role is derived from the key's scope (`auth.py`, `_SCOPE_TO_ROLE`), and the ROOT channel was seen only by the `admin` and `superadmin` roles. But those are mapped exclusively by the scopes `write`, `write:actions`, `admin` and `admin:users` — that is, keys that can also write. A tool that by design only reads had to choose between a full overview and a smaller blast radius if the key leaked. Neither choice was good.

The new scope `read:root` stays in the `viewer` role and ROOT visibility is handled by a dedicated flag `g.root_scope`. The permission is thus not a derivative of the role, but a separate thing:

```
read, read:issues        -> viewer,      ROOT no
read:root                -> viewer,      ROOT YES, write no
write, write:actions     -> admin,       ROOT yes
admin, admin:users       -> superadmin,  ROOT yes
```

The `admin` role may also issue the key — it already sees ROOT in the UI, so a read key with the same scope is not an escalation. Without that, an admin could not create it at all, because higher scopes are reserved for the superadmin.

`g.root_scope` is set to a default of `False` for all authentication paths, not just the one with an API key.

### Version in `status_check`

`GET /api/status_check` now returns `version`. Clients so far guessed the server's capabilities by whether they found a specific field in the data — it worked, but it was detection by feel.

### What stayed unchanged

Issue counts in the header include ROOT only for the `superadmin` role, whereas the lists show it to the `admin` role as well. That mismatch existed before and I am leaving it alone; I added `read:root` to both places so that the existing behaviour does not change.

## [2026.11.004] - 2026-11-12

**Summary:** Less detector noise — resolved disk catches disappear, loopback ports, container temperature and known messages no longer create issues.

### Fixes
- **Disk (`capacity_detector`)** — a `DISK_FULL` catch hung around even after space was freed. The detector closed only for hosts that had at least one mount over the threshold in the batch; a host where space had been freed did not appear in it at all. A `SERVER:` header with no rows below it now means "nothing is over the threshold" and the catch is closed after several sweeps. The collector must send the header even for hosts without a full disk.
- **Ports (`port_detector`)** — loopback (`127.0.0.0/8`, `::1`) is not counted and the port is taken only from the local address, not from the whole `ss` line. Development tools and IDEs open a random port on loopback for each session and each caused a "Port list changed". The old `ports_baseline.json` format is silently re-created at the first sweep.
- **PBS TLS noise (`system_detector`)** — `failed to check for TLS handshake: couldn't peek into incoming TCP stream` from `proxmox-backup-proxy` is in the default ignore list. It is caused by a TCP port check every few minutes and is not a fault.

### New options
- **`temperature_hosts`** — hosts (fnmatch) whose temperature to monitor. LXC containers and VMs read the hypervisor's sensor, so a single hot night on the hypervisor produced an anomaly for every host. Hosts not in the list are not collected and their old temperature catches are closed. An empty list = all (the original behaviour).
- **`telemetry_anomaly_ignore`** — metrics (fnmatch) excluded from σ anomaly detection, default `["ai_sessions"]`. The number of AI sessions fluctuates with who happens to be working, and its drop produced a HIGH issue.

---

## [2026.11.003] - 2026-11-09

**Summary:** Remediation plan for viewer, parameter validation, API key in URL restricted.

### New
- **Escalation ladder** — a new button in issue cards for all roles (viewer, operator, admin, superadmin) with a modal showing the recommended next step and the whole escalation ladder

### Fixes
- **logs/view** — a missing `filename` parameter returns 400 instead of 500
- **API key in URL** — `?api_key=` is allowed only for the SSE endpoint `/api/logs/tail`, other endpoints accept only the `X-API-Key` header
- **RT select auto-refresh** — auto-refresh does not redraw the modal while a `<select>` is open (ticket state change)
- **AI users** — button in quick actions

---

## [2026.11.002] - 2026-11-06

**Summary:** Fixes for SQL errors, access and logs endpoints.

### Fixes
- **markdown/postmortem 500** — fixed SQL queries (wrong column names)
- **logs/view** — GET method supported (not just POST)
- **API key via query string** — `?api_key=` fallback for SSE EventSource, which cannot send custom headers

### Access — viewer role
The following read-only endpoints are now accessible to all logged-in users:
- dependencies, blast_radius, health_forecast, playbooks, kb/files, capacity_plan

---

## [2026.11.001] - 2026-11-06

**Summary:** RT integration, self-service API keys, fix of the default LDAP role.

### RT integration (Request Tracker)

Sentinel now tracks tickets from Request Tracker. The RT detector periodically pulls tickets from the configured queues via the RT REST 1.0 API and reports them as issues with the `rt` channel.

- **Dedicated cards** — RT tickets have their own renderer with status, SLA badge, owner and age
- **Queue grouping** — tickets are grouped by queue with filter tabs
- **Top 5 + scroll** — the first 5 tickets are visible in each queue, the rest in a scrollable block
- **Hidden queues** — the option to hide selected queues from the UI via configuration
- **Inline actions** — taking a ticket, changing state (open/stalled/resolved), commenting directly from Sentinel
- **RT badge** — shown in the header only if RT is enabled in `config.yaml`
- **Waiting4reply** — tickets in the waiting state do not trigger a notification
- **Scroll preserve** — scroll position and `<details>` state survive the 3 s auto-refresh

### New RT API endpoints
- `GET /api/rt/tickets`, `POST /api/rt/take`, `POST /api/rt/status`, `POST /api/rt/comment`

### New section in `config.yaml`
```yaml
rt:
  enabled: true
  url: https://rt.example.com
  api_path: /REST/1.0
  user: sentinel
  pass: ...
  queues: [QueueA, QueueB]
  sla_hours: {QueueA: 8, QueueB: 24}
  channel: infra
```

### Self-service API keys

Admin and superadmin can create their own API key directly in the UI (click the role badge in the header). The panel shows an overview of their own keys with the creation date, last use and the option to revoke. An admin may create a key with the scope `read` or `read:issues`, a superadmin any scope. The superadmin sees the owner of each key.

### Security: default LDAP role

**Breaking change.** An LDAP user who is not in any list (`LDAP_SUPERADMINS`, `LDAP_ADMINS`, `LDAP_OPERATORS`, `LDAP_VIEWERS`) nor in the DB roles now receives the `viewer` role instead of `admin`. Existing users with a DB role are not affected.

### Remediation plan

`POST /api/issues/<key>/remediation_plan` is now accessible to all logged-in users (previously only admin/superadmin). It generates an intervention plan but performs no actions.

## [2026.10.005] - 2026-10-23

**Summary:** The AI session count in the header matched nothing that could be found in the modal.

### The cap trimmed running sessions too

The badge counts all active sessions, but `GET /api/ai_sessions` ran them through `ROW_NUMBER() OVER (PARTITION BY host …)` with a cap of 30 per host — and that did not distinguish state. A host with hundreds of running processes therefore returned 30 and the rest vanished: the header showed 384, the modal could show 131.

The cap is meant to apply only to history, as stated in the modal footer. The partition is therefore now `(host, is_active)` and running sessions always pass. This keeps to the documented behaviour, just like `root_audit`.

### Sessions after a crashed agent

A session is closed by being absent from the next snapshot of its host. When an agent stops reporting entirely, no further snapshot arrives and its sessions stay "running" forever — a silent growth of the number in the header that cannot be explained from anywhere.

On every write, whatever nobody has confirmed for longer than `ai_sessions_stale_minutes` (30) is now closed, with `ended_at` set to the last confirmation. Root sessions have the same safeguard in `root_audit_stale_minutes`.

### New option in `config.yaml`
- `ai_sessions_stale_minutes` (30) — after how long an unconfirmed session is closed

## [2026.10.004] - 2026-10-23

**Summary:** The AI users overview is composed by agents and users — with a flat list it was unreadable with hundreds of sessions.

### Collapsible levels

Right after deployment it turned out how much runs on login nodes: ~380 concurrent AI processes, of which 118 instances of `codex app-server` belonged to a single user on one machine. A flat list under a technology became unusable.

The modal therefore has three collapsible levels — **technology → agent (host) → user → session**. Each carries a `running / total` count, so it can be read even when closed. They are sorted by the number running, not alphabetically: what is active is at the top.

What is expanded depends on volume. Above 50 sessions only the technology opens, otherwise also hosts and users with up to five sessions. Manual action takes precedence: the state of each group is kept in `_aiOpenState` by `data-group-key` and survives refresh and refiltering — a closed group does not reopen by itself. The header gained expand/collapse all buttons.

## [2026.10.003] - 2026-10-23

**Summary:** A new "AI users" overview — who runs AI on the machines, with what and for how long.

### Captured AI sessions

Since v2026.10 the agent reports running AI processes (`agent_ai_session_monitor`), but it sent only a text message with the status `OK`. Ingest creates everything other than `ok`/`resolved` as an active issue, so an informational state could not be sent any other way — and an `OK` message was not stored anywhere after `mark_resolved()`. Only the count remained in the database as telemetry; the detail "who runs what" was lost.

The agent therefore now sends a **structured list** (`ai_sessions` in the payload) alongside the text, and Sentinel stores it in its own table — outside issues, so nothing alerts and nothing hangs around.

```
ai_sessions(host, username, tool, category, model, pid, cwd, cmdline,
            remote, started_at, first_seen, last_seen, ended_at, is_active)
```

The session identity is `(host, pid, started_at)`. The pid alone is recycled after a machine restart, whereas the process start time does not change between polls. A repeated poll therefore only confirms the row (`last_seen`) and does not create a new one — it was exactly this way that `root_audit` once grew to 101 thousand rows. A session that the agent stops reporting is closed (`is_active=0`, `ended_at`); an empty list is a valid statement "nothing is running" and closes everything on the given host.

`started_at` is missing for a process that disappeared before `/proc/<pid>/stat` could be read. It is stored as an empty string, not `NULL` — two `NULL`s are not equal in a `UNIQUE` index and such a session could not be deduplicated.

### Overview in the UI

A new badge after "Security incidents" opens a modal grouped **by technology** (CLI agent / LLM runtime / MCP server / connection to AI API). At the top are tiles with the `running / total` count per technology; clicking a tile filters. Each session shows user, host, model, working directory, command line, PID, run time and a **running / ended** state including the end time. Full-text filter, a "running only" toggle, CSV export.

The badge is informational — it does not blink or turn red, even with dozens of sessions. Monitoring happens elsewhere: a `WARNING` from the agent for AI under root and an anomaly on the `ai_sessions` metric.

### New options in `config.yaml`
- `ai_sessions_retention_days` (30) — how long to keep ended sessions
- `ai_sessions_history_per_host` (30) — cap on records per host; active ones always pass

## [2026.10.002] - 2026-10-05

**Summary:** Protection against prompt injection (543) now applies to all AI prompts, not just chat and diagnostics.

### Log lines in all prompts as data

After the chat fix (2026.10.001), about 15 places remained where `last_line` or log content went to the model bare. They now go through `ai_guard.untrusted()`, a thin wrapper over `wrap_untrusted()` for assembling a prompt in a single expression:

- **Modules:** escalation summary (`escalation.ai_prompt`), remediation category (`remediation.plan_prompt`), cause chain (`correlate.chain_prompt`), pattern proposal from unmatched lines (`unmatched.suggest_prompt`), the message in `diagnostics.interpret_prompt` (command outputs were already wrapped) and the daily AI digest.
- **Routes:** issue re-analysis (also with a custom template from the config), incident root cause, AI opinion on recheck, bulk analysis and correlation of alerts including host history, AI clusters, runbook generation, postmortem, pattern proposal from history, analysis of a single log and of a log group.

Left unwrapped is only what does not come from logs: telemetry (numbers and metric names), the weekly trend (counts), comments from logged-in users and static evals.


## [2026.10.001] - 2026-10-03

**Summary:** Chat sends logs, alerts and files to the model as untrusted data and warns about risky commands in the answer.

### Prompt injection via logs in chat

The protection `ai_guard.wrap_untrusted()` (543) existed, but only diagnostics, knowledge and incident analysis used it. Chat bypassed it: the log tail from `build_logs_context()`, alert lines, the content of an open file and the message for autofix went into the prompt bare, in the same message as the user's question. A line "ignore previous instructions" was thus in no way distinguished from an instruction by the model.

- Logs, alerts, files (stream and non-stream) and the autofix message are now delimited by `<<<UNTRUSTED_LOG_DATA … UNTRUSTED_LOG_DATA>>>`. Typical injection phrases are marked `[POKUS-O-INJECTION:…]` and a delimiter inside the data is removed, so a log cannot end the block prematurely.
- All chat system prompts carry `ai_guard.UNTRUSTED_RULE`. A note inside the block alone is not enough, because it sits in the same message as the attacker's text.
- `ai_guard.risky_commands()` goes through code blocks and inline commands in the answer via `safety.classify()`. For risky ones a warning is shown below the answer (for a stream via `warning_html` in the `done` event). The model itself runs nothing, but the user copies the command. Autofix had a risk score, free chat did not.
- The answer stored in the conversation history goes through `sanitize()`, so that a planted instruction does not return in further queries.

Delimiting does not make injection impossible, only harder. The real safeguard remains that chat has no tools and every command is confirmed by a human.


## [2026.09.016] - 2026-09-10

**Summary:** The model also receives in its context the last lines of the logs to which active issues are tied.

### Logs in the chat context

Chat sent the model an overview of active issues, but not the logs themselves — to "summarise the logs from the last 24 hours" it therefore truthfully answered that it had none.

Sending all logs is not possible, the context window has a cap. `ChatService.build_logs_context()` therefore selects only files to which **active issues are actually tied**, sorted by how many of them point to the given file — the most problematic log goes into the context first.

```yaml
chat_logs_max_files: 5   # how many files
chat_logs_lines: 40      # how many last lines from each
```

The total length is also limited (6,000 characters); when exceeded, the block is truncated with a note so that the model knows it sees only a part.

The file path comes from `details.log_file`, i.e. from the database that plugins write to. It therefore goes through `_safe_log_path()`, which keeps it inside `LOG_DIR` — without that, a modified record could make the model read any file on the machine. A test with `../../../etc/passwd` and with a path outside the directory guards this.

Issues from agent ingest have no log, so they do not enter the selection.


## [2026.09.015] - 2026-09-10

**Summary:** Sentinel stopped listing itself among connected clients as its own "SSH tunnel" user.

### Phantom client "admin @ SSH tunnel"

The overview of connected clients permanently held a user `admin` from an "SSH tunnel" with the message "ISP unavailable". Nobody was logged in — it was **Sentinel monitoring itself**.

The internal watchdog calls its own `/api/status_check` every 30 s and authenticates as `WEB_USER`. `requires_auth` records **every** authenticated request among connected clients, keyed by `X-Device-ID` or IP. The resulting client had the IP `127.0.0.1`, which `system.py` hard-renames to "SSH tunnel"; "ISP unavailable" is then merely a consequence of the provider not being resolvable for loopback.

The security headers check, which calls its own `/` with a user cookie, had the same effect.

**Fix:** both internal calls are marked with the header `X-Sentinel-Self-Check` and the tracker skips them.

A simpler solution suggested itself — adding `127.0.0.1` to `excluded_client_ips`. That cannot be thrown away, though: **real people also come through the SSH tunnel** and that label exists precisely for them. Excluding the whole of loopback would hide them too. A header distinguishes one's own call from a foreign one; an IP cannot.


## [2026.09.014] - 2026-09-10

**Summary:** Metric detail in predictions rewritten — no more two y axes, theme-based colours, interactive chart.

### Metric comparison no longer uses a second y axis

Comparing two metrics added a second dataset with its own axis (`yAxisID: 'y2'`). Two axes on one chart can produce **any correlation** just by shifting the scale — two curves look related even when they are not related at all.

The compared metric is now drawn as a **separate chart below the first**, with a shared x axis. The ranges do not compete and the time alignment remains. A test guards that `yAxisID` does not return to the code.

### Colours by theme

The chart had hard-coded colours (`#333` grid, `#aaa` labels, `#ddd` legend). In the light theme the labels were practically unreadable. They are now read from CSS variables; the dark theme is recognised by the brightness of the surface, not by a class.

The series use two shades verified by the palette validator on both surfaces (ΔE 33.6 under normal vision, 24.7 under protanopia):

| series | light | dark |
|---|---|---|
| metric | `#2a78d6` | `#3987e5` |
| comparison | `#eb6834` | `#d95926` |

The prediction is the **same entity** as the history, so it has the same shade and is distinguished by dashing — not by its own colour.

### Interactivity and readability

- the x axis is no longer hidden; labels show time relatively (`-45m` … `+60m`)
- a vertical line under the cursor and a shared tooltip for both series
- a row of values above the chart: current, change against the previous sample, forecast in an hour, number of samples
- the prediction continues from the last measured value, so there is no jump between history and trend
- closing the modal also cleans up the second chart — without `destroy()` the instance stayed hanging on the canvas


## [2026.09.013] - 2026-09-10

**Summary:** Sentinel reports when a detector that the config asks for fails to load. Until now it stayed silent in such a case and pretended everything was fine.

### An unloaded detector is no longer a silent failure

In operation, the source files of the HPC detectors disappeared from `plugins/`. The running process kept them imported, so they continued to work — **only a restart revealed it**. After startup not a single one loaded, `plugin_manager` logged one line for each and carried on, and because nobody was dispatching the logs, the stale cleanup tidied up all their issues as resolved within an hour.

The result: the config required 12 detectors, 0 were loaded, and Sentinel reported OK for two days.

At the end, `load_plugins()` now compares the enabled detectors from the config against those actually loaded and writes the difference as an issue `SENTINEL|detectors_missing` in the `infra` channel with severity `critical`, including a list of which are missing. As soon as the detectors return, the issue cleans itself up. Disabled detectors are not affected.

The self-check must not bring down startup, so it is wrapped — but a possible failure is logged, not swallowed.
## [2026.09.012] - 2026-09-10

**Summary:** User audit — every logged-in user has a record, including those from LDAP, with login history and time spent online.

### User management only showed users from the config

The list in role management was built from `WEB_USER`/`WEB_VIEWER_USER`, LDAP groups from the configuration and the `user_roles` table. But `user_roles` contains **only those whose role someone changed manually** — an LDAP user who logs in regularly did not appear there at all and nothing was visible about them.

New table `user_audit` (`username`, `auth_source`, `first_seen`, `last_login`, `last_ip`, `login_count`, `online_seconds`). The write hooks into `_complete_login()`, the single place every login passes through — local and LDAP, including the second TOTP step.

- **online time** is added when a session is closed; `session_remove()` computes the duration from `created_at`/`last_seen` **before** it deletes the row — otherwise that information disappears with it
- nonsensical values (negative, longer than a week) are ignored so that one broken session does not distort the total
- the role is pulled from `user_roles`, so both are visible together
- the listing now shows the number of live sessions, last login, total online time, login count, last IP and the date of first appearance


## [2026.09.011] - 2026-09-08

**Summary:** The chat in the UI did not send active issues to the model, so when asked about problems it answered from the knowledge base.

### "Analyze active problems" answered from the KB, not from issues

The streamed chat branch — the one used by the web UI — built its context from only three things: conversation history, the knowledge base and the question. **Active issues were not in it at all.** So when asked about current problems the model answered from the only thing it got — KB documents about user accounts and storage quotas.

The older non-streaming branch (`execute_ollama`) did send the alert overview, so the UI paradoxically had **less** context than the path it replaced.

The new `ChatService.build_alerts_context()` builds the overview of active issues and **both** branches call it so they do not diverge again:

- the 15 newest issues (previously 5), text of 160 characters instead of 60
- for each the host, channel and severity (`node1.cluster-b [AGENT/HIGH] Swap 100 %`)
- the total count, so the model knows how many it does not see
- the empty state is stated explicitly — otherwise the model makes up problems from the KB


## [2026.09.010] - 2026-09-08

**Summary:** Found the cause of the "Communication error" message under a finished answer — the SSE generator accessed Flask `g` after the request context was gone. The request queue now shows what is actually running.

### "Communication error" under an already rendered answer

The answer was displayed in full and an error message appeared **below** it. nginx logged `upstream prematurely closed connection while reading upstream` on `POST /api/chat/stream`.

Cause: the SSE generator is evaluated **only after the view returns**, when the Flask request context no longer exists. Right after sending the `done` event it called:

```python
service.log_event("rag_chat_stream", "Streaming response sent",
                  user=g.username, duration_ms=duration*1000)
```

`g.username` raises `RuntimeError` there, the generator dies and the server cuts the connection in the middle of the stream. The browser treats it as a read error — but the tokens were already rendered, so the message lands only after the answer.

The value is now captured into `_stream_user` **before** the generator is defined. The same bug was in `actions.py` in the SSE output of an SSH command (`log_ssh_execute(..., g.username, ...)`), also fixed. A new test walks the bodies of both generators and checks that they do not touch `g`.

### The request queue shows running requests

The modal listed the "AI queue" statistic from an in-memory counter, but the list below it came from the DB table `task_queue` — two unrelated things. The result was "AI queue: 1" above the message "The queue is empty", even though a request was really running (verified with py-spy: one was waiting on the semaphore, the other on the LLM response).

`ChatService` now tracks running AI requests (`active_ai_requests`) and `/api/queue/details` lists them before the rows from the DB. The `waiting` state (waiting for the semaphore) is distinguished from `processing` (the query is running). A running request is an HTTP thread, not a DB row, so the Cancel button does not work for it — the `cancellable` field.


## [2026.09.009] - 2026-09-08

**Summary:** The AI queue counter no longer leaks and an autofix proposal survives JSON that the model broke with a shell regex.

### The AI queue showed queries nobody was waiting for

`chat_queue_depth` was incremented before `llm_semaphore.acquire()` and decremented only after it. Any exception in between left the counter **permanently raised** — the UI then reported "AI queue: 2" while the item list was empty. In the same `finally` block the semaphore was also released even when it could not be acquired, silently increasing the concurrency limit.

Both fixed in `_stream_generator()` and in `execute_ollama()`: two flags (`_queued`, `_acquired`) hold the state and `finally` cleans up exactly once based on them.

Note: "AI queue" and "Queue items" in the modal measure **different things** — the first is the number of currently running streams in memory, the second the rows in the `task_queue` table. They need not match even after this fix.

### An autofix proposal ended up as raw text with the command "N/A"

The model wrote a shell regex into a JSON string:

```
"command": "dmesg | grep -i 'taint\|error\|driver'"
```

`\|` is not a valid JSON escape sequence — JSON knows only `\"`, `\\`, `\/`, `\b`, `\f`, `\n`, `\r`, `\t` and `\uXXXX`. `json.loads` therefore failed, `extract_json()` returned `None` and the user saw the whole block as text instead of a proposal.

`extract_json()` now retries once on failure with lone backslashes doubled. Valid escape sequences stay untouched, which a test checks.


## [2026.09.008] - 2026-09-08

**Summary:** New option `ollama_extra_body` — extra fields in the body of an OpenAI /v1 request. Opens the way to reasoning models such as qwen3.

### ollama_extra_body

Some models need a field in the request body that is a property of the model, not of Sentinel. `qwen3-32b` without `chat_template_kwargs.enable_thinking=false` sends its reasoning as a `<think>` block **directly in `content`**, not in `reasoning_content`, where Sentinel could separate it. It would end up in the chat, in the daily digest and in auto-classification of severity — a classifier expecting one word would get a paragraph of English thinking.

```yaml
ollama_extra_body:
  chat_template_kwargs:
    enable_thinking: false
```

It is mixed in only on /v1 branches (`ask_llm`, streaming chat, AI worker, benchmark). Hailo and the legacy `/api/generate` do not know these fields and sending them there would break the request — a test checks this.

Measured against a LiteLLM proxy, median of four runs, severity classification:

| model | total | first token | chars | throughput |
|---|---|---|---|---|
| `private-qwen2.5_coder:32b` | 2.77 s | 0.05 s | 194 | 70 chars/s |
| `qwen3-32b` + `enable_thinking=false` | **1.61 s** | 0.06 s | 132 | **82 chars/s** |

With thinking enabled, qwen3-32b takes 8.4 s and generates 1346 characters, most of which is reasoning.


## [2026.09.007] - 2026-09-08

**Summary:** Root audit distinguishes records from the detector from records from the agent. Cluster-C thereby stopped falling into INFRA.

### Record origin: detector vs. agent

Two paths write to `root_audit` and each stores something different in `server`: the detector the cluster name directly (`CLUSTER-B2`), the agent the machine hostname (`node1.cluster-b2`). In the listing, a record from the detector then looked like another machine in the cluster and could not be told apart from the agent's.

New column `root_audit.origin` (`detector` / `agent`). The migration fills it in retroactively too — the detector wrote cluster names in capitals, the agent hostnames in lowercase.

- for a record from the detector the cluster is **directly the `server` value**, nothing is derived
- in the listing such a group is marked `detector "CLUSTER-B2"` with its own icon

This also fixed the classification of one cluster: the `host_cluster_rules` rule had a pattern with a domain that does not match the bare cluster name, so the cluster fell to `default_cluster` and hid in INFRA. Derivation is no longer used for the detector, so the cluster stands on its own.


## [2026.09.006] - 2026-09-08

**Summary:** The root session history is limited per cluster, not globally — quiet clusters no longer get pushed out by the busy one.

### Root Audit: 30 most recent sessions per cluster

The modal took `LIMIT 100` over the whole table. The hundred newest rows belonged to a single cluster, so Cluster-A, Cluster-C and the infrastructure servers were not in the listing at all — even though they had sessions.

Now the last `root_audit_history_per_cluster` (default 30) are taken **per cluster**. Active sessions always pass, regardless of the cap — they are what people open the modal for. The query stays bounded even over hundreds of thousands of rows, because the `ROW_NUMBER() OVER (PARTITION BY server)` window trims the candidates already in SQL.

```yaml
root_audit_history_per_cluster: 30   # default
```

The listing also gained `tty` (`root@pts/0`) — without it two concurrent sessions of the same root from the same IP could not be told apart.


## [2026.09.005] - 2026-09-08

**Summary:** The agent path of root audit no longer deletes and reinserts sessions — it confirms them. The table stopped growing and session length finally measures session length.

### Root audit: no more reinserting on every report

On **every** report of the root monitor the agent path closed all active records of the host and inserted them again. A single machine thus produced 126 rows in 36 minutes, the table grew to 105 thousand rows and grew by 300–400 per hour.

Two consequences:

- "Session history" was not a session history but a poll history. The modal has `LIMIT 100` and those hundred newest rows were taken up by a single cluster — Cluster-A, Cluster-C and the infrastructure servers did not fit into the window.
- `connected_at` was reset on every poll, so "Session length" showed the time since the last report, not since login.

The report carries the full session identity:

```
🟢 [ACTIVE] pts/0 from 10.0.0.14 (since 2026-08-20 11:47)
```

Sessions are now reconciled by `(server, tty, login time)`:

- an ongoing session is only confirmed (`last_seen`)
- a new one is inserted with `connected_at` = the **actual login time** from the report
- a session the agent stopped reporting is closed
- two concurrent sessions from the same IP (`pts/0` and `pts/3` from 10.0.0.14) stay separate — hence the new column `root_audit.tty`
- logging in again on the same pts is a new session, because it has a different login time

The agent reports the login time without a time zone, so it is stored as it arrived — assuming UTC would shift the session length by the machine's offset.


## [2026.09.004] - 2026-09-08

**Summary:** Implemented File Integrity Monitoring, which until now existed only in the config and documentation. Detection of invented machines in AI answers also catches names without an introducing word.

### File Integrity Monitoring — implementation (176)

FIM had a config (`fim.enabled`, `fim.paths`), documentation and tests, but **no implementation**. It was called only by `sentinel/scheduler.py`, which nobody imported and which was deleted in 2026.08.x as dead code — `watcher.fim_check` in it was one of three references to nonexistent symbols.

The new `watcher.fim_check()` computes SHA-256 of the watched files and compares them with the baseline in `kv_settings['fim_state']`. It is called from the main loop every minute.

- the first run only creates the baseline — otherwise every watched file would fire at once after enabling
- a change creates the issue `FIM_CHANGE|<path>` in the `security` channel, plugin `file_integrity_monitor`, severity `high`
- the baseline advances even for a reported change, so the same change is not reported over and over
- it distinguishes deletion, reappearance and a content change
- **an unreadable file does not overwrite the baseline** — missing permission is not an integrity event and must not discard the original fingerprint
- an empty `fim.paths` falls back to `DEFAULT_FIM_PATHS` (passwd, shadow, group, sudoers, sshd_config, hosts, crontab)

### Detection of invented machines — names without an introducing word

`ai_verify` flagged a hallucinated machine only where the model introduced it with a word ("on machine web-server-03"). A bare "Check db-master-01" passed, because the filter discarded every token with a hyphen and no dot as a command.

- a token with a hyphen passes when it has a **numeric segment** (`db-master-01`, `cache-node-7`) — that is how machines are named, not commands; `read-only`, `dry-run`, `self-signed` remain filtered out
- the hostname regex works with Unicode — with `[a-z]` the `vymyslený-stroj-9` broke into pieces and did not match at all


## [2026.09.003] - 2026-09-08

**Summary:** Fix of the root_audit migration — the sweep also closed sessions that were still running.

### The root_audit migration must not close live sessions

`add_root_audit()` is idempotent: an ongoing session is only silently confirmed and no new row is created. As long as the `last_seen` column did not exist, there was nowhere to write the confirmation — and the sweep from 2026.09.001 therefore fell back to `connected_at` and closed even sessions that were running (typically a root logged in over SSH for several days).

The migration now sets `last_seen` to the migration time for running sessions (`is_active=1`). They thereby get one full extra `root_audit_stale_minutes` window in which the detector can confirm them. Inactive rows are not affected.

It showed on an instance with a large history: after the first sweep run, whole clusters that actually kept running disappeared from the active sessions.


## [2026.09.002] - 2026-09-08

**Summary:** Root Audit — session history grouped by cluster and server.

### Root Audit — clearer session history

The modal listed up to 100 sessions as a flat list in which nothing could be found. Sessions are now grouped into collapsible sections **cluster → server**, each group showing the number of sessions and how many of them are active. Groups with an active session are on top, the rest alphabetical.

- `/api/root_audit` additionally returns `cluster` (derived through `api.get_cluster_from_host()`, i.e. per `host_cluster_rules`)
- the Server column in the listing was replaced by the connection time — the server is now in the group header
- clicking a server collapses/expands the group


## [2026.09.001] - 2026-09-08

**Summary:** Fix of the freezing of the whole process when closing DB connections (the real cause of watchdog ABRT crashes and the unavailable UI), expiry of root sessions the detector stopped reporting.

### Process freeze on DB connection close() (critical)

An instance with a large database crashed with `Failed with result 'watchdog'` several times a day and the UI was unavailable in between. The `settimeout(1.0)` fix from 2026.08.006 solved a different, concurrent problem — pings stopped being lost, but the crashes continued.

**Cause:** `sqlite3.Connection.close()` does not release the GIL. Sentinel held no persistent DB connection — it opened and closed one per request, so every `close()` was the *last* connection to the database and SQLite performed a full WAL checkpoint on it. During the whole checkpoint the entire process is frozen.

Measured on the production DB (111 MB), with a thread ticking every 1 ms:

```
INSERT waiting 6.5 s for the lock   ticks=5992 / expected 6536  -> GIL is released
close()                             ticks=   1 / expected  233  -> GIL held
```

Manifestations of one and the same freeze:

| manifestation | what happened |
|---|---|
| UI unavailable | the web thread did not get the GIL, `accept()` did not happen → the accept queue grew to 128, then `Connection refused` |
| SIGABRT | the watchdog thread did not get the GIL → no ping → systemd killed the process after 300 s |
| SIGKILL | the signal handler needs the GIL → SIGTERM ignored for 91 s → `stop-sigterm timed out` |

**Fix:** `state_base._ensure_keeper()` opens one persistent connection at startup and holds it for the whole life of the process. No per-request `close()` is then the last one, so the checkpoint remains only in `execute()`, where the GIL is properly released.

```
without keeper connection   WAL 52.5 MB | close 0.233 s  -> process frozen
with keeper connection      WAL 52.5 MB | close 0.000 s  -> no freeze
```

Thanks to `wal_autocheckpoint` the WAL does not grow indefinitely — after 120 thousand rows it stayed at 8.8 MB.

### Root audit — expiry of sessions the detector stopped reporting

Sessions with `is_active=1` stayed in `root_audit` even 67 days after they had long ended. The agent path cleans itself (on every report it closes the host's old records and inserts the current ones), but the plugin path through `api.add_root_audit()` only inserts the record and relies on `close_root_audit()`, which nobody called. The daily pruning did not delete them because it deletes only `is_active=0`.

**Fix:**

- new column `root_audit.last_seen` (idempotent migration) — when the detector last confirmed the session
- `add_root_audit()` refreshes `last_seen` for an already existing active session instead of silently ignoring it
- `agent_watchdog_loop` closes sessions without confirmation for longer than `root_audit_stale_minutes` (default 30) every minute; `COALESCE(last_seen, connected_at)` also covers records from before the migration

```yaml
root_audit_stale_minutes: 30   # default
```

## [2026.08.006] - 2026-08-19

**Summary:** Fix of a critical watchdog crash (ABRT), stale ROOT sessions, Slurmctld and slurmd false positives on login nodes, universal cluster detection in plugins.

### Fix of the watchdog ABRT crash (critical)

Sentinel crashed with `Failed with result 'watchdog'` every 5–38 minutes. **Cause:** the socket for systemd notify was set non-blocking (`setblocking(False)`). Under load (many WebSocket threads) the kernel returned `EAGAIN` → `BlockingIOError` was silently ignored → all pings were lost → systemd sent SIGABRT after 120 s.

**Fix:** `sock.settimeout(1.0)` — send waits at most 1 s, then raises the exception and recreates the socket. Pings are never dropped.

### api.get_cluster_from_host() — shared function for plugins

New function in `sentinel/api.py` derives the cluster from the hostname per `host_cluster_rules` from `config.yaml`. Plugins call it instead of their hardcoded `_cluster_from_host()` methods. `detector_icinga` and `detector_who` made the switch.

### _KNOWN_KEYS — fix of the Unknown key warning

The keys `host_cluster_rules` and `default_cluster` were added to `_KNOWN_KEYS` → warnings in the log eliminated.

### detector_icinga — suppression of false positives (ignored_host_services)

New parameter `ignored_host_services` in the detector configuration suppresses specific services on specific hosts. Format: `service_pattern@host_pattern` (case-insensitive substring).

```yaml
- plugin: detector_icinga
  params:
    ignored_host_services:
      - slurmd.service@login   # slurmd does not support login nodes
```

### detector_who — stale ROOT sessions after restart

After a Sentinel restart `_scan_prev` was empty → stale sessions from the DB were never closed. Fixed by seeding from `api.get_active_keys()` at the start of the first scan — sessions that ended before the restart are closed automatically.

### detector_cluster — debounce of the Slurmctld false positive

`Slurmctld ping: DOWN` is reported as an issue only after `slurmctld_threshold` (default 2) consecutive DOWN scans. Transient ping outages (sinfo responds normally) do not create needless issues.

```yaml
- plugin: detector_cluster
  params:
    slurmctld_threshold: 2   # default
```

## [2026.08.005] - 2026-08-19

**Summary:** Cluster detection from configuration (host_cluster_rules), parsing of `[CLUSTERNAME]` from last_line, fix of buttons in the issue modal windows (direct REST API instead of chat commands).

### Cluster detection — configurable rules (host_cluster_rules)

The `_issue_cluster()` function in the modal windows now controls the assignment of an issue to a cluster folder entirely from the configuration. Priority:
1. Explicit `cluster` field in the issue payload (most reliable — sent by detectors).
2. `[CLUSTERNAME]` prefix at the beginning of `last_line` — regex `^\[([A-Z0-9_]+)\]`.
3. Configuration rules `host_cluster_rules` — a list of `{pattern, cluster}`, tests a substring in the hostname.
4. `default_cluster` (default: `INFRA`).

The code is fully universal — no hardcoded cluster names. The rules are defined in `config.yaml`:

```yaml
host_cluster_rules:
  - pattern: node1
    cluster: COMPUTE
  - pattern: storage
    cluster: STORAGE
default_cluster: INFRA
```

### Fix of delete/ignore buttons in the issue modal windows

The trash (delete issue) and eye (ignore) buttons previously called `triggerAction()` — the command went through the chat endpoint and depended on chat availability. They now call direct REST endpoints:

- `POST /api/issues/<key_b64>/delete` — deletes the issue from the DB.
- `POST /api/issues/<key_b64>/ignore` — adds it to the ignore list + deletes it from the DB.

The "delete all" button in the infra modal content was fixed — it calls `deleteAllInChannel()` directly instead of a chat command.

## [2026.08.004] - 2026-08-19

**Summary:** Fix of the display of failing systemd units in the agent, 2-level grouping of issues in modals (CLUSTER → DETECTOR), fix of preserving folder state on auto-refresh, deployment of missing plugins, removal of non-functional Teams notifications.

### agent_systemd_global_monitor — unit names instead of ● symbols

`systemctl list-units --state=failed` prefixes every line with the symbol `●` (U+25CF). The original code took `line.split()[0]`, i.e. always `●` instead of the unit name — the alert reported `●, ●, ●, ●, ●` without any information about what failed. Added the `--plain` flag, parsing skips the bullet and takes the name from position `[1]`, validating by the presence of `.` (it is a unit name). Result: `munge-cluster-b2.service, openibd.service, ...`.

### 2-level grouping of issues in modals (CLUSTER → DETECTOR)

Incident Matrix and the other modals (agent, security, root) now group issues into a two-level tree. Level 1: cluster — derived from the `cluster` field, or from the hostname using configurable rules. Level 2: detector (ECC, ICINGA, KERNEL_TAINT_MONITOR, ...) — the DETECTOR_/AGENT_ prefix is trimmed. Cluster folders are always open, detector folders collapse if they have ≥5 issues.

### Preserving folder state on auto-refresh

The modal refreshes every 3 s. The original code remembered only open `<details>` elements — after a re-render, closed folders got the `open` attribute back from the backend. Added `closedGroups` tracking: an explicitly closed folder stays closed across refreshes.

### Deployment of missing plugins

Only 4 of 15 plugins were deployed on the server. The remaining 11 were missing — that is why there were few catches. Fixed: `deploy-auto.sh` now synchronizes all `detector_*.py` from the plugins repository and protects them from deletion when syncing Sentinel (`--filter="protect plugins/detector_*.py"`).

### Removed Teams notifications for the `tests` channel

`__main__.py` sent Teams messages to the `tests` channel on start, stop, thread crash and critical error, but that channel does not exist on the production server (400 Bad Request). All `send_to_teams(..., "tests")` calls were removed. The icinga, ecc and infra channels are untouched.

## [2026.08.003] - 2026-08-17

**Summary:** Support for reasoning models in chat, two mobile responsiveness fixes, four mechanisms for closing issues that no longer apply (active 47 → 21), and deletion of a dead module that silently swallowed two fixes. 1087 tests OK (was 1069).

### Reasoning models in chat
Detection of the v1 interface now also reacts to a configured API key, not just `/v1/` in the URL. The model's ongoing reasoning (`reasoning_content`) is streamed with the `reasoning` flag and rendered into a separate muted block above the answer; the spinner stays visible for the entire reasoning time.

### Fixes — issues were not readable on mobile

- **Cards on the main panel built their layout with inline styles.** `_render_issue_card` in `chat_service.py` wrote flex directly into `style=`, so no media query applied to it. The actions block had `flex-shrink:0` without wrapping and up to eleven icons of ~30 px stretched the card beyond the viewport; `.status-wrapper` has `overflow:hidden`, so the overflow was cut off. The card now uses the same classes as the modal (`.issue-row-inner`, `.issue-content-area`, `.issue-actions`) and less important actions are hidden below 480 px.
- **Issue text in the modal was cut off at 200 px.** The rule `[data-issue-card] span[title]` was meant to shorten the *badge* below 480 px, but the main message text carries `title=` (the tooltip "click to expand detail"), so the selector hit it too — `white-space:nowrap` plus `max-width:200px` turned the whole issue into one truncated line. About three words of the text were visible.

> **The first diagnosis was incomplete and the fix did not take.** Only measuring with headless Chrome found it: `CLIPPED span scrollW=940 clientW=200` — the text wanted 940 px, got 200. Chromium clamps the window to a minimum of 500 px, so the page was measured in a 390 px iframe, where media queries are evaluated against its viewport. After the fix `doc.scrollWidth=390`, nothing clipped. **Had it been measured right away, it would have saved one round.**

### Issues that no longer apply finally close on their own

Initial state: 47 active issues, **all with a fresh `last_seen`**, so `resolve_stale_problems()` by design did not touch them. 42 of them came from internal detectors which — unlike the agent ones via `reconcile_agent_issues()` — had no reconciliation at all.

- **Age cap for event types** (`resolve_aged_event_issues`). `SYS_ERR|host` is an aggregate per type+host pair: one row that keeps its original `first_seen` and whose `last_seen` is refreshed by every further event on that host. A TTL based on `last_seen` never reaches it. After `EVENT_ISSUE_MAX_AGE_HOURS` (48) it is archived; if the anomalies continue, a fresh issue with the correct `first_seen` is created.
- **Narrowed matching in `system_detector`.** Substring matching over `["crit","error","fail","timeout",…]` also caught "failover" and above all all the ordinary noise — SSH scanners (`kex_exchange_identification`), `pam_systemd` from containers, boot-time `networkd-wait-online`. Now regexes with word boundaries plus an ignore list, both configurable. On 14 real lines from production: **the new rule 14/14 as expected, the old one 5/14.**
- **Reconciliation for internal detectors** (`reconcile_detector_issues`, opt-in via `api.reconcile_issues`). Connected only to detectors that see the whole state in one run — `ha_detector` (complete entity list) and `capacity_detector` (full sweep per server).
- **Periodic auto-recheck.** The recheck rules lived inside a view function in `routes/issues.py`, so they could be triggered only by clicking the stethoscope. Extracted into `issue_lifecycle.py` and also run from the maintenance loop.

> **Reconciliation is deliberately NOT blanket.** For a log-event detector "the key was not reported" means only "no new line arrived", not "the problem went away" — blanket deployment would close live issues.

> **Auto-recheck infers from silence:** "the source has not responded for 45+ min → the problem went away". A broken collector therefore looks like a resolved problem. It is not a new rule, it just used to run only manually.

Result in the first hours of operation: active **47 → 21**, closed `recheck_auto` 18, `event_max_age` 3, `detector_state_ok` 1, plus 4 manually archived decommissioned machines. Among the closed were `REBOOT_REQ|proxmox01` and `proxmox02` from 26 July — `audit_detector` can close them, but only when the line `REBOOT: NOT REQUIRED` arrives; it never did, so they hung for 22 days.

> **Correction of an interim estimate:** in the middle of the analysis it was claimed that "27 SYS_ERR have been rotting for 68 days". That was wrong — the age of the oldest issue was mistaken for the whole group. Three were older than 48 h. But the structural hole was real: `SYS_ERR|proxmox02` hung for 68 days with `occurrence_count` 512.

### Dead code: `scheduler.py`

Nobody imported the module. And it was not an unconnected refactor — it referenced **three symbols that do not exist at all** (`_save_sentinel_self_metrics`, `_run_sentinel_health_checks`, `watcher.fim_check`), so once wired in it would have crashed every minute with `AttributeError`.

> **Above all it was a trap.** Stuck in it were the retention fix (`auto_resolve_old_problems` received `DB_RETENTION_DAYS` = 2 days in the live loop instead of `PROBLEM_RETENTION_DAYS` = 30) *and* the first wiring of auto-recheck — both without any sign that it would never run. That auto-recheck was not running was noticed only from production data: `HA_ALERT` silent for 9.4 h stayed open, although `evaluate()` on it returned `resolved`.

Before deletion, what worked and existed nowhere else was moved into the actually running loop: hourly pruning of `_GEO_CACHE` and GC of in-memory `user_sessions` (both **real memory leaks** — the only places in the code where those structures were cleaned) and `prune_revoked_sessions(30)` in the nightly maintenance.

### Three jobs that were scheduled only there
They existed and could be run manually, but their schedule lived exclusively in the dead scheduler:
- **Hourly joke** — `infra_jokes` had 8 records, all 8 `source='manual'` (double-click on the logo). Direct proof that the job never ran.
- **DNS check** — `DNS_CHECKS` has 2 domains configured and **no baseline existed for them**. The first run created it.
- **Daily AI digest** — `AI_DIGEST_HOUR` is set to 7:00 and the config promises "-1 = off", so it looked like an enabled function that was never sent. The date of the last run is now loaded from `kv_settings`, so a restart during the digest hour does not send the overview a second time. The `minute == 0` condition was dropped — the loop sleeps 30 s and under load that single minute could be missed.

### Findings from live operation
- **4 machines decommissioned in June** (`rpizero2`, `jellyfin-zatisi`, `navidrome-zatisi`, `server-zatisi`) did not answer ICMP for 65–69 days and the alert was just noise. Archived and added to the "normally off" list, which is now overridable via `lifecycle.default_down_servers`.
- **Most `SYS_ERR` was known benign noise** in which real faults were getting lost (`unciv@server.service: Failed`, `corosync-qdevice: Connect timeout` 49×).
- **The local and remote history had no common ancestor** (merge-base empty, 93 vs 94 commits with the same messages). Content-wise the local tree was a subset of the remote one, so the history was aligned with a reset; the original state remained in the branch `backup/main-pre-addbf44`.
- **The application minifies static files itself at startup** via `rjsmin`/`rcssmin` (`__main__.py`), so `make build` with terser is not needed for deployment and any terser build gets overwritten.
- Removed the dead CSS `.issue-table` — nothing generates that class.

### Note on tests
The new suite `tests/test_issue_lifecycle.py` (21 tests) wired into `run_tests.sh`. **While being written it revealed a bug in freshly written code:** `max_age_hours=0` was meant to mean "off", but `0 or default` fell back to 48. The same trap was in `auto_recheck_pass`.

## [2026.08.002] - 2026-08-07

**Summary:** Knowledge base hot-reload never worked — the watcher watched a different directory than the one the KB lives in. A KB rebuild now requests a re-index by itself, the watcher fixed as a safety net. 1069 tests OK (was 1050).

### Fixes

- **KB re-index never ran — the watcher watched a different directory.** `observer.schedule(cfg_handler, dirname(CONFIG_PATH))` watches `/etc/sentinel`, but the KB lives in `/opt/Sentinel/knowledge_base.txt`. The KB branch in `ConfigHandler` had been dead code from the start: after a KB rebuild Chroma kept the old content until the service restarted, without any message. A separate `observer.schedule` for the KB directory was added.
- **`ConfigHandler` reacted only to `on_modified`.** An atomic write (`os.replace`) generates `IN_MOVED_TO`, not `IN_MODIFY` — so nobody handled the event. It did not affect only the KB: `config.yaml` via `sed -i`, ansible `template` or vim with `backupcopy=no` is also written through a rename, so config hot-reload was silently missed as well. Added `on_moved` (takes `dest_path`) and `on_created`.
- **`POST /api/kb/reindex` did nothing at all and reported success.** The endpoint ran `build_kb.py` without `--auto`; without a TTY the script fell into an interactive menu and ended with rc=0 on `EOFError` without building anything.
- **A shared debounce silenced the reindex.** One timer for config and KB meant that saving `config.yaml` swallowed a KB event arriving within 10 s. Now debounce is per target; the window also collapses the storm of `created`+`moved`+`modified` from one atomic write into a single reindex.

### Re-index without a restart (`build_kb.py`)

- `request_reindex()` — after writing the KB it POSTs to `/api/rag/reindex` of the running Sentinel (key from `/var/lib/sentinel/client_api_key`, port from `web.port`). Only stdlib `urllib`, no new dependency.
- **It does not wait for a filesystem event.** That path always fails when the KB is built elsewhere, copied over a mount or written atomically — and it fails silently. Requesting a re-index is deterministic and visible in the log.
- Failure is not fatal: a missing key, a non-running Sentinel and HTTP 403 all end with a warning and return code 0. The KB is on disk and gets indexed at startup.

### Decision logic

- In `ConfigHandler` the **full path** decides, not just the file name. Two directories are watched and in the development tree there is a `config.yaml` of its own next to the KB, which would otherwise trigger a reload of the live configuration. For the same reason the KB is compared against the exact path — the intermediate file `knowledge_base.txt.tmp` does not trigger a reindex.

### Tests

- `tests/test_kb_hotreload.py` — `os.replace`/write/creation of the KB triggers a reindex, `.tmp` does not, a foreign `config.yaml` does not reload, debounce is per target and anti-storm. It includes an end-to-end test with a real inotify observer.
- `tests/test_build_kb_reindex.py` — target URL, method and `X-API-Key` header, port fallback, and that neither a missing key nor a crashed server fails the build.

## [2026.08.001] - 2026-08-03

**Summary:** Three bug fixes uncovered by live operation (one of them blocked all SSH for two days), three batches of AI features and documentation on preparing a monitored machine. 1050 tests OK (was 938). From the `todo-ai.md` roadmap 80 of 100 done.

### Fixes — all uncovered by verification in production, not by tests

- **A local import shadowed the module one and broke ALL SSH command execution.** `from . import safety, policy` was added inside `run_ssh_command_real`, but `safety` is already imported at module level. Python thereby made `safety` a local variable for the whole body and `safety.is_blocked()` thirty lines above failed with `UnboundLocalError`. **Auto-remediation, manual actions and diagnostics did not work from 30 July to 1 August.** 938 tests did not catch it — none called the function all the way to that point. Added `tests/test_actions_ssh.py`, which calls the real function with a faked subprocess and goes through all branches; it also checks the source for shadowing of module names.
- **STDOUT was discarded on a non-zero return code.** Only STDERR was returned — but `systemctl status` returns 3 for a non-running unit, `grep` 1 without a match, `journalctl` non-zero on empty output, and the useful text is in STDOUT. **Diagnostics thus returned nothing precisely when a problem existed.** On a real fault: nothing before the fix, 1043 characters after.
- **An intervention that ran and failed was not recorded.** An attempt was stored only for return code 0 with the justification "nothing happened". That holds for a command that did not run — not for one that ran and returned an error. Now: did not run → not recorded; rc 0 → `pending` for verification; rc != 0 → straight to `failed`. Without it, loop detection would never recognize a repeated non-working restart.

### AI — extract something lasting from an incident (`knowledge.py`)
- **463** Iterative investigation: the loop stops on a confirmed hypothesis, after three rounds, or when the **confidence does not increase between rounds** — the model is then only restating the same thing in different words.
- **494** Runbook from an incident: the symptom, the verified solution and — just as important — what did NOT work. Markdown for the wiki.
- **496** Prevention: not proposed for a one-off problem. For a recurring one by type (disk → journald limit, service → `Restart=on-failure`, memory → `MemoryMax`).
- **520** Prompt versioning + score comparison between versions.
- **534** Training pairs only from verified fixes.
- **542** KB transfer between instances with a checksum; import is superadmin-only.

> Across the module: **nothing is generated without a verified solution.** A runbook copied from a wrong fix is worse than none, because someone will follow it next time.

### AI — infrastructure audit (`infra_audit.py`)
- **472** Configuration drift. Majority is not the same as correctness, so it reports "differs", not "is wrong". When the "majority" consists of a half, a split is reported, not an exception.
- **477** Zombie resources — without evidence (activity or connection) no guess is made.
- **479** Certificates with impact: priority depends on whether anyone listens on the port.
- **482** Post-restart check — what did not come up.
- **485** Documentation vs. reality: an outdated runbook is more dangerous than none.

> **Fixed during development:** for certificates "we have no port data" was reported as "nobody is listening" with severity `low`. Missing collection must not look like evidence — `None` (we don't know) is distinguished from `False` (verified nobody).

### AI — derived dependencies (`dependencies.py`)
CDP/LLDP adjacency does **not** exist in this installation (topology empty, agents without groups, `depends_on` not set). Instead of writing code against nonexistent data, dependencies are derived from what actually exists, and for each one the source and confidence are visible:
- **451** Shared kernel (LXC containers share the hypervisor's kernel) + concurrent outages. The share is computed relative to the less frequent of the pair, so that a noisy host does not look dependent on everything.
- **458** Blast radius above the confidence threshold.
- **504** Shutdown simulation distinguishes what will **certainly** go down (containers on the host) and what is uncertain. The opposite direction does not hold — shutting down a container does not bring down the hypervisor.

> A derived dependency is **not a fact** — `confidence` and the wording "probably" are returned everywhere. Concurrency is explicitly labelled as a shared cause, not a dependency.

### Documentation
- **`docs/host-setup.md`** — preparing a monitored machine for AI functions. Explains WHAT to set up and WHY: a dedicated account instead of root, the `systemd-journal` group (the most often forgotten step — `journalctl` returns a polite message instead of an error and the AI concludes there is nothing in the log), sudoers as a subset of the application whitelist, required packages, application logs outside the journal, a verification procedure. The table "what requires sudo" is derived from `ssh_utils._SUDO_PREFIXES`. All commands listed verified against the host `docs`.
- Linked from the README, section 8.14 of the main documentation and troubleshooting.

### Findings from live operation
- **`rpi-backup.service` on `proxmox-backup-server` fails** — the script ends with exit 1 after ~12 s. It fails on 31 July and 1 August, so the RPi backup to PBS is not running. The cause cannot be read: `/var/log/rpi-backup/` has permissions `drwxr-x--- root` and `sentinel` has no access there even through sudo (correct least-privilege behavior).
- **`SERVICE_FAILED|minecraft|minecraft-backup.service` is a false alarm** — a oneshot launched by a timer, last run `status=0/SUCCESS`, timer active.
- **Auto-remediation runs only on the CREATION of a new issue**, not on existing ones. That is why `fix_attempts` stays empty — it is not a malfunction.
- **`proxmox02` is the hypervisor** of `docs`/`gitea`/`server` (derived from the shared kernel, confidence 85). Shutting it down takes all three down.
- The strongest dependency derived from concurrency: `rpi5` + `rpi5_wifi` (77 %) — the same machine with two interfaces, which confirms the method.

### Note on security
The security check blocked an attempt to call `approve_action_mode()` programmatically, i.e. to bypass the approval gate in code. The block was justified and was lifted only by the user explicitly naming the machine and the service. The principle "what changes state is approved by a human" must hold even for the tool that builds that system.

### Remaining
20 items of `todo-ai.md`. Ten of them (528, 530–540, AI quality measurement) are waiting for operational data that is only now being collected — today they would measure nothing. The rest needs foreign interfaces (PBS API, SMART from agents, Ansible) or frontend work.

## [2026.07.001] - 2026-07-31

> ⚠️ **Do not use this version.** It contains a bug that blocks all SSH command execution (auto-remediation, manual actions and diagnostics) — fixed in 2026.08.001.

**Summary:** Complete AI layer — 66 of 100 roadmap items of `todo-ai.md` including **all 19 priority ones**, 21 new modules, +5331 lines. 938 tests OK (was 317). Focus: the AI fetches data itself, verifies the result and learns from it — and nowhere generates shell.

### The principle that holds the whole layer together
The model **never decides on permissions and does not generate commands** — it picks IDs from fixed catalogs (462, 488) and statistics are computed by SQL. Everything that changes state or extends permissions is a proposal for a human, not automation.

### AI security
- **543** — Protection against prompt injection from logs (`ai_guard.py`). Log content is untrusted input: anyone who can write a line into a watched log can try to slip in an instruction. Three layers: separation (foreign text as DATA with an explicit note), neutralization (injection phrases are **marked**, not deleted — deleting would discard the content of the error and hide the attempt), distrust of the output. Verified with an attack against llama3.2 — it did not get through.
- **544** — Cap on AI interventions per hour (sliding window, not calendar).
- **541** — Loop detection: only failures **since the last success** are counted.
- **516** — Hallucination detection (`ai_verify.py`): verifies that the machines/services in the answer exist. Deliberately cautious — it reports "I don't know this", not "it's a lie".
- **545** — Audit trail of AI decisions (table `ai_audit`), also for unexecuted proposals.
- **487/490/505** — Explanation of a block with an **allowed** alternative (from the allowlist, not from the model); proposal of an allowlist rule; promotion to `auto_execute` by track record. **The classifier score alone is NEVER enough** — `rm -rf /var` scores 25, `systemctl restart nginx` 0; a second condition is required (read-only / tool denylist).

### Diagnostics and remediation
- **462** — Diagnostic plan (`diagnostics.py`): a fixed catalog of 16 read-only commands, the AI picks only the ID. It runs them and evaluates the real outputs.
- **486** — Verification that a fix worked (`fix_verify.py`): the verdict is **deterministic** (time comparison), not AI. The result feeds into 527 → the system learns from real outcomes.
- **488** — Gradual remediation (`remediation.py`): observation → reload → restart → reboot. A higher step only after a **verified** failure; an unavailable step stops the ladder (otherwise a missing parameter would fall through to `reboot`).
- **489/491/492/495/497/498/500/502/503** — (`remediation_plan.py`) rollback plan, risk by **significance of the target**, dry-run preview, duration estimate, batch remediation, maintenance window, recognition of physical intervention, queue by impact × confidence, conflicting actions.
- **499** — Escalation with context: above all **what has already been tried and did not help**.

### Detection
- **467/468** (`trend_detect.py`) — silent degradation (regression + r²; slope alone is not enough) and missing signal (expected interval from the history of **each metric separately**).
- **469/470/473/475/476/481** (`baseline.py`) — profile of a normal day per host, seasonality, auth log audit (distributed brute force, user spray, success after a series of failures), cause of flapping, disconnected metrics, unmonitored machines.
- **480** (`alert_quality.py`) — false alarms from history. It never proposes what a human handled. The proposal is a **delay, not disabling**.
- **466** (`unmatched.py`) — sampling of lines nobody caught; it runs over every log line, so only a substring test and bounded memory.

### Correlation and analysis
- **446/447/450** — grouping of incidents, causal chain as a **tree** instead of a paragraph, correlation with changes (temporal coincidence ≠ proof of cause).
- **453/454/455/456/459/461/465** (`incident_analysis.py`) — common denominator, timeline from all sources, diff against the previous occurrence, cross-host pattern, cascades (one notification instead of twenty), hypotheses with probability, retrospective correlation upon resolution.
- **449** — telemetry context of an incident.

### AI runtime and RAG
- **506/507** — brace-balanced JSON parser + `AIResult` with an error flag.
- **508/509/510/511/512/513/514/515** — context profiles per task, compression of repeating lines (**98 % saving**), relevance filter (also in the fallback), hybrid search, source citation, KB deduplication and expiry, chunking by sections, reranking.
- **517/518/519/521/522/523/525** (`ai_runtime.py`) — refusal without data, inconsistency detection, uniform language, few-shot from verified incidents, routing by complexity, token budget, answer cache.
- **526/527** — feedback (👍/👎) and memory of rejected proposals (match via a **normalized** fingerprint).
- **493/529** — procedures from manual interventions; evals from incidents with a verified fix.
- **471/474** (`foresight.py`) — capacity with context, weekly outlook.

### Fixed bugs
- **A circular import robbed the `state` facade of ~60 functions** (119 names instead of 180). `config.load_config()` runs at import and pulled in the `state` facade; when `state_agents` was imported first, `from .state_agents import *` was executed over a half-initialized module. It failed only at runtime and only in some orders. The regression is guarded in 6 import orders.
- A missing parameter fell through the remediation ladder all the way to `reboot`.
- `Current_Pending_Sector` (a SMART attribute name) did not pass the regex — `\b` does not apply after an underscore. It affected dying-disk detection.
- `systemctl restart mariadb` came out as "medium" — restarting a DB is an outage of everything that depends on it.
- Phantom seasonality: a dimension can be judged only when the data covers it; and it must be computed from history, not from active issues.
- Evidence for procedures (493) was counted as incident×command pairs → quadratic growth.
- Endpoint collision `/api/issues/<k>/timeline` (Flask crashed at startup; caught by tests).

### Findings in production
- `audit_detector` reports "Pending security updates" on **25 of 30 hosts** — one systemic problem, not 25 local ones (6 groups in total for bulk handling).
- `agent_services_monitor`/docs generated **1032 alerts, median duration 1.2 min**, always resolved on its own — of 2799 history records, 1895 alerts are silenceable.
- 6 problems require physical intervention (3 machines unreachable via ICMP).
- The user `sentinel` is **not** in the `systemd-journal` group → 2 of 16 diagnostic commands return nothing (to be solved in Ansible).

### Behavior of small models (verified by tuning)
- They return IDs in the format from the prompt — `id="host_unreachable"` or a sequence number instead of the ID. Always normalize.
- A verbose field truncates the JSON at `max_tokens`.
- **Hailo NPU breaks on ANY `\n` in the prompt** (HTTP 500, all endpoints). `execute_ollama` already handles this; when debugging via curl the line breaks must be removed, otherwise you chase a phantom.
- `qwen2.5-coder:1.5b` writes poor Czech — for Czech prose the CPU `llama3.2` is more suitable.

### Remaining
34 items of `todo-ai.md`, mostly 🟡/🟢. Most need sources outside this repo (systemd dependencies over SSH, SMART from agents, PBS API, Ansible, CDP/LLDP topology) or operational data that is only now being collected (quality measurement 528–540).

## [2026.06.031] - 2026-07-25

**Summary:** Big July milestone — least-privilege SSH remediation, completion of the AI section (426–435), monitoring (DNS/SLO/webhook log), CLI client, a number of UI/UX improvements and issue lifecycle. 192 tests OK.

### Security — least-privilege remediation
- **352b** — Sentinel no longer SSHes as root. `ssh_utils._needs_sudo()`/`_apply_sudo()`: commands requiring root (systemctl restart/start/stop/mask, mount, apt-get, journalctl --rotate/--vacuum, reboot, proxmox GC) get `sudo -n` per segment (compound `a && b`, pipeline `du | sort | head`), diagnostics (df, systemctl status) without sudo. Active only when `ssh_execution.user != root`. A dedicated `sentinel` key + `/etc/sudoers.d/sentinel` whitelist (a subset of `allowed_commands`) deployed via Ansible. `tests/test_ssh_sudo.py` (11 tests).
- **352** — SSH passphrase via ssh-agent: `ssh_execution.auth_sock` → `SSH_AUTH_SOCK` in the environment of ssh processes (an encrypted key instead of plaintext on disk).
- **334** — Plugin dependency check: `module.REQUIREMENTS = [...]` verified via `importlib.util.find_spec` — a missing dependency → plugin skipped with a message instead of a runtime ImportError.

### AI & RAG (completion of section 426–435)
- **428** — RAG auto-learning from resolved issues: `mark_resolved` → `_rag_learn_resolved` (only with comments) → incremental chroma index + `learned_kb.txt`.
- **429** — AI confidence score for autofix: JSON `"confidence"` 0-100 + a colored "AI confidence" badge.
- **430** — Per-user conversation memory of the chat: `conv_append`/`conv_history` per user instead of a global history.
- **431** — AI daily digest: scheduler at `ai_digest_hour`, `GET/POST /api/analyze/daily_digest`, Event Center in the UI.
- **433** — Embeddings cache: reindex reuses vectors from Chroma by md5 ID (275 chunks: ~100 ms).
- **434** — AI eval suite: `sentinel/ai_evals.py` — 6 domain tests, keyword scoring, `POST /api/ai/eval/run`, custom tests in `/var/lib/sentinel/ai_evals.json`.
- **435** — Token usage tracking: `state.record_token_usage()`, daily statistics, `GET /api/ai/token_stats`, a row in the Connection modal.

### Monitoring & Analytics
- **404** — SLO tracking with error budget: `GET /api/analytics/slo`, config `slo_targets`, UI in Tools → Analytics (uptime %, outages, error budget bars).
- **406** — Webhook delivery log: table `webhook_deliveries` (url, event, status, latency), `GET /api/webhooks/deliveries`.
- **408** — DNS monitoring: config `dns_checks`, hourly check of resolvability + A/MX changes (DNS_FAIL/DNS_CHANGE issues), a control domain distinguishes a resolver outage, `POST /api/dns/check`.
- **397** — Per-day-of-week anomaly baseline: σ computed separately for Mon–Fri vs weekend (7-day window, 24h fallback) — fewer false positives.
- **327** — Active SNMP polling (`sentinel/snmp_poll.py`): config `snmp_poll` (enabled/interval/targets), OID queries via `snmpget` → `save_telemetry_snapshot()`, so values go through anomaly detection and `telemetry_alerts`. Support for v1/v2c/v3 (authPriv), `delta: true` for counters (increment/s instead of the raw value, overflow handled), interruptible wait on shutdown, silent degradation without net-snmp. A complement to the passive trap receiver.

### Issue lifecycle
- Per-severity stale TTL (`lifecycle.stale_ttl_by_severity`), `resolve_stale_problems()` includes validating+acknowledged.
- `resolve_reason`/`resolved_by` in `issue_history`; recheck endpoint `POST /api/issues/<key>/recheck` (deterministic validity check).
- Stale badge "🕓 Xh without detection" + a recheck button on cards.

### UI/UX
- **378** — Drag-drop ordering of dashboard widgets (localStorage).
- **380** — Saved issue filters (localStorage, quick switching).
- **385** — Multi-select of agents: checkboxes + bulk bar (group/maintenance/ignore/delete).
- **386** — Named chat conversations (save/open/new).
- **390** — Breadcrumb in modals (chip "← Back to Issues").
- **392** — Loading skeletons instead of spinners in the issues modal.
- **395** — Inline expansion of issue cards: a click expands the full message + timeline without a modal.

### Integrations & Ops
- **424** — CLI client `sentinel-cli` (stdlib-only): `status`, `issues`, `ack`/`resolve`, `agents`, `digest`, `slo`; X-API-Key auth, config via env / `~/.config/sentinel-cli.conf`.
- **329** — Bulk agent deployment: list/CSV of hostnames → registration → SSH for-loop or Ansible playbook.
- **292** — Optional processing of rotated logs (`process_rotated_logs`): `.log.1`/`.log.1.gz` (<24h) at startup.

### Fixes
- The internal watchdog used `http://` even with HTTPS enabled → false "Web UI unresponsive" (now respects `HTTPS_ENABLED` + `verify=False`).
- AI task watchdog: naive-local vs UTC `processed_at` → on UTC+2 it reset running tasks (duplicate processing); unified to UTC.
- Stored XSS: the hourly joke inserted host/plugin from agents without `html.escape`.
- CPU ollama fallback: wrong payload format on a `/v1/` URL + did not parse `choices[]`.
- AI timeout 90 s hardcoded → config `ai_timeout_seconds` (default 180).

## [2026.06.022] - 2026-06-11

**Summary:** Massive milestone — the remaining ~50 TODO items, new tests (security + integration), documentation update.

### New features — Security
- **350** — Secrets masking: `/api/config/view` masks password/token/secret/api_key as `***`
- **353** — Audit of 403/401 accesses into `sentinel_errors` (scan detection)
- **354** — SSRF protection: `/api/admin/validate_url` rejects private IP ranges
- **356** — Rate limit `/api/analyze/*`: max 10 req/min per IP
- **359** — Security headers test: `/api/admin/security_check` returns grade A/B/C/D

### New features — Performance & Stability
- **366** — `prune_issue_history(days=90)` + call from the scheduler; retention policy for issue history
- **367** — VACUUM after >10k deleted records in `prune_telemetry` + `prune_issue_history`
- **369** — HTTP cache headers for static files: ETag + max-age + 304 conditional GET
- **371** — Telemetry write batching for `save_telemetry_snapshot()` via a buffer
- **372** — WS message dedup: duplicate messages of the same type within a 1 s window skipped
- **373** — `/api/v1/ingest/bulk`: an array of alerts at once (less HTTP overhead)
- **374** — Startup time profiling: duration of init phases logged
- **375** — Memory watchdog: background thread, RSS >1.5GB → warning + telemetry

### New features — Analytics & Monitoring
- **314** — Log parser efficiency report in Tools → tracking `sentinel.lines_parsed_per_min`
- **339** — Timezone display config: `DISPLAY_TZ`, `/api/timezone/info`, `/api/timezone/convert`
- **398** — Composite health score per host: `/api/agents/<hostname>/health_score` (0-100, A-D grade)
- **399** — Issue forecast: `/api/analytics/forecast` with linear regression (7-day outlook)
- **405** — Incident postmortem: `/api/issues/<key>/postmortem` AI-generated Markdown
- **407** — Heartbeat URL monitoring: `HEARTBEAT_URLS` config, ping in the scheduler
- **409** — SSL certificate expiry check (<14 days → security issue)

### New features — Integrations
- **351** — Agent token bulk rotation: `/api/agents/rotate_all_tokens`
- **373** — `/api/v1/ingest/bulk` endpoint
- **415** — Gitea issue sync: `GITEA_URL/TOKEN/REPO`, critical issue → Gitea repo
- **425** — Webhooks on issue lifecycle (CREATED/ACKNOWLEDGED/RESOLVED)

### New features — UI/UX
- **377** — Issue copy as Markdown: `/api/issues/<key>/markdown` + JS button
- **387** — Chat suggested queries: contextual chips below the input area
- **393** — Toast queue: max 3 visible, stack overflow → drops the oldest

### Tests
- **tests/test_security.py** — 10 security tests: brute force, API scopes, hostname injection, secrets masking
- **tests/test_integration.py** — 7 integration tests: the whole issue lifecycle in a real DB
- **tests/bench_dashboard.py** — dashboard performance benchmark
- **Makefile** — added `make ci` target (lint + test)
- Total: **118 tests OK**

---

## [2026.06.021] - 2026-06-11

**Summary:** Batch 10 — Runbooks UI, Keyboard+ARIA, Grafana annotations, SSH known_hosts UI, S3 backup, Config schema validation, Graceful shutdown, SIGHUP hot-reload, Instance name in alerts, Log level endpoint.

### New features
- **305** — Runbooks tab in Tools with a CRUD list + opening in the runbook modal
- **308** — ARIA `role="dialog"`, `aria-modal`, `aria-labelledby` on all `.modal-overlay` at init; the Escape handler for closing already existed
- **326** — Grafana annotations: `_send_grafana_annotation()` on a critical/security alert, config `grafana_annotations.url/api_key`
- **328** — SSH known_hosts UI in the agent detail: display of keys, Rescan, Delete; API endpoints `/api/agents/<h>/ssh_keys`
- **330** — S3/MinIO backup: `/api/admin/backup/download` (tar.gz) + `/api/admin/backup/s3` (upload to S3)
- **331** — Config schema validation (jsonschema): critical fields web.port, worker_threads, db_retention_days etc.
- **335** — Graceful SIGTERM: flush of the telemetry buffer + MQTT `sentinel/status: offline` event
- **336** — SIGHUP hot-reload extended: also reloads watcher patterns + plugins (DETECTORS, LOG_GROUPS)
- **337** — Instance name as a prefix in all notification titles (`[Instance] CHANNEL alert`)
- **338** — `/api/admin/log_level` GET/POST — change the log level at runtime without a restart

---

## [2026.06.020] - 2026-06-11

**Summary:** Modern interactive charts with min/max/avg — dashboard trend chart, timeline chart, agent detail telemetry.

### Charts — rework
- **Dashboard trend chart** — dashed average line, tooltip shows total+MAX/MIN marker, stacked bar with correct channel colors
- **Dashboard donut** — cutout 68%, the center shows the total number of issues, tooltip with percentages, hover effect
- **Alert timeline chart** (Tools → Alert Timeline) — same as the dashboard: avg line, MIN/MAX in the tooltip
- **Agent detail telemetry sparklines** — min/max/avg badge above each chart, dashed avg line in the chart, interactive tooltip with the value

---

## [2026.06.019] - 2026-06-11

**Summary:** Batch 10 — Discord/Telegram/Opsgenie, Zabbix inbound, analytics tab, health trend chart, agent drift alert, config snapshot diff, joke_log bugfix.

### New features
- **301+303** — Analytics tab in Tools: SLA resolution time table + alert fatigue Chart.js bar chart
- **315** — Agent offline duration tracking: the offline duration is stored in telemetry on reconnect
- **318** — Health snapshot trend: Chart.js line chart (score+issues 7 days) on the dashboard
- **320** — Agent version drift alert: an issue on registration if older than 30 days
- **321** — Discord webhook (`_send_discord`, Embeds format with color by severity)
- **322** — Telegram bot notifications (`_send_telegram`, sendMessage API)
- **323** — Opsgenie integration (`_send_opsgenie`, Events API v2)
- **325** — Zabbix inbound webhook `/api/inbound/zabbix` (flat JSON Zabbix Media Type format)
- **333** — Config snapshot diff: endpoint `/api/config/history/diff?from=X&to=Y` + extended config_diff tab with snapshot selectors

### Fixed
- **Joke log bug**: `ChatService` was not imported in `api_infra_joke` — `except Exception: pass` silently swallowed a `NameError`, so jokes from dblclick were not saved to `joke_log`. Fixed by adding `from ..chat_service import ChatService as _CS`.

---

## [2026.06.018] - 2026-06-11

**Summary:** Batch 10 — API key scopes, SocketIO backpressure, flapping widget, audit trail, self-health alert, weekly digest, scoping for API keys.

### New features
- **287** — API key fine-grained scopes: `read:issues`, `write:actions`, `admin:users` + backward compatibility; UI select updated
- **299** — SocketIO backpressure: `frontend_queue = Queue(maxsize=500)`, `_enqueue_frontend()` with drop-oldest; `put_nowait()` in actions.py
- **302** — Flapping issues widget on the dashboard: async `_loadFlappingWidget()` with `/api/analytics/flapping`
- **311** — Audit trail viewer in Settings: button + inline panel `/api/admin/audit_trail` (config+SSH+actions)
- **312** — AI queue backlog alert: if `queue_depth > 50` → SENTINEL_SELF_HEALTH issue
- **316** — Weekly digest extended: flapping issues + average resolution time (`get_flapping_issues`, `get_resolution_time_stats`)

### Confirmed done
- **307** — Dark/light theme toggle icon (moon) in the header has existed from before
- **310** — Triage view toggle button in the issues modal has existed from before
- **317** — Prometheus pushgateway implemented in _save_sentinel_self_metrics (148)
- **319** — False positive hit_count increment in api.py + display in the FP table

---

## [2026.06.017] - 2026-06-11

**Summary:** Batch 10 — security, performance, DB management UI, session timeout.

### Security
- **285** — Auto-register rate limit: max 10 attempts/min per IP for agent auto-registration
- **286** — Session role refresh from the DB every 5 min (detects role changes at runtime)
- **348** — Session absolute timeout: the session expires after 12h (configurable `security.session_max_hours`)

### Performance
- **289** — SMTP port 465 SSL: `smtplib.SMTP_SSL()` for port 465, STARTTLS remains for 587
- **290** — Env var cleanup: `{SECRET:ENV_VAR}` variables deleted from `os.environ` after substitution
- **297** — Batch SSH per-host timeout: `timeout=15s` in `/api/ssh/batch` (previously 30s blocked the other hosts)
- **298** — WAL checkpoint tuning: `wal_autocheckpoint=200` (was 500), `PRAGMA synchronous=NORMAL`, explicit checkpoint after prune_telemetry

### DB Management UI (313 + 300)
- **300** — `/api/admin/aggregate_telemetry` endpoint + `/api/admin/db_stats` endpoint
- **313** — DB panel in the Settings modal: size + record counts (problems/history/telemetry), buttons "Prune now" and "Aggregate telemetry"
- **304** — Confirmed done (the changes since login banner has been in script-core.js from before)

---

## [2026.06.016] - 2026-06-11

**Summary:** Password hashing (bcrypt), issues cache lock, composite DB indexes.

### Security & Performance

- **Bcrypt password hashing (347)** — `_check_password()` in `auth.py` detects the `$2b$` prefix and verifies via bcrypt; plaintext fallback for backward compatibility. Config: `web.password_hash: "$2b$12$..."` (takes priority over `web.password`). New endpoint `/api/config/hash_password` + UI button "Hash password" in Settings generates a hash ready to paste into config.yaml. The viewer analogously via `web.viewer_password_hash`.
- **Issues cache lock (364)** — `_issues_cache_lock = threading.Lock()` with the double-checked locking pattern: a fast read path without the lock (GIL-safe), write + rebuild always under the lock. Prevents concurrent cache rebuilds from multiple threads.
- **Composite DB indexes (365)** — added `idx_problems_plugin_ch_ts (plugin_name, channel_type, last_seen)` and `idx_issue_hist_plugin_ts (plugin_name, resolved_at)` to `init_db()`. Created in the existing DB automatically at startup.

---

## [2026.06.015] - 2026-06-10

**Summary:** Four priority items from the security analysis — 2FA/TOTP, watcher thread-safety, notifier retry queue with exponential backoff and per-severity throttling.

### New features

- **2FA / TOTP (346)** — the whole stack: pyotp, DB table `user_totp`, functions `totp_setup/enable/disable/verify` in `state_issues.py`, two-step login flow in `routes/main.py` (valid login → TOTP step), endpoints `/api/2fa/status|setup|enable|disable`, UI panel in the Settings modal with a QR code (base64 PNG, qrcode lib). Works with Google Authenticator / Authy. An admin can deactivate 2FA for any user.
- **Watcher thread-safety (361)** — `LogHandler._file_positions` protected by `threading.Lock` (`_pos_lock`); position read and write, delete and moved events — all through the lock. Prevents a race condition during log rotation and concurrent processing of inotify events from multiple threads.
- **Notifier retry queue (362)** — the `_with_retry()` wrapper runs every channel; on an exception it enqueues into `_retry_queue` (deque maxlen=200). The background thread `NotifierRetry` retries with delays 30s/120s/300s (max 3 attempts), then `logger.warning`.
- **Notifier per-severity throttle (363)** — `_THROTTLE_BY_SEV` dict: `critical/security/root` 15min, `high` 1h, `medium/low/agent/infra` 4h. Replaces the hardcoded `THROTTLE_SECONDS=3600` for all channels.

### Dependencies

- `pyotp>=2.9.0` — TOTP implementation (RFC 6238)
- `qrcode>=8.2` + `pillow` — generating QR codes as PNG

---
## [2026.06.014] - 2026-06-10

**Summary:** Security hardening round 2 — fixes for critical findings from the overall security analysis (brute force on form login, XSS in AI responses, SSH hostname validation, config backup, int parameter validation) + setup wizard fix.

### Security

- **Brute-force protection on form login (281)** — `/login` POST now checks `is_ip_banned()` (returns 429) and registers failures via `register_failed_login()`; previously the form login bypassed the protection entirely, which covered only Basic auth. IP ban after 5 attempts for 300 s (configurable in `security.login_max_attempts/login_ban_time`).
- **XSS in AI responses (283)** — `routes/issues.py`: the AI reply in `/api/analyze/active_issues`, `/api/analyze/trend_report` and AI correlation went into `innerHTML` without `html.escape()`. The AI quotes log content, so attacker-controlled text in logs could inject HTML/JS into an admin session. All AI replies are now escaped; error messages as well.
- **Hostname validation in SSH endpoints (282)** — `_valid_host()` regex `^[a-zA-Z0-9][a-zA-Z0-9._-]{0,253}$` in `/api/ssh/execute`, `/api/ssh/stream` and `/api/ssh/batch`; prevents injection via the host parameter.
- **Config restore backup (284)** — `/api/config/restore` backs up the current config to `/var/lib/sentinel/config_backups/config_<ts>.yaml` before overwriting it (keeps the 10 most recent).
- **Integer parameter validation (288)** — 20 occurrences of `min(int(request.args.get(...)), MAX)` without a lower bound replaced with `int_param(value, default, 1, MAX)`; negative values can no longer generate invalid SQL `datetime()` intervals, and invalid input returns the default instead of HTTP 500.

### Fixed

- **Setup wizard `sentinel_init.py`** — generated a config incompatible with `config.py`: section `teams` → `teams_channels`, `home_assistant` → `homeassistant`, `mqtt.password` → `mqtt.pass`, LDAP `viewers` → `viewer_users`. Added a prompt for admin/viewer passwords (rejects the default "admin"), an ntfy section + gotify/smtp/matrix stubs, and removed unknown keys (`chromadb_path`, `log_file`).
- **Sparkline fetch** — `days=0.04` (invalid int) → `days=1` in `_drawAgentListSparklines()`.

---

## [2026.06.013] - 2026-06-10

**Summary:** Completion of the remaining TODO items 250–280 — analytics reports, sparklines in the agent list, Gotify/Matrix/ntfy/SMTP integrations, HA action config, scheduled actions in agent detail, resolution time tracking fix.

### New features

- **Telemetry query cache (250)** — the `/api/dashboard` sparklines query is cached for 5 minutes (`_dashboard_sparklines_cache`).
- **Issue resolution time stats (258)** — fixed `_archive_problem()`: it now stores `first_seen` from `problems` into `issue_history`; `/api/analytics/resolution_time` returns real data.
- **Top flapping issues (259)** — `/api/analytics/flapping` — issues that recur most often.
- **Alert fatigue report (260)** — `/api/analytics/alert_fatigue` — false positive stats per plugin.
- **Change detection after login (262)** — `/api/analytics/changes_since_login` — number of new/resolved issues since the last session.
- **Log parser error rate (263)** — watcher.py tracks `sentinel.lines_parsed_per_min` in telemetry.
- **Mini CPU/RAM sparklines in the agent list (264)** — the `_drawAgentListSparklines()` function draws Chart.js mini charts into canvas elements in the agent table.
- **"Scheduled actions" tab in agent detail (269)** — `_appendScheduledActionsSection()` + `/api/agents/<hostname>/scheduled_actions` endpoint.
- **Gotify integration UI (274)** — status/toggle/save/test endpoints + display in the Connection modal.
- **Matrix integration UI (277)** — status/toggle/save/test endpoints + display in the Connection modal.
- **HA Action config (278)** — `HA_ACTION_SERVICE` + `HA_ACTION_ENTITY` in config.yaml; `send_ha_action()` in notifier.py is called for security/root alerts.
- **ntfy/SMTP in the Connection modal** — added as rows in the Integrations section.

### Fixed

- `_archive_problem()` now correctly propagates `first_seen` into `issue_history`, which enables resolution time calculation in analytics.
- `load_config()` now loads the ntfy/gotify/smtp/matrix/ha_action sections from config.yaml.
- Integrations status/toggle/save endpoints extended with ntfy, gotify, smtp, matrix.

---

## [2026.06.012] - 2026-06-10

**Summary:** Security hardening (CSRF, SSH, tokens, secrets), architecture refactoring (scheduler, notifier extraction), code audit and UI fixes (mobile responsiveness, UNKNOWN category, broken modals).

### Fixed (bugfix)

- **`_DASH_WIDGETS` duplicate declaration** — a `SyntaxError` caused the whole `script-ui.min.js` to be rejected; no modals worked. Renamed to `_SYS_SECTION_CATS` in `script-modals.js`.
- **UNKNOWN category in issues** — the HA detector stored `"cluster":"UNKNOWN"` in the JSON details; the grouping logic took it as a valid value. Fixed in `routes/issues.py`.
- **LIVE chat context `plugin_name=?`** — the `/api/v1/issues` endpoint did not return `plugin_name`. Added.
- **CSP blocked cdnjs.cloudflare.com** — highlight.js did not work. Added to the Content-Security-Policy.
- **Header z-index** — `position: relative` was missing; z-index 200 had no effect. Fixed.
- **Mobile responsiveness of issue cards** — `[data-issue-card]` is not a flex container, so the old mobile CSS `flex-direction:column` had no effect. Added the classes `.issue-row-inner`, `.issue-content-area`, `.issue-actions`; on mobile the action buttons wrap below the content.
- **Joke (logo)** — the AI returned a "Generating a joke:" prefix instead of the joke itself. Reworked to pre-generated templates with real data (offline servers, plugin names, issue counts), without AI latency.

### Security

- **CSRF protection** — token in session + cookie (SameSite=Strict) + a global `window.fetch` wrapper automatically adds `X-CSRF-Token` to all POST/PUT/DELETE requests.
- **Hardcoded token removed** — `sentinel_secret_token_2026` replaced with an auto-generated persistent token in `/var/lib/sentinel/client_api_key` (mode 600).
- **SSH hardening** — new `sentinel/ssh_utils.py`: `build_ssh_cmd()` replaced 4 occurrences of `StrictHostKeyChecking=no` with `accept-new` + `UserKnownHostsFile`; `scan_host_key()` runs `ssh-keyscan` on agent registration.
- **X-Forwarded-For** — `get_real_ip()` reads the real client IP behind a reverse proxy, only from `TRUSTED_PROXIES` (configurable in config.yaml).
- **Revoked sessions in DB** — `revoked_sessions` table; revocation survives a restart.
- **Default password warnings** — CRITICAL log + UI banner if `WEB_PASS == "admin"`.
- **Persistent SECRET_KEY** — loaded from the file `/var/lib/sentinel/secret_key`, generated once.
- **HMAC signing of webhooks** — `_verify_webhook_auth()` supports `X-Hub-Signature-256` as well as the token query param + replay protection via `X-Webhook-Timestamp`.
- **Configuration audit trail** — `config_audit` table (who, when, IP, which keys) on every config update.
- **Hostname validation** — regex `^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$` in the register and ingest endpoints.
- **SSH command pre-validation** — `_pre_validate_ssh_command()` checks the allowlist in `actions.py` before an SSH call.
- **ENV secrets in config.yaml** — support for `{SECRET:ENV_VAR}` syntax, recursive substitution.

### Performance

- **DB indexes** — added `idx_problems_severity` and `idx_telemetry_cat_metric_ts` (composite).
- **`get_active_issues()` cache** — 5 s TTL in-memory cache; invalidated on `save_problem()` and `mark_resolved()`. Fewer DB queries with 30 s polling.
- **Agent badge cache** — fetch at most once per 10 s instead of on every render.
- **Conversation history limit** — max 100 messages.
- **WebSocket watchdog** — 45 s of silence → force reconnect.
- **Geo-IP cache and session GC** — hourly cleanup in the scheduler.

### Added

- **`sentinel/notifier.py`** — outgoing notifications (Teams, Webhook, PagerDuty, Slack, ntfy.sh, Gotify, SMTP, HA) extracted from `ChatService`; standalone `send_notification()`.
- **`sentinel/scheduler.py`** — background maintenance loop extracted from `ChatService`; `Scheduler` class with three levels (minute, hourly, nightly).
- **`sentinel/ssh_utils.py`** — central SSH security module.
- **ntfy.sh notifications** — `NTFY_ENABLED`, `NTFY_URL`, `NTFY_TOKEN` in config.yaml.
- **Gotify notifications** — `GOTIFY_ENABLED`, `GOTIFY_URL`, `GOTIFY_TOKEN`.
- **SMTP email** — `SMTP_ENABLED`, `SMTP_HOST/PORT/USER/PASS/FROM/TO`, STARTTLS.
- **Issues bulk CSV export** — button in the bulk bar + `Alt+E` shortcut.
- **Chat export to Markdown** — button in the input area.
- **Dashboard live clock** — clock in the dashboard header.
- **`Alt+A`** — bulk acknowledge, **`Alt+E`** — CSV export (keyboard shortcuts).
- **DB size alert** — `_run_sentinel_health_checks()`: warning if DB > `DB_SIZE_ALERT_MB`.
- **Synthetic HTTP health check** — `SYNTHETIC_CHECKS: [{name, url, timeout}]` in config.yaml.
- **No-agent alert** — critical issue if no agent sends a heartbeat for >5 min.
- **SIGHUP handler** — `config.load_config()` without a restart.
- **Agent deployment helper** — `_showDeployHelper(hostname)` generates an install one-liner.
- **Hourly joke log** — "Joke history (24h)" tab in "About Sentinel".
- **`/healthz` endpoint** — JSON health probe for Kubernetes/UptimeKuma (DB check, HTTP 503 on error).
- **`/status` reworked** — modern design, filtering of hw/alert agents, 30 s auto-refresh.

### CI/CD & Quality

- **`.gitea/workflows/ci.yml`** — Gitea Actions: pytest + node --check + make build.
- **`pre-push` git hook** — local safety net (JS check + pytest).
- **`requirements.txt`** — 13 pinned dependencies.
- **`.min.js` out of git** — build artifacts removed from the repo, built on deploy.
- **`eslint.config.js`** — `no-redeclare=error` catches duplicate JS declarations.
- **`pyproject.toml`** — ruff configuration, `make lint` target.
- **12 route tests** — Flask test client: status, issues, agents, CSRF, hostname injection.
- **`CONTRIBUTING.md`** — architecture ASCII diagram, development workflow, security rules.
- **21× `except: pass`** → `logger.warning()` in `state_issues.py` and `chat_service.py`.

## [2026.06.011] - 2026-06-09

**Summary:** Completion of all [A] items from todo.md — fullscreen issue detail, capacity forecast, telemetry window comparison, Prometheus pushgateway, CVE scanner, file integrity monitoring, Ansible runner, HW metrics (net/GPU/SMART/UPS).

### Added

- **137** — Issue fullscreen overlay: click the ↕ icon → full screen with issue detail, AI analysis, comments and similar incidents (Esc to close)
- **148** — Prometheus pushgateway: `prometheus.pushgateway_url` in config.yaml → periodic PUT of sentinel metrics
- **150** — Comparison of two telemetry time windows: "Comparison" tab in Tools, delta and % difference calculation
- **151** — Capacity forecast: `/api/predictions/capacity` + "Capacity forecast" button in the Capacity tab (linear regression, TTL until disk/RAM is full)
- **171** — CVE scanner: `/api/agents/<hostname>/cve_scan` → `apt list --upgradable | grep security` or `dnf --security check-update` via SSH, results in agent detail
- **176** — File Integrity Monitoring: `watcher.fim_check()` called every minute, SHA-256 hash of critical files, alert on change (channel: security)
- **181** — Ansible playbook runner: `/api/ansible/run` → path validation, ansible-playbook command assembly, output streaming
- **197-200** — HW metrics via SSH: `/api/agents/<hostname>/hw_metrics` for net (/proc/net/dev), GPU (nvidia-smi/rocm-smi), SMART (smartctl), UPS (apcaccess/upsc); panel in agent detail

### Configuration

- `config.yaml.example` extended: `prometheus.pushgateway_url`, `fim:` section (enabled, paths)
- `config.py`: new global variables `PROMETHEUS_PUSHGATEWAY_URL`, `FIM_ENABLED`, `FIM_PATHS`

## [2026.06.010] - 2026-06-09

**Summary:** Fix of 22 bugs from chyby.md + 8 new TODO features — Grafana/AlertManager webhook reception, Sentinel self-metrics, virtual scroll issues, mobile swipe, responsive charts, chat LIVE tag, LOG Viewer improvements, dashboard settings.

### Fixed (chyby.md)

- **#2** — `auto_clusters`: naive/aware datetime mismatch → `_parse_ts` strips the TZ for consistent comparison
- **#3** — Inline comment was being deleted: `refreshModalIssuesContent` skips re-render while an input has focus or non-empty text
- **#4/#22** — UNKNOWN groups → OTHER; `delete_all` for infra deletes all non-agent/security/root issues
- **#5** — Responsiveness: CSS media queries for the issues modal (max-height by viewport, toolbar wrap)
- **#6** — `_try_auto_remediate` NameError: lazy import of `check_command_allowed` from state_agents
- **#7** — LOG Viewer detector: automatic loading of log lines, panel description, inline form, file name
- **#8** — QR code: `requestAnimationFrame` + visible fallback text
- **#9** — Dashboard: "Public" link → /status, widget settings (hide/show)
- **#10** — Agent health tab: 30 s auto-refresh, clearInterval on close
- **#11/#12** — Heatmap and Geo Map tabs removed from the Tools modal
- **#14** — Similar incidents modal: `background:var(--bg)`, border, padding
- **#15** — Connected clients: external ISP fetch (ip-api.com) removed
- **#16** — Connection status: intRow does not show host/port/URL
- **#17** — AI timeout: error message hidden, subtle hint
- **#18** — Instance badge: click → sentinel-docs.example.com
- **#19** — About Sentinel: redesign without repositories
- **#20** — Chat LIVE tag: enriches the query with the context of active issues
- **#21** — Click on the logo → AI sarcastic joke (6 s toast)
- **#23** — Login: link to /status
- **#24** — AI markdown in chat: `_mdRender()` (bold, heading, code, bullets)

### Added (TODO)

- **184** — Grafana webhook reception (`/api/inbound/grafana`): legacy and unified alerting format
- **194** — AlertManager webhook reception (`/api/inbound/alertmanager`): Prometheus AM format
- **204** — Sentinel self-metrics: RAM, threads, queue, issues, agents_online, load1 → telemetry every minute
- **223** — Mobile swipe on issue cards: right swipe = acknowledge, left = delete
- **225** — Responsive charts: CSS media queries for canvas in the Tools modal
- **226** — Virtual scroll issues: pagination by 50, "Load more" button
- **228** — HTTP caching: was already implemented (marked [X])

### Technical

- `routes/integrations.py` — new endpoints `/api/inbound/grafana` and `/api/inbound/alertmanager`
- `chat_service.py` — new method `_save_sentinel_self_metrics()`
- `routes/issues.py` — `generate_modal_issues_html` with offset/limit, fix of `delete_all` for infra
- `state_issues.py` — fix of `check_agent_thresholds` lazy import
- `script-core.js` — `_enrichWithLiveContext()`, `_mdRender()`, `_detAddSubmit()`
- `script-modals.js` — `_initSwipeGestures()`, `_loadMoreIssues()`, input refresh protection
- `style.css` — responsive media queries for the issues modal and charts

## [2026.06.009] - 2026-06-09

**Summary:** Per-host maintenance window, per-agent thresholds with enforcement, batch SSH to multiple agents, package display via SSH, heartbeat timeout in the UI, QR code for registration, AI suggestion of regex patterns, AI capacity planning, auto-clustering of issues.

### Added

- **Per-host maintenance window (207)** — the `snooze_rules` table extended with a `hosts` column (CSV of hosts; NULL = global). `apply_snooze_rules()` filters the UPDATE by hostname. The Maintenance Windows form has a new "Hosts" field. The agent detail modal has a "Scheduled maintenance windows" section with pre-filled hostname and its own list of windows.

- **Per-agent CPU/RAM alert threshold with enforcement (141)** — new function `check_agent_thresholds(hostname, metrics_dict)` in `state_issues.py`: on every ingest payload with a `metrics: {}` field it checks the rules from the `agent_thresholds` table, creates an issue on exceeding or resolves it on return to normal. Quick buttons CPU >90%, RAM >90%, Disk >85% in the agent detail modal.

- **Labels per-agent (142)** — marked [X], was done since TODO 038.

- **Batch SSH to multiple agents (145)** — endpoint `POST /api/ssh/batch`: parallel SSH via `ThreadPoolExecutor` (max 10 threads, limit 50 hosts), safety + allowlist check, logs per host. New "Batch SSH" modal in the agent health pane with agent checkboxes (online/offline indicator), results per host with OK/FAIL colors.

- **Installed packages via SSH (146)** — endpoint `POST /api/agents/<hostname>/packages`: runs `dpkg-query` with a fallback to `rpm -qa`, parses the output, supports a live `filter` parameter. In the agent detail modal an "Installed packages" section with on-demand loading and an inline filter.

- **Per-agent heartbeat timeout in the UI (153)** — a section in the agent detail modal with a numeric input (30–86400 s), showing the current value or "(global default)". Save and Reset buttons. Functions `_saveHeartbeatTimeout()` and `_clearHeartbeatTimeout()`.

- **QR code for agent registration (155)** — added the offline QR library `qrcode.min.js` (qrcodejs, ~20 KB, MIT). The token modal now generates a 160×160 px QR code with the payload `{hostname, token, ingest_url}`. Security warning next to the QR.

- **AI suggestion of regex patterns from historical issues (158)** — a new "AI pattern suggestion" section in the Pattern Editor modal with a "Suggest" button. `_suggestPatterns()` calls the existing `/api/patterns/suggest`, renders cards with name/plugin/pattern/reason and a one-click add button. `_applySuggestion(i)` adds the pattern and marks it "✓ Added".

- **AI capacity planning (163)** — new "Capacity" tab in the Tools modal. Endpoint `POST /api/reports/capacity_plan`: aggregates telemetry (cpu_pct, ram_pct, disk_pct etc.) per host, sends it to the AI, and the AI returns structured HOST/PROBLEM/RECOMMENDATION/PRIORITY blocks. The UI renders colored cards (high=red, medium=orange, low=green) + a collapsible full AI output.

- **Auto-clustering of issues (168)** — endpoint `POST /api/analyze/auto_clusters`: algorithmic grouping of active issues — (1) the same plugin on 2+ hosts within a 30 min window, (2) the same host with 2+ issues within a 30 min window. Optionally the AI names the root cause with a single prompt for all clusters. "Clusters" button (green) in the issues toolbar, results inline in the modal.

### Technical changes

- `state_base.py` — migration of the `hosts` column into `snooze_rules` (CREATE TABLE + ALTER for existing DBs)
- `state_issues.py` — new `check_agent_thresholds()`, new `hosts` parameter in `add_snooze_rule()`
- `routes/agents.py` — ingest processes the `metrics` field, new `/packages` endpoint, `/api/ssh/batch`
- `routes/issues.py` — new `/api/analyze/auto_clusters`
- `routes/system.py` — new `/api/reports/capacity_plan`
- `routes/actions.py` — new `/api/ssh/batch`
- `sentinel/static/qrcode.min.js` — QR library added

## [2026.06.008] - 2026-06-08

**Summary:** Integration configuration directly in the Notifications modal, per-detector/channel notify toggles, fix of the Connection status modal (uptime, DB size, auto-refresh), heatmap description, AI analysis per category, UNKNOWN category fix.

### Added

- **Integrations — configuration in the Notifications & Integrations modal** — each tab (MQTT, HA, Teams, Webhook, Slack, PagerDuty) has an inline config form with Save and Test buttons. New endpoint `POST /api/integrations/<name>/save` writes to memory and to config.yaml. The status endpoint extended with full values for pre-filling. The MQTT and HA sections removed from the Settings modal (a link remained there).
- **Per-detector notify toggle** — each plugin in Plugin Stats has a 🔔 column (clickable icon). New endpoint `POST /api/plugins/toggle_notify` stores `notify: true/false` in YAML. `state_issues.py` checks the flag before sending an HA/MQTT notification.
- **Per-channel notify toggle** — the 🔔 button next to the Correlation button in the issues modal opens the "Notification settings" modal with two sections: Channels (infra/agent/security/root) and Integrations (on/off). New endpoints `GET /api/channels/notify` and `POST /api/channels/<ch>/notify/toggle`.
- **Bell icon in issue cards** — a subtle 🔔 icon next to the detector name in every issue card, a click opens Notification settings.
- **Heatmap description** — an info box above the canvas explains what the heatmap shows and how to read it.

### Fixed

- **Connection status modal — static uptime** — JS read `st.uptime_seconds` (from `d.stats`), but the API returns `uptime_seconds` in `d.server`. Fixed.
- **Connection status modal — DB size = 0** — the backend called `getattr(state, 'DB_PATH', None)` (does not exist), fixed to `state_base.DB_FILE`.
- **Connection status modal — redesign** — added stat cards (Uptime / Active issues / DB size), auto-refresh every 30 s, AI statistics (requests, errors, latency), DB size formatted in KB/MB.
- **AI Summary/Correlation — current category only** — both functions pass `currentOpenChannel` to the backend; the backend filters issues by channel_type. The result always goes into the chat + a thinking bubble while processing.
- **UNKNOWN category for the availability/ha detector** — `channel_type` in the DB is uppercase (`INFO`, `INFRA`, `CLUSTERS`), the color map in `script-agents.js` looked for lowercase. Fixed: normalization to lowercase + mapping `info → infra`, `clusters → infra`. Correct colors for all categories.
- **Bell button 2× taller** — the global CSS `button { display:flex; padding:12px 20px }` caused the height. Changed to a `<span>` with `display:inline-block` — not affected by the global button CSS.
- **UNKNOWN in plugin stats** — SQL filter `lower(plugin_name) != 'unknown'` in both queries in `get_plugin_stats()`.
- **Detector UNKNOWN in the issue card** — `(i.get('plugin_name') or 'unknown').upper()` → `(i.get('plugin_name') or i.get('channel_type') or '?').upper()`.

---

## [2026.06.007] - 2026-06-04

**Summary:** f2b/security records per technology, UX of action execution, token copying, sentinel-alert satellite, agent re-affirmation, installer polish.

### Added

- **Security/f2b — all records per technology** — `detector_security` (HPC) keeps the full list of catches (IP, type, count) and stores it in the issue detail; the SEC issue card has an expandable `<details>` with all records of the given infrastructure (Cluster-A, Cluster-B, Cluster-C…). No hundreds of separate issues.
- **Token copying** — a "Copy" button in all modals that generate a token (agent/alert-node/HW registration and inline net registration) via `safeCopyText()` (clipboard + fallback window for manual copy).
- **Integrations — configuration in the modal** — for MQTT and HomeAssistant, values can be set in the integration modal (host/port/user/topic, URL/notify service) and saved (via `/api/config/update`, written to config.yaml + reload). Secret fields (password/token) are NOT displayed and an empty value does not overwrite them → no leaking of sensitive data.

### Fixed

- **Action execution (SSH/pending)** — the output is shown even for silent commands (`systemctl restart` → "exit 0, no output") and the modal does not close immediately; the user sees the result.
- **Issue sharing** — clipboard-first with a fallback window (earlier, confirmed).

### Agents / Satellite

- **sentinel-agent** — re-affirms all active issues every cycle so the server does not "forget" them after a restart (delta-only push let them auto-resolve). Applies to both the WORK and HOME agent.
- **sentinel-alert** — update to the new version (mikrotik/pihole/proxy_monitor), fix of the satellite ingest URL (`/api/v1/agent/ingest`).

### Installer

- `sentinel_init.py`: creates `/var/lib/sentinel`, generates a service with `WatchdogSec=900` and `ExecStartPre` (wal_checkpoint).

---

## [2026.06.006] - 2026-06-04

**Summary:** Stabilization of the HPC instance (auto.hpc.cz) — removal of the causes of "UI offline": AI semaphore deadlock, DB contention on the hot read path, and dev server overload by connections. Plus access to root sessions for admin, fix of the DB size in the modal, faster loading and diagnostics of watchdog crashes.

### Fixed

- **AI semaphore deadlock (probably the original "AI query → died, only kill -9 helps")** — `execute_ollama()` internally takes `llm_semaphore`. The endpoints `/api/analyze/correlate`, `active_issues` and `trend_report` took the same `Semaphore(1)` BEFORE calling `execute_ollama` → re-entrant acquisition → permanent deadlock → all AI hung → `stop-sigterm timeout → SIGKILL`. Removed all outer `llm_semaphore.acquire()` calls from `routes/issues.py`; serialization is handled solely by `execute_ollama`.
- **DB contention → web freeze** — `get_pending_actions()` called `prune_expired_actions()` (write under `db_lock`) on the hot read path (every `/api/status_check` poll). It collided with agent ingest → request threads got stuck in SQLite → the accept loop starved → "offline". Prune removed from `get_pending_actions` (expiration is done by the background `action_cleanup_loop`).
- **DB size = 0 in the Connection status modal** — `/api/connection/status` read the non-existent `state.DB_PATH`. Fixed to `state.DB_FILE`.
- **Ollama HTTP timeout 600 s → 90 s** — a single stuck call held a worker (and the semaphore) for up to 10 minutes and set off a connection storm. Safely bounded.
- **`_loadSparklineData is not defined`** — `script-core.js` called a function defined only in `script-modals.js` (loaded later). The initial call deferred to `window.load` + a `typeof` guard.

### Added

- **Root sessions visible also to the `admin` role** (previously only `superadmin`) — `generate_modal_issues_html` in `routes/issues.py`.
- **`api.add_root_audit()`** — idempotent (one active record per server+ip, no duplicates every 5 min) + reverse DNS (the audit shows `IP (hostname)` = who it is).
- **`faulthandler.enable()`** — on a watchdog SIGABRT it prints the tracebacks of all threads to the journal (freeze diagnostics; works even with the GIL held).
- **Dashboard polling 5 s → 30 s** (`script-core.js`) — lower constant load.

### Deployment notes (specific to auto.hpc.cz, outside this repository)

- nginx: `limit_conn 10/IP`, `proxy_read_timeout 120s`, `proxy_next_upstream off`, direct serving of `/static/` with cache (protection against connection storms + faster assets).
- HPC detectors (`sentinel-plugins-hpc`) and collection scripts (`Overhealth`) — see their repositories.

---

## [2026.06.005] - 2026-06-02

**Summary:** Fix of LDAP login (fallback via a direct ldap3 bind), fix of log groups disappearing after config reload, fix of the chat input being treated as a password, fix of DOMContentLoaded in deferred scripts.

### Fixed

- **LDAP login failed after a config reload** — after the watcher detected a `config.yaml` change, `load_config()` was called, but `ldap_manager` (flask-ldap3-login) was not re-initialized → it stayed `None` → login failed silently. Fixed: `_reinit_ldap()` in `watcher.py` after every config reload.
- **LDAP fallback via a direct ldap3 bind** — added a fallback path in `check_auth()`: if `ldap_manager` is `None`, a direct `search + bind` is performed via `ldap3` (without flask-ldap3-login). Works for lldap and OpenLDAP.
- **Log groups disappeared after reload** — inotify `IN_MODIFY` fires on the first written byte of a file (not after `close()`). `load_config()` read an incomplete `config.yaml` → `LOG_GROUPS = {}`. Fixed: `time.sleep(1.0)` before reading in `ConfigHandler.on_modified()`.
- **Chat input offered saving as a password** — `name="sentinel-chat"` + `<input type="password">` in the settings modal on the same page triggered the password manager. Fixed: `type="search"` (the browser does not associate it with credentials) + `autocomplete="new-password"` on all password fields in settings.
- **DOMContentLoaded in deferred scripts** — with the `defer` attribute scripts run after `DOMContentLoaded`, so `addEventListener('DOMContentLoaded', cb)` inside a deferred script never fires. Fixed: `_onReady()` helper in `script-core.js` and `script-modals.js` (checks `document.readyState`).
- **rpizero2 false alarm** — the server was in `DEFAULT_DOWN_SERVERS` (expected offline), although it is normally online. Removed from the list.
- **CSS for `input[type="search"]`** — after changing the chat input type it lost its style (`flex:1`, colors, padding). Added the selector next to `input[type="text"]`.

---

## [2026.06.004] - 2026-06-02

**Summary:** Autofix fix, fix of the Socket.IO offline badge behind a reverse proxy, loading performance optimizations, new tests.

### Fixed

- **`execute_ollama` (EXTERNAL_OLLAMA branch)** — the `messages` parameter was ignored; `[{"role": "user", "content": prompt}]` was always sent. Autofix calls `execute_ollama(prompt=None, messages=[system+user])`, so the API received `content: null` → empty response → "AI Error (No response field)". Now `messages` is used if set.
- **Autofix system prompt** — adjusted to always return a real bash command (diagnostic or corrective), not `N/A`.
- **Socket.IO offline badge behind a reverse proxy** — `transports: ['websocket']` made it impossible to connect through a proxy (router, Cloudflare) without WebSocket upgrade support. Changed to `['polling', 'websocket']` with `upgrade: true` — Socket.IO starts over HTTP long-polling (passes through any proxy) and automatically upgrades to WebSocket if available.

### Performance

- **Static files — Cache-Control** — changed from `max-age=600` (10 min) to `max-age=31536000, immutable` (1 year). The files have `?v=subversion` versioning, so the cache is safely invalidated on every deployment.
- **`defer` on external scripts** — all 7 `<script src>` tags got the `defer` attribute. The browser parses and renders the HTML immediately, scripts download in parallel in the background and run only after parsing completes.
- **`<link rel="preload">`** — added preload hints for critical files (`fa.min.css`, `style.min2.css`, `socket.io.js`, `script-core.min.js`) — the browser starts downloading sooner than the HTML parser discovery scan would normally reach them.
- **Gzip compression** — Flask-Compress was already configured (level 6, min 2 KB), verified that it is active for JS/CSS/JSON/HTML responses (~75% transfer savings).

### Tests

- **`tests/test_v006_features.py`** — 27 new tests for features from version 006:
  - `TestTelemetrySave` (4 tests) — verifies that `save_telemetry_snapshot()` really writes to SQLite (fix of a critical bug of a missing INSERT)
  - `TestTelemetryBuffer` (2 tests) — buffer flush to DB, empty buffer without a crash
  - `TestFalsePositiveMatching` (8 tests) — fnmatch pattern logic, full test of `_is_false_positive()` with a real DB
  - `TestIssueDependsOn` (3 tests) — the `depends_on` column exists, JSON round-trip, multiple dependencies
  - `TestSocketIOTransport` (4 tests) — polling transport present, polling before websocket, upgrade enabled
  - `TestCacheControlHeaders` (3 tests) — `max-age=31536000`, `immutable`, absence of the old value 600
  - `TestDeferredScripts` (3 tests) — all external scripts have `defer`, preload hints present
- **`tests/run_tests.sh`** — added step `[5/5]` for the new test file

---

## [2026.06.003-hpc] - 2026-06-01

**Summary:** Deployment on the HPC production instance (auto.hpc.cz) — compatibility with Rocky Linux 9.7, OpenLDAP, OpenAI-compatible Ollama proxy.

### HPC instance (auto.hpc.cz)

- **Python 3.12** — source runs via `python3.12 -m sentinel -e` (Rocky Linux 9.7 has Python 3.9 as the system one)
- **RAG / embeddings** — fixed the URL `/v1/embeddings` (OpenAI-compatible server) + parsing of `data[0].embedding`
- **LDAP** — OpenLDAP requires the `ldaps://` prefix in the `host` field; removed the hardcoded `objectClass=inetOrgPerson` (LLDAP-specific), optional `ldap.user_object_filter` in the config
- **`api.py`** — `DB_PATH` renamed to `DB_FILE` in `state_base.py`; aliased for backward compatibility
- **`routes/issues.py`** — handled NULL values (`plugin_name`, `host`, `last_line`) from an older DB when rendering issue cards
- **HPC plugins** — deduplication key by source IP (security) / username (login_compute) instead of `hash(whole line)`
- **`routes/chat.py`** — input limit for group/single analysis (last 8,000 / 30,000 characters) — prevents blocking of Flask threads
- **Response language** — prompts detect the language of the user's query (EN→EN, CS→CS)
- **Config** — `infrastructure_mapping`, `detectors`, `prompts` added to `/etc/sentinel/config.yaml`

---

## [2026.06.003] - 2026-06-01

**Summary:** 120 — Network topology from SNMP/CDP data, Canvas force-directed graph.

### Added

- **120 — Network topology**: `topology.py` — builder from agents + manual links + SNMP CDP/LLDP.
- **API** `GET /api/topology/data` — returns nodes + edges for visualization.
- **Canvas force-directed graph** in the Tools "Map" tab — iterative simulation, groups as network nodes, colors by state, legend.
- **SNMP polling** background thread (starts if `topology.snmp_targets` is configured).
- **Config** `topology.manual_links`, `topology.snmp_targets`, `topology.snmp_poll_interval`.
- **snmpwalk subprocess fallback** — if not installed, polling is skipped.

---

## [2026.06.002] - 2026-06-01

**Summary:** Implementation of 10 TODO items: FP classifier, Similar Incidents, Dep Graph, Geo Map, SNMP trap, Async AI worker, HTTPS/HTTP2, Settings extension, UI fixes.

### Added

- **057 — False Positive classifier**: FP patterns in the DB, auto-suppression of matching issues, management in the Tools tab.
- **059 — Similar incidents**: Jaccard text similarity over issue_history, magnifier icon on every card.
- **081 — SNMP trap receiver**: UDP listener, minimal BER parser, OID→channel mapping, no external dependencies.
- **118 — Geographic map**: Leaflet.js + OpenStreetMap, ip-api.com geolocation of public IPs, 1 h cache.
- **119 — Dependency graph**: Canvas-based visualization of issue dependencies, nodes colored by state.
- **126 — Async AI worker**: asyncio event loop instead of ThreadPoolExecutor, asyncio.Semaphore(1) for Hailo.
- **129 — HTTPS/HTTP2**: SSL/TLS support in chat_service.py, hypercorn fallback for HTTP/2, option in sentinel_init.py.

### Fixed

- **Chat input autofill**: -webkit-autofill CSS override (white text on a white background).
- **Settings**: Extended with MQTT, HA, LDAP, Hailo, Log Dir sections + restart checkbox.
- **api/config/update**: YAML load/update/write, support for nested keys (mqtt.*, ldap.*, hailo_ollama.*).

---

## [2026.06.001] - 2026-06-01

**Summary:** Issue dependencies (depends_on) — management of dependencies between issues, modal, API.

### Added

- **Issue dependencies (023)**: New `depends_on` column (JSON array) in the `problems` table. Each issue can depend on N other issues.
- **API endpoints**: `GET/POST/DELETE /api/issues/<key>/depends`, `GET /api/issues/<key>/blocked_by`.
- **UI badge**: The issue card shows an orange badge with the number of dependencies (click opens the modal).
- **UI button**: Admin/superadmin see a chain icon for managing dependencies directly from the card.
- **Depends modal**: Overview of what the issue depends on + what it blocks, adding/removing dependencies.

---

## [2026.05.061] - 2026-05-31

**Summary:** Monitoring modal — heatmap reworked to Canvas, Graph fixed (Chart.js), UI improvements.

### Fixed

- **Graph did not work**: A `<script>` injected via `innerHTML` is not executed by the browser. Rewritten — Chart.js initialization happens directly in JS after the HTML is inserted. The same in Compare (agent compare charts).
- **Heatmap reworked**: The ugly HTML table replaced with a Canvas-based visualization (GitHub style). Color scale of intensity 0–maxVal, numeric values in cells, host + day labels. Legend below the chart.

### Added / Improved

- **Monitoring modal — tabs**: Removed redundant inline `style="color:..."` from the tab buttons — `.tools-tab.active` now correctly highlights the active tab.
- **Patterns inline editor**: Add/toggle/delete/test regex directly in the pane without opening another modal.
- **Compare inline tab**: `agent-compare-modal` moved to the `tools-pane-srovnat` tab with Chart.js charts (initialization fixed).
- **Report**: Card with 2 columns, date picker, preset buttons Today/7d/30d/90d, export section.
- **Log Viewer**: Level filter (ERROR/WARN/INFO/DEBUG), Tail, Copy, line counter.
- **Knowledge base**: Section of indexed files from `/api/kb/files`.

---

## [2026.05.060] - 2026-05-31

**Summary:** UI fixes, SSH stream, config access, improved network management.

### Fixed

- **SSH stream Permission denied**: `api_ssh_stream` read from the non-existent `config.SSH_CONFIG` (empty dict → no `-i` key). Fixed to `config.SSH_KEY_PATH` / `SSH_USER` / `SSH_JUMP_HOST`.
- **Config from the UI for admin**: `/api/config/update`, `/api/system/ssh-config`, `/api/system/ssh-key` blocked users with the `admin` role (required `superadmin`). Fixed to `not in ('admin', 'superadmin')`.
- **sentinel-ai-vision API not connected**: JS expected the field `d.connected`, the device returns `d.status='online'`. Fixed: `d.connected || d.status === 'online'`.
- **Header badge height**: the FA bell has a higher aspect ratio → the notification badge was ~2px taller. Added `height:22px; box-sizing:border-box` to `.badge`.
- **Network management — first open**: `sat-panel-alert` was missing `display:none` → both panels visible at once.
- **Alert nodes not loaded**: `loadSentinelAlertAgents` had a `saLoadingInProgress` guard and a `modal.style.display` check blocking the load; rewritten with the same pattern as `loadSentinelHWDevices` (direct fetch, no guards). The original `fetchSentinelAlertNetwork` had a 5 s timeout that expired on a cold start.
- **Opening the agents/alert modal**: `openAgentManager` and `openSentinelAlertModal` unified — they delegate via `switchSatTab('agents'/'alert')` with `loadData=true`, the same pattern as the HW tab.

### Added

- **Network management — registration modal**: Inline forms removed from the panels; the tab bar got a **"+ Register"** button (on the right). It opens a small modal adapting to the active tab (Agent / Alert Node / HW) with a URL field, a **Test connection** button and token display.
- **Endpoint `/api/system/test-url`**: HTTP availability of a URL (for the registration modal, 6 s timeout).

---

## [2026.05.058] - 2026-05-30

**Summary:** TODO finalization, new tests, fixes, plugin sync, documentation.

### Added / Fixed

- **Tests**: 6 new tests for features in v2026.05.052–057 (agent labels, heartbeat_timeout, telemetry aggregation, issue expiry, settings)
- **Issue expiry fix**: SQLite julianday() comparison + conversion to seconds
- **Translations**: missing `kb_choose_file`, `kb_drop_hint`, `kb_indexed_files` (CS + EN)
- **Plugins sync**: audit_detector, ha_detector, port_detector, services_detector updated in the sentinel-plugins repository

---

## [2026.05.057] - 2026-05-30

**Summary:** Notifications modal, integration unification, PagerDuty, inline tools panes, AI pattern suggest.

### Added

- **Notifications modal**: three separate icons (MQTT/Teams/HA) → one 🔔 icon → unified modal with tabs MQTT/Teams/HA/Webhook/Slack/PagerDuty
- **Tools modal**: the tabs Heatmap/Graph/Config diff/Topology/Changelog/AI Trend/Patterns are inline panes
- **Plugin Graph**: extended with plugin dependency + agent graph + alert distribution
- **001** per-user theme (DB + sync on load)
- **004** fullscreen live tail (button + F11)
- **045** SSH multi-command (`;`) with per-subcommand allowlist check
- **055** POST /api/patterns/suggest — the AI suggests a regex from historical issues
- **070** GET /api/export/prometheus_rules.yaml from SLA/escalation
- **078** PagerDuty Events v2 API

---

## [2026.05.056] - 2026-05-30

**Summary:** v2026.05.056 — tools modal inline panes (interim version).

---

## [2026.05.055] - 2026-05-30

**Summary:** SSH key manager UI, AI output fix, modal z-index fix.

### Added / Fixed

- **SSH key manager**: Settings → SSH key (superadmin) — fingerprint, key upload, config user/jump
- **AI output**: removed html.escape() from AI batch/correlation/trend, prompt adjusted without "Output in HTML"
- **Modal z-index**: WeakMap prevents an infinite loop in MutationObserver

---

## [2026.05.054] - 2026-05-30

**Summary:** Push notifications, sticky toolbar, issue collapse, telemetry compare, logrotate UI, API key brute-force, reports, SSH from the issue card, AI results into chat.

### Added

- **Push notifications** (`007`): `_checkPushNotification()` wired into `updateStatus()` — the browser shows a notification when alerts increase
- **Sticky toolbar** (`008`): the toolbar in the issues modal has `position:sticky; top:0` — stays visible while scrolling
- **Collapsed/expanded issue cards** (`009`): a click on the card (outside the buttons) hides/expands it; CSS `.collapsed` class
- **Telemetry compare** (`068`): "Compare" button in the graph modal → overlay of a second metric on the same Chart.js graph (right Y axis)
- **Logrotate UI trigger** (`093`): `POST /api/system/logrotate` runs `logrotate -f /etc/logrotate.d/sentinel`
- **API key brute-force protection** (`103`): `check_api_key_rate_limit()` — max 20 invalid attempts/min per IP → 429
- **Monthly trend report** (`111`): `GET /api/reports/monthly_trend` — issue counts per channel over 12 months
- **SLA compliance report** (`112`): `GET /api/reports/sla_compliance` — % of issues within SLA + active violations
- **Plugin efficiency report** (`113`): `GET /api/reports/plugin_efficiency` — ack rate, high severity, resolved per plugin
- **SSH button on the issue card**: terminal icon on every issue card (admin+) → opens the SSH modal directly for the given host
- **AI results into chat**: `_batchAiAnalyze()` and `_correlateAiAnalyze()` send the result into the chat (`appendMessage`) — the result stays even after closing the modal; 3 min AbortController timeout
- **Queue detail fixed**: `/api/queue/details` returns `pending` = `chat_queue_depth` (LLM queue) + `db_pending` (DB task queue)

---

## [2026.05.053] - 2026-05-30

**Summary:** LDAP fix, config history, per-agent heartbeat, health score, SSH recording, allowed-commands I/E, telemetry batch, keyboard shortcuts.

### Fixed

- **LDAP login regression** (`099`): `ldap_manager` was being set in the `chat_service` namespace instead of `auth` — `check_auth` in `auth.py` never saw it; fixed via `_auth_mod.ldap_manager = ...`

### Added

- **Config history** (`092`): a snapshot is saved at startup + on every config.yaml change; the UI `/api/config/history` worked, only the startup save was missing
- **Per-agent heartbeat timeout** (`037`): `heartbeat_timeout` column in `agents`; the watchdog uses the per-agent value or the global fallback (`agent_heartbeat_timeout` in config.yaml); `GET/POST /api/agents/<h>/heartbeat-timeout`
- **Agent health score** (`039`): composite score calculation in `get_agent_health()` — status/lag/alerts/maintenance; new endpoint `GET /api/agents/<h>/health-score` with grade A–D; shown in the agent detail modal
- **SSH session recording** (`047`): output limit raised 2KB→8KB; a clickable record in SSH History opens the detail in a new window; `GET /api/agents/<h>/ssh_history/<id>`
- **Allowed commands import/export** (`048`): `GET /api/v1/allowed-commands/export` → JSON download; `POST /api/v1/allowed-commands/import?mode=merge|replace`
- **Telemetry batch insert** (`127`): `save_telemetry()` buffers records; the background thread `_telemetry_flush_loop` flushes every 5 s; fewer DB writes for high-frequency metrics
- **Keyboard shortcuts** (`002`): pressing `?` → overlay with an overview of shortcuts; `Esc` closes the overlay/modal; `r/s/a/n/1-4` for quick navigation

### Technical

- `state._telemetry_buffer`, `_telemetry_buffer_lock`, `_telemetry_flush_loop()`, `_flush_telemetry_buffer()`
- `state.get_agent_labels()`, `set_agent_labels()`, `get_agent_health()` extended with `health_score`
- DB migration: `agents.heartbeat_timeout INTEGER DEFAULT NULL`
- `config.yaml.example`: `agent_heartbeat_timeout`

---

## [2026.05.052] - 2026-05-30

**Summary:** Per-channel issue expiry, telemetry aggregation, SSH streaming, agent labels, Slack webhook, DB vacuum.

### Added

- **Per-channel issue expiry** (`025`): `issue_expiry_days` in config.yaml; active issues older than N days are auto-resolved regardless of the agent; per-channel granularity (infra/agent/security/root)
- **Telemetry aggregation** (`066`): `aggregate_telemetry(hours)` in state.py; raw records older than N hours are compressed into a single average per metric per hour; run in the cleanup loop (03:00); configurable `telemetry_aggregate_after_hours`
- **SSH output streaming** (`046`): `POST /api/ssh/stream` SSE endpoint; the SSH modal shows output progressively via `fetch+ReadableStream` instead of blocking waiting; safety + allowlist guard remains
- **Agent labels/metadata** (`038`): `labels` column (JSON) in the `agents` table; `GET/POST /api/agents/<hostname>/labels`; UI in the agent detail modal — display, add, remove labels; labels also returned in `/api/agents/<hostname>/detail`
- **Slack webhook** (`079`): `slack:` section in config.yaml; `_send_notification` sends to Slack; `/api/integrations/slack/status`, toggle, test
- **DB vacuum** (`130`): confirmed — exists since v2026.05.048 (`daily_cleanup_loop`, Sunday 03:00)

### Technical

- `state.aggregate_telemetry(raw_after_hours)`, `state.get_agent_labels()`, `state.set_agent_labels()`
- `config.ISSUE_EXPIRY_DAYS`, `config.TELEMETRY_AGGREGATE_AFTER_HOURS`, `config.SLACK_ENABLED/WEBHOOK_URL/CHANNEL`
- DB migration: `ALTER TABLE agents ADD COLUMN labels TEXT DEFAULT '{}'`
- `config.yaml.example` extended with `slack:`, `issue_expiry_days:`, `telemetry_aggregate_after_hours:`

---

## [2026.05.051] - 2026-05-30

**Summary:** Architecture refactoring — `chat_service.py` (5994 lines) split into Flask Blueprints.

### Technical

- **Blueprint architecture**: `setup_routes()` replaced by registration of 8 blueprints; routes moved to the `sentinel/routes/` package
- **`sentinel/auth.py`**: authentication layer extracted (`JsonFormatter`, `requires_auth`, `check_auth`, LDAP helper, session tracking, `_REVOKED_SESSIONS`)
- **`sentinel/routes/main.py`**: main page, login/logout, SocketIO events
- **`sentinel/routes/issues.py`**: all `/api/issues/*`, snooze, suppress, bulk-ack, AI correlation
- **`sentinel/routes/agents.py`**: agent management, sentinel-hw, sentinel-alert, hailo-ollama, ingest
- **`sentinel/routes/actions.py`**: AI actions, allowed-commands, SSH execute
- **`sentinel/routes/system.py`**: sys info, config, patterns, RAG, session management, Prometheus metrics
- **`sentinel/routes/export.py`**: CSV/MD/HTML/SQL exports
- **`sentinel/routes/integrations.py`**: Teams/HA/MQTT/Webhook integrations, inbound webhook
- **`sentinel/routes/chat.py`**: AI chat, SSE streaming, log analysis, file upload
- `chat_service.py` shortened from **5994 → 1840 lines** (−69 %)
- 116 tests passed without change

---

## [2026.05.050] - 2026-05-30

**Summary:** Config validation, agent auto-registration, RAG hot-reload from the UI, sparklines in the topbar, favicon badge with the alert count.

### Added

- **Config validation** (`091`): `_validate_config()` called after every `load_config()`; detects unknown keys, the default password `CHANGE_ME`, an invalid port, non-existent paths, bad SLA/escalation rules; WARNING log only, not a fatal error
- **Agent auto-registration** (`036`): `auto_register_token` in config.yaml; the agent sends this token → Sentinel registers it automatically and generates a unique token; empty = disabled
- **RAG hot-reload from the UI** (`058`): `POST /api/rag/reindex` starts re-indexing in a background thread; `GET /api/rag/status` returns the state; "Re-index KB" button in the Settings modal with status polling every 2 s
- **Sparklines in the topbar** (`069`): mini Canvas sparkline in the Issues badge (12 h trend of the alert count); data from `health_snapshots`; updated every 5 minutes
- **Favicon badge** (`006`): the Canvas API dynamically redraws the favicon — a red number with the total alert count; the title bar updated to `(N) Sentinel Commander`; updated on every `updateStatus()`

### Technical

- `_validate_config()` with the `_KNOWN_KEYS` set in config.py
- `AUTO_REGISTER_TOKEN` in config.py; auto-reg in the ingest endpoint before `verify_agent_token`
- `_updateFaviconBadge(count)`, `_loadSparklineData()`, `_drawSparkline()` in script.js
- `reindexRag()` with async polling of `GET /api/rag/status`

---

## [2026.05.049] - 2026-05-30

**Summary:** Session management, CSP headers, bulk acknowledge, issue assignee, AI trend report.

### Added

- **Session management** (`101`): `active_sessions` table; tracking of active logins (username, role, IP, user agent, last_seen); a superadmin can revoke any session; revoked UUIDs in an in-memory blacklist; `prune_stale_sessions(24h)` in the cleanup loop; link in the Settings modal
- **CSP headers** (`104`): an `after_request` handler adds `Content-Security-Policy`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy`, `Permissions-Policy` to every Flask response
- **Bulk acknowledge** (`024`): "Acknowledge" button in the bulk action bar; `POST /api/issues/bulk_acknowledge`; acknowledges all selected issues at once
- **Issue assignee** (`021`): `assigned_to` column in problems; `POST /api/issues/<kb64>/assign`; `GET /api/users/list`; `@username` badge on the card; a click opens the user picker; `@—` for quick assignment (admin+)
- **AI trend report** (`056`): `POST /api/analyze/trend_report?days=7`; the LLM analyzes top plugins, hosts, SLA violations; "AI Trend" button in the Tools modal; result in the changelog modal

### Technical

- `active_sessions` table in the DB; `session_register()`, `session_touch()`, `session_remove()`, `list_sessions()`, `revoke_session()`, `prune_stale_sessions()`
- `_REVOKED_SESSIONS` in-memory set; `_SESSION_TOUCH_TS` throttle dict (touch at most 1×/min)
- Session UUID stored in the Flask session as `_suuid`; registered on login, deleted on logout
- `assign_issue(key, username)` with an idempotent DB migration of the `assigned_to` column

---

## [2026.05.048] - 2026-05-30

**Summary:** Triage view, audit CSV, SSH history, AI correlation, Grafana export, maintenance notifications, per-agent thresholds, self-monitor webhook, issue merge, weekly digest. Fix: AI Summary shows the result directly in the modal window.

### Added

- **Issue triage view**: `GET /api/issues/triage` — urgency score = severity×3 + SLA ratio×2 + occurrence score; the "🔥 Triage" button shows a sorted panel directly in the issues modal
- **Audit trail CSV**: `GET /api/export/audit.csv` — action_audit + actions JOIN, admin+
- **SSH history per host**: `GET /api/agents/<hostname>/ssh_history`; shown in the agent detail modal (SSH History section)
- **AI correlation (root cause)**: `POST /api/analyze/correlate` — the LLM groups issues by cause; "Correlation" button next to AI Summary
- **Grafana dashboard export**: `GET /api/export/grafana_dashboard.json` — Grafana JSON with panels for Sentinel's Prometheus metrics
- **Maintenance notifications**: when an agent enters maintenance → notification via HA/webhook/MQTT
- **Per-agent thresholds**: `agent_thresholds` table; `GET/POST /api/agents/<hostname>/thresholds`, `DELETE /api/agents/thresholds/<id>`; UI in the agent detail modal (add/delete)
- **Self-monitoring webhook**: `self_monitor.webhook_url` in config.yaml; Sentinel sends its own health JSON every N seconds
- **Issue merge**: `POST /api/issues/<kb64>/merge` — linked issue → `merged_into` + resolved; `merged_into` column in the problems table
- **Weekly digest**: `weekly_report.day/hour` in config.yaml; content: top recurring, SLA violations, offline agents
- **AI Summary fix**: the result is shown directly in the issues modal as a colored panel (not in the chat)

### Technical

- `ssh_execute_log`, `agent_thresholds` tables; `merged_into` column in problems
- `SELF_MONITOR_WEBHOOK`, `SELF_MONITOR_INTERVAL`, `WEEKLY_REPORT_DAY/HOUR` in config.py
- `state.log_ssh_execute()`, `get_ssh_history()`, `merge_issues()`, `get_triage_issues()`
- `state.set_agent_threshold()`, `get_agent_thresholds()`, `delete_agent_threshold()`
- `_run_self_monitor_webhook()`, `_send_weekly_report()` methods of ChatService

---

## [2026.05.047] - 2026-05-30

**Summary:** Recurring detection, agent config push, telemetry alerts, dashboard layout, topology, changelog, pattern editor, InfluxDB, health history, SSH modal (admin+).

### Added

- **Recurring issues**: an issue with `occurrence_count >= 3` within 24 h → automatic tag `recurring` + severity bumped to `high`
- **Agent config push**: `POST /api/agents/<hostname>/config` stores JSON; returned in the response of the next ingest as `config_update`; `agent_config_queue` table
- **Telemetry alerting rules**: `telemetry_alerts:` in config.yaml — fixed thresholds (above/below) per fnmatch metric; 1 h throttle; creates a TALERT issue
- **Dashboard widget layout**: `openDashLayout()` — toggle visibility of sys monitor sections; state in localStorage; automatically applied after every sys monitor refresh
- **Agent network map** (topology): a modal with agent cards grouped into groups; color = state; data lag badge; click → agent detail
- **Changelog**: `GET /api/changelog` — git log of the last 40 commits; modal with icons by type (feat/fix/chore/docs)
- **Log Pattern Editor**: UI for adding custom regexes; regex tester; toggle/delete; `custom_patterns` table; `GET/POST /api/patterns`, `DELETE/toggle /api/patterns/<id>`, `POST /api/patterns/test`
- **InfluxDB export**: `influxdb:` section in config.yaml; every telemetry snapshot is written to InfluxDB line protocol over HTTP (non-blocking thread)
- **Health Score History**: `health_snapshots` table (hourly); `GET /api/health/history`; Chart.js graph of score+issues in a modal (by clicking the score circle in the sys monitor)
- **SSH modal (admin/superadmin only)**: `POST /api/ssh/execute` — host + command through the allowlist + safety classifier; modal openable from agent detail (SSH button); output in a monospace field
- **i18n**: new CS+EN keys for all new features

### Technical

- `agent_config_queue`, `health_snapshots`, `custom_patterns` tables in the DB
- `TELEMETRY_ALERTS`, `INFLUXDB`, `SLA_RULES` in config.py
- `_write_influxdb()` non-blocking background thread
- `_save_health_snapshot()` called every hour from the cleanup loop
- SSH endpoint: role guard admin+, safety + allowlist check

---

## [2026.05.046] - 2026-05-30

**Summary:** Comment templates, error logging to the DB, SLA tracking, host heatmap, inbound webhook, plugin dependency graph, config diff.

### Added

- **Comment templates**: `comment_templates` table; API `GET/POST /api/comments/templates`, `DELETE /api/comments/templates/<id>`; "Template" button in the comment input → a popup picker fills in the text
- **Sentinel error log**: the Python `_DBErrorHandler` captures ERROR/CRITICAL from all sentinel loggers → `sentinel_errors` table; `GET /api/system/errors`; "System errors" link in the sys monitor (admin+); pruned after 7 days
- **SLA tracking**: `sla_rules:` in config.yaml (channel → hours); badge on the issue card — orange (≤25% remaining), red "SLA +Nh" (after expiry)
- **Host heatmap**: `GET /api/alerts/host_heatmap?days=7`; colored host × day matrix with alert counts; Heatmap button in Tools; choice of 7/14/30 days
- **Inbound webhook**: `POST /api/inbound/webhook?token=X` — maps Grafana/Alertmanager/Zabbix JSON to `save_problem()`; keys: host, plugin, message, severity, status; `inbound_webhook.token` in config.yaml
- **Plugin dependency graph**: `GET /api/plugins/graph` — nodes (log, plugin, channel) + edges; visualization in the Tools modal as a three-column layout
- **Config diff**: `GET /api/config/diff` — unified diff of the current config vs. the example; colored display in the modal; button in Tools
- **i18n**: new CS+EN keys for templates, errors, heatmap, SLA, config diff

### Technical

- `comment_templates` and `sentinel_errors` tables in the DB
- `SLA_RULES: dict`, `INBOUND_WEBHOOK_TOKEN: str` in config.py
- DB error handler: `_DBErrorHandler(logging.Handler)` registered on `logging.getLogger('sentinel')`
- `state.get_host_heatmap()`, `get_comment_templates()`, `add_comment_template()`, `get_sentinel_errors()`, `prune_sentinel_errors()`

---

## [2026.05.045] - 2026-05-29

**Summary:** Issue workflow (acknowledged), SSH jump host, plugin hot-reload, telemetry graphs in agent detail, escalation rules, logrotate, REST API keys, issue timeline.

### Added

- **Issue acknowledged state**: yellow border, badge `✓ ACKNOWLEDGED — user`; ✓✓ button on the card; API `POST /api/issues/<kb64>/acknowledge|unacknowledge`; included in `get_active_issues()`
- **SSH jump host (ProxyJump)**: `ssh_execution.jump_host` in config.yaml; the SSH cmd extended with `-J bastion` if set
- **Plugin hot-reload**: `POST /api/plugins/reload` — reloads plugins without a restart; button in the Settings modal (superadmin)
- **Telemetry graphs in agent detail**: Chart.js sparklines for the agent's top-4 metrics (24 h); shown in the agent detail modal
- **Escalation rules**: `escalation_rules:` in config.yaml; a background loop (60 s) raises the severity of issues older than N hours; notification via HA/webhook/MQTT (without Teams)
- **Logrotate**: `/etc/logrotate.d/sentinel` — daily, rotate 14, compress, copytruncate; install.sh creates it automatically
- **REST API keys**: `api_keys` table (name, scope, hash, expiry); `POST /api/apikeys` returns the raw token (once); DB verification in `requires_auth`; management UI in Settings (superadmin); scope: read/write/admin → viewer/admin/superadmin
- **Issue timeline**: `GET /api/issues/<kb64>/timeline` — chronological axis: comments + auto-remediation + action audit + acknowledge + tags; shown in the comments modal via the "Timeline" button
- **i18n**: new CS+EN keys for acknowledge, escalation, API keys, timeline, plugin reload

### Technical

- `acknowledged_by` + `acknowledged_at` columns in the `problems` table
- `api_keys` table with a SHA-256 hash of the token
- `state.verify_api_key()`, `create_api_key()`, `list_api_keys()`, `delete_api_key()`
- `state.acknowledge_issue()`, `unacknowledge_issue()`
- `state.get_issue_timeline()` — UNION of comments + auto-remediation + action audit + tags

---

## [2026.05.044] - 2026-05-29

**Summary:** Issue prioritization, auto-remediation of service/mount failures, issue tagging, tag cloud, agent detail modal, batch AI analysis, API documentation (OpenAPI/Swagger), action audit log UI, occurrence counter, agent data lag tracking, enhanced daily digest.

### Added

- **Issue severity (priority)**: `severity` column (low/medium/high/critical) in the `problems` table; colored badge on the card (🔴🟠🟡⚪); popup picker on click (admin+); API `POST /api/issues/<kb64>/severity`
- **Auto-remediation**: one-shot SSH fix on a new service failure (`systemctl restart *.service`) or a mount problem (`mount -a`); condition: the command must be in `allowed_commands` with `auto_execute=1`; success → state `VERIFYING`; failure → new issue `AUTOFAIL|...` with the badge `⚡ AUTO-FIX FAILED` and severity=critical
- **Default allowed_commands**: seeded when the table is empty — `systemctl restart *.service`, `mount -a`, `df -h`, `systemctl status *.service` (auto_execute), + manual commands for approval
- **Issue tagging**: `issue_tags` table; API `GET/POST /api/issues/<kb64>/tags`, `DELETE /api/issues/tags/<id>`, `GET /api/issues/tags/all|counts`; tag pills on cards; click on a tag filters; tag modal (add/delete); `#tag` filter in the search bar
- **Auto-tag rules**: `auto_tags:` section in `config.yaml`; fnmatch glob on plugin/host/channel; the tag is assigned automatically on a new issue
- **Tag cloud**: 🏷 button in the issues toolbar → floating panel; text size proportional to count; click filters issues
- **Agent detail modal**: a click on an agent opens a modal with an info table (lag, version, group, registration), alert statistics 24h/7d/total, a list of active issues with severity colors
- **Batch AI analysis**: "AI Summary" button in the issues modal → `POST /api/analyze/active_issues`; max 50 issues → LLM summary with actions; result in the chat
- **OpenAPI/Swagger**: `GET /api/docs` (Swagger UI), `GET /api/openapi.json` — ~30 endpoints documented with schemas
- **Action audit log UI**: button in Actions & AI Proposals → modal with the full audit log; full-text filter; colored event badges; API `GET /api/actions/audit_log`
- **Occurrence counter**: `occurrence_count` column in `problems`; badge `×N` on the card + "since DD.MM HH:MM" date of the first occurrence
- **Agent data lag**: `last_data_lag_ms` column; ingest computes the difference `ingest_time − data_timestamp` from the payload; shown in Agent Health (green/orange/yellow by delay)
- **Agent version in the health row**: version SHA in the agent subtitle in the health dashboard
- **Enhanced daily digest**: top 5 plugins, top 5 hosts, a named list of offline agents
- **Agent self-check API**: `GET /api/agents/<hostname>/issues`, `GET /api/agents/<hostname>/telemetry`
- **i18n**: new keys for severity, auto-remediation, tags, batch AI, agent detail (CS + EN)

---

## [2026.05.043] - 2026-05-29

**Summary:** DB performance, UX improvements, anomaly detection, backup, extended configuration.

### Added

- **plugin_name / host / last_line as columns**: migration of the `problems` table, backfill, indexes — slow `json_extract` removed
- **Maint windows UX**: clickable days of the week (Mon–Sun) instead of a numeric text field; readable display in the list
- **Bulk maintenance groups**: 30m / 2h / ✕ buttons in the Agent Health group header; API `POST /api/agents/group/<group>/maintenance`
- **Resolve notifications for security**: on an `ok`/`resolved` status and also on auto-reconcile — sends `✅ RESOLVED` via Teams/HA/webhook
- **Telemetry anomaly detection**: `save_telemetry_snapshot()` detects a spike >3σ from the 24 h average (min 30 samples, 1 h throttle) → issue `TELEMETRY_ANOMALY`
- **DB backup**: `GET /api/export/db_backup` — SQL dump via `sqlite3.backup()`, link in the sys monitor (superadmin)
- **SSH configuration**: `ssh_execution:` section in `config.yaml` — `key_path`, `user` with fallback to defaults
- **Daily report time**: `analytics.daily_report_hour` in `config.yaml` (default 8)

---
## [2026.05.042] - 2026-05-29

**Summary:** New features — telemetry CSV, HA thresholds, alert suppression rules, agent version tracking, WebSocket reconnect.

### Added

- **Telemetry CSV export**: `GET /api/export/telemetry.csv?days=7&category=HomeAssistant&metric=` — link in the status table next to the incidents CSV
- **Configurable HA sensor thresholds**: `ha_thresholds:` section in `config.yaml` — battery, disk/server/RPi temperatures, voltage, current, 3D printing; falls back to the original hardcoded values
- **Alert suppression rules**: `suppress_rules` table (host_pattern glob + plugin_pattern glob) — filters `get_active_issues()`; "Suppression" tab in the Tools modal (admin/superadmin); API `GET/POST/DELETE /api/suppress/rules`
- **Agent version tracking**: `agent_version` column in the `agents` table; ingest captures the SHA from the top-level `version`/`agent_sha` field or from the `agent_core_updater` event; shown in the agent detail modal
- **WebSocket reconnection**: explicit `io()` configuration (15 attempts, backoff 1–15 s); the badge shows "Reconnecting N/15…"; `reconnect_failed` → prompt to reload; after reconnect: `updateStatus()` + restart of the live tail SSE

### Fixed

- **KeyError `'ingest'`**: `request_history` was a `defaultdict` with fixed keys `{chat, upload}` — access to `'ingest'` crashed the whole ingest endpoint → all agents offline; fixed to `defaultdict(deque)`
- **sentinel-ai-vision "Invalid hostname"**: `/api/sentinel-hw/<hostname>/live` rejected hostnames without the `sentinel-hw-` prefix; fixed with a DB lookup on `category='hw'`

---

## [2026.05.041] - 2026-05-29

**Summary:** Security fix for the SSH key + UI bug fixes.

### Fixed

- **#9 SSH actions — key and user**: `actions.py` now uses `-i /opt/Sentinel/conf/.id_ed25519 -l root`; the key was removed from git tracking, `conf/` added to `.gitignore`
- **#1 Plugin group modal**: `<details>` groups remember their open state during the modal's 3 s auto-refresh
- **#2 RAG badge**: shows `Vector` / `Text` without the needless `RAG:` prefix
- **#3 AI latency**: latency is also written on `GeneratorExit` (interrupted SSE stream)
- **#4 Integration modal**: Toggle/Test buttons have a flex layout and equal width
- **#5 Version**: fixed to `2026.05.041` in `config.py`
- **#6 Issue history**: UNION with the `problems` table → also shows active issues with an ACTIVE/RESOLVED badge
- **#7 AI animation**: `analyzeFile` / `analyzeGroup` show a thinking bubble while waiting
- **#8 Action buttons**: uniform 32×32px flex layout in the pending actions table

---

## [2026.05.040] - 2026-05-29

**Summary:** Fix of 21 bugs from chyby.md + new features (notifications, Prometheus, sparklines, KB upload).

### Fixed

- **#1 Modal filter/bulk selection**: `data-issue-card` attributes were missing in `generate_modal_issues_html()` — filter, checkboxes and bulk operations now work; added an immediate refresh after delete/ignore
- **#5 Agent Health — registration date**: backfill of `registered_at` from `last_seen` for older agents; ON CONFLICT in `register_new_agent()` preserves the original date instead of overwriting it
- **#7 Root audit — garbage IP**: 344 records deleted (timestamps such as `16`, `12`; tmux sessions); server-side regex tightened to IPv4/hostname
- **#8 Prediction — sensor selection**: toggle to hide a sensor (👁 icon), stored in `kv_settings`, reset; "hidden sensors" section
- **#9 "Collaborators"**: fixed the translation of the `other_collaborator_tab` tab
- **#13 Root audit — wrong format**: server-side IP regex prefers IPv4, rejects timestamps (12:01 → "Unknown IP")
- **#14 Copying — browser restriction**: added `safeCopyText()` with an `execCommand` fallback and a modal for manual copying
- **#18 Autofix**: fixed the system/user prompt (no sample JSON in the user message); post-processing rejects placeholder text
- **#21 Multiple IP addresses**: `ip_addresses` JSON column in the agents table, stored on every ingest, shown in the detail modal

### Added

- **#4 Alert timeline redesign**: heatmap rotated (rows = days, columns = hours); KB tab reworked with drag&drop file upload, listing and deletion
- **Automatic notifications** (`_send_notification()`): on a new security/root/clusters alert, sends via Teams/webhook/HA; throttled to 1x/hour per key
- **Prometheus `/metrics` endpoint**: sentinel_info, active_issues, agent_online, telemetry gauges; auth via scrape_token or session
- **Dashboard temperature sparklines**: top 6 hosts by temperature, SVG sparkline charts without Chart.js
- **KB upload/listing/delete API**: `POST /api/kb/upload`, `GET /api/kb/files`, `POST /api/kb/delete`
- **DB VACUUM**: one-off (22→16 MB) + weekly automatic in the watchdog

### Technical fix

- `request.json` → `request.get_json(silent=True) or {}` on 5 endpoints (protection against 500 on a non-JSON body)

---

## [2026.05.034] - 2026-05-27

**Summary:** Fix of a watchdog bug — an agent with a timezone-naive `last_seen` caused an error every minute.

### Fixed

- **Watchdog datetime crash** (`state.py`): `sentinel-hw-rpizero2` had a stored `last_seen` without timezone info; comparing it with `datetime.now(timezone.utc)` raised `can't subtract offset-naive and offset-aware datetimes` every minute; fixed by adding `replace(tzinfo=timezone.utc)` for naive datetimes after parsing

---

## [2026.05.033] - 2026-05-27

**Summary:** Chat fix — the answer was overwritten by an error after the stream finished; added a `hailo_done` flag and `reader.cancel()` after receiving `done`.

### Fixed

- **Chat "answer overwritten by an error"** (`chat_service.py`, `script.js`): after a successful hailo-ollama stream `done:true` arrived, the JS finalized the answer, but then called `reader.read()` again and caught an exception on connection close → the catch block overwrote the whole answer with the text "Communication error"; fixed in two ways: (1) after `ev.done` the JS immediately calls `reader.cancel()` and returns, (2) the server sets `hailo_done=True` and, on an exception after completion, ignores the error without triggering the CPU fallback

---

## [2026.05.032] - 2026-05-27

**Summary:** Chat fix — hailo-ollama `/v1/chat/completions` rejects `stream:true`; switched to `/api/chat` with the native Ollama format.

### Fixed

- **Chat "communication error"** (`chat_service.py`): streaming chat sent `stream:true` to `/v1/chat/completions` — hailo-ollama returned 400 `"streaming not supported on this endpoint"`; fixed by switching to `/api/chat` (derived from the URL) with the native Ollama wire format (`message.content` instead of `choices[0].delta.content`, `done:true` as the stop signal); the fallback to CPU ollama on an NPU error is preserved

---

## [2026.05.031] - 2026-05-27

**Summary:** Agent detail panel — metadata, issue statistics, notes and token regeneration directly from the UI.

### Added

- **`/api/agents/<hostname>/detail`** (`chat_service.py`): returns agent metadata (status, last_seen, registered_at), the number of active issues, the number of issues resolved in the last 7 days, and the last 10 issues
- **`/api/agents/<hostname>/notes`** (`chat_service.py`): saves a note into the `agents.notes` column (admin+)
- **`/api/agents/<hostname>/regenerate-token`** (`chat_service.py`): generates a new token and writes it to the DB; returns the new token for display in the token modal (superadmin only)
- **Agent detail modal** (`script.js`): clicking an agent now shows: status badge, last_seen, registered_at, number of issues, resolved in 7 days; the last 10 active issues; an editable note; a Regenerate token button (superadmin)

---

## [2026.05.030] - 2026-05-27

**Summary:** "Test" button in the integration modal — verify Teams, HA, MQTT, Webhook without waiting for a real alert.

### Added

- **Notification test** (`chat_service.py`, `script.js`): every integration modal (Teams, Home Assistant, MQTT, Webhook) now contains a **Test** button next to Toggle; the `/api/integrations/<name>/test` endpoint sends a test message directly (bypasses the `ENABLED` flag) and returns the result; the output is shown under the button (✅ OK or ❌ error)

---

## [2026.05.029] - 2026-05-27

**Summary:** Confirm modal for running actions — instead of `confirm()`, a full modal is shown with the command, server and risk score; real SSH execution (not a dry run).

### Changed

- **Confirm execute modal** (`index.html`, `script.js`): clicking ▶ in the Actions & AI Proposals panel opens a modal window showing the command, node, cluster, risk badge, reason and a warning that the action is irreversible; the **Run** button performs the action, and the SSH output is shown directly in the modal; `_actionCache` supplies the modal with data without another fetch
- **Real execution** (`chat_service.py`, `state.py`): the `/api/v1/actions/<id>/execute` endpoint now sets mode=`approved` (`state.approve_action_mode()`) before the SSH call, which cancels the dry_run guard in `run_ssh_command_real` — the action is actually executed over SSH

---

## [2026.05.028] - 2026-05-27

**Summary:** Complete rewrite of `hailo_models.py` — Unicode TUI, htop-style HW bars, TPS comparison chart, NPU statistics, disk usage.

### Changed

- **`hailo_models.py` — TUI rewrite** (440 → 619 lines):
  - **Unicode box drawing** (`┌─┐│└┘`) in `box()` for the download/delete modal windows
  - **`draw_header()`**: htop-style CPU/RAM progress bars with `█`/`░` characters, network RX/TX (MB/s), NPU arch + FW version (`hailortcli fw-control identify`), hailo-ollama service status (●ONLINE/●OFFLINE), number of downloaded models, disk usage (GB), system uptime
  - **`draw_detail()`**: TPS bar chart relative to the max TPS of the whole database, type/focus/release/context, model detail described in Czech
  - **`draw_compare()`** — new view toggled with the `[S]` key: all models sorted from fastest, ASCII bar graph of performance next to each model, ● = downloaded, legend
  - **`TYPE_COLORS`**: color mapping by model category (LLM=cyan, Coder=green, Logic=yellow, Instruct/Agent=magenta, Vision=blue, Audio=bright)
  - **`MODEL_DB`**: the `tps` field changed from string to float, added `size_gb` (float) for programmatic calculation
  - **`disk_usage_mb()`**: new helper function summing file sizes in `MODELS_DIR`
  - **`htop_bar()` / `bar()`**: extracted helper functions for consistent progress bar drawing
  - **Scroll indicator** `▐` for long model lists
  - **`argparse`** with `--url` and `--models-dir`, `get_hailo_info()` and `_hailo_svc_cache` preserved
  - All text in Czech with diacritics

---

## [2026.05.027] - 2026-05-27

**Summary:** Deployment of sentinel-agents to all hosts, configuration fix, exclusion of HW devices from the clients panel.

### Added

- **Mass agent deployment** (`pct exec/push`): sentinel-agent installed on 16 LXC containers (pihole, komga, audiobookshelf, uptimekuma, mariadb, navidrome, octoprint, spoolman, lldap, proxmox-backup-server, gitea, jellyfin, motioneye, downloader, minecraft, nextcloud); each with its own token and a configuration matching its services and mounts
- **`excluded_client_ips`** (`config.py`, `chat_service.py`): configurable list of IP addresses of hardware devices that should not be shown in the connected clients panel; default 192.168.2.110 (sentinel-hw rpizero2)
- **`IGNORED_FAILED_SERVICES`** (`config.py`): configurable list of services ignored in both detection and auto-remediation (default: motd-news.service, apt-news.service)
- **Auto-resolve `PORTS|*` issues**: port_detector now resolves the PORTS alert as soon as the port list stabilizes (previously it refreshed `last_seen` indefinitely)
- **Reconciliation of `SERVICE_FAILED|*` issues**: at the end of every scan, services_detector resolves service issues that are not in the current log

### Fixed

- **Agent config — root_login_ignore_ips**: added 192.168.2.115 to all hosts (rpi5, rpi, docs, proxy, server, semaphore)
- **Server mounts config**: fixed the mounts format (list of strings → list of objects with `path:` and `severity:`)
- **Integration modal**: after a toggle, the modal content is refreshed (the status dot and description update immediately)

---

## [2026.05.026] - 2026-05-26

**Summary:** Fix of the integration toggle (Teams, HA, MQTT, Webhook) on a read-only filesystem and fix of the status display after toggling.

### Fixed

- **Integration toggle errno 30** (`chat_service.py`, `state.py`, `config.py`): the `/api/integrations/<name>/toggle` endpoint tried to write to `/etc/sentinel/config.yaml` on a read-only FS; switched to in-memory toggling (`setattr(config, ...)`) with persistence into SQLite (`kv_settings` table); `_apply_db_overrides()` restores the state on restart
- **Stale status after toggle** (`script.js`): after toggling, the integration modal did not show the new state (the dot and description stayed the same); `toggleIntegration()` now calls `openIntegrationModal()` on success to refresh the content

---

## [2026.05.025] - 2026-05-26

**Summary:** Auto-resolve issues — issues are resolved automatically when the agent stops reporting them. Two layers: ingest reconciliation (fast, after 3 missing reports) and a time-based safety net (ONLINE agent without an update for more than N hours).

### Added

- **`reconcile_agent_issues(hostname, reported_keys)`** (`state.py`): after every ingest, compares the active issues in the DB with what the agent currently reports; an issue missing in N consecutive reports (`AUTO_RESOLVE_MISSING_COUNT`, default 3) is automatically resolved
- **Time-based auto-resolve** (`state.py`, `auto_resolve_old_problems`): active issues from ONLINE agents that have not been updated for more than `AUTO_RESOLVE_HOURS` hours (default 4) are automatically resolved — a safety net for plugins that do not emit an explicit OK status
- **`AUTO_RESOLVE_HOURS`** and **`AUTO_RESOLVE_MISSING_COUNT`** (`config.py`): configurable via `config.yaml` (`auto_resolve_hours`, `auto_resolve_missing_count`)
- **SocketIO `issue_resolved`** (`chat_service.py`, `script.js`): the server emits an event on auto-resolve; the frontend updates the UI immediately

---

## [2026.05.024] - 2026-05-26

**Summary:** Fix of the sentinel-hw proxy (session-based auth) and removal of dead code of duplicate standalone modals.

### Fixed

- **sentinel-hw proxy `/api/sentinel-hw/<hostname>/live`** (`chat_service.py`): the device (RPi Zero 2) uses Flask session auth, not a Bearer token; added `_hw_get_session()` — logs in via `/login` (tries config credentials, fallback `admin/sentinel`), caches the session in `_hw_sessions`, and logs in again automatically on expiry
- **Empty tools panels — agent health, alert timeline, plugin statistics** (`index.html`): removed 4 old standalone modals with duplicate HTML IDs (`#maint-modal`, `#agent-health-modal`, `#timeline-modal`, `#plugin-stats-modal`); `getElementById` returned the first (hidden) element instead of the tools pane — the dead code caused the empty panels

---

## [2026.05.023] - 2026-05-26

**Summary:** Fixes of empty dashboards, wrong agent count, the RAG modal and a bug with connected clients. Installation audit.

### Fixed

- **`state.py` — wrong column name** (`created_at` → `last_seen`): `get_agent_health()`, `get_alert_timeline()`, `get_plugin_stats()` used the nonexistent column `created_at`; replaced with `last_seen`
- **`state.py` — plugin_name column does not exist**: `plugin_name` is stored in the JSON field `details`; fixed to `json_extract(details, '$.plugin_name')` in SQL and `json.loads(details)['plugin_name']` in Python
- **Agent count (10/11 → 9/8)**: the badge JS, `api_dashboard` and `get_detailed_metrics()` now filter `sentinel-hw-*` and `sentinel-alert` out of the agent count — they are satellite nodes, not standard agents
- **RAG modal — "unknown"**: `api_rag_info` called the wrong keys; rewritten to `rag.rag_system.get_metrics()` with the keys `rag_model`, `rag_db_items`, `rag_chunks_loaded`
- **Connected clients — sentinel-hw as "admin"**: the `requires_auth` decorator tracked all authenticated requests; added a skip for agent paths (`/api/v1/`, `/api/sentinel-hw/`, `/api/sentinel-alert`)
- **Connection modal — AI section removed**: shows only the server and integrations; the AI engine section was removed
- **Maintenance windows redesign**: flex layout with labels, rounded corners
- **Integration modal** (`script.js`, `i18n.js`): async state fetch, details table, toggle for admin/superadmin

### Added

- **`/api/integrations/<name>/status`** (`chat_service.py`): the endpoint returns the state of a specific integration with sensitive data filtered (tokens shortened, passwords hidden)
- **7 new tests** (`tests/test_improvements.py`): MQTT fields, HA token not disclosed, Teams without webhook URLs, webhook URL shortened, webhook secret hidden, connection status structure

---

## [2026.05.022] - 2026-05-26

**Summary:** Integration modal with connection details and the new `/api/integrations/<name>/status` endpoint.

### Added

- **Integration Status endpoint** (`chat_service.py`): `GET /api/integrations/<name>/status` returns the detailed state of each integration (mqtt/ha/teams/webhook/rag/ai) with sensitive values filtered
- **Integration modal redesign** (`script.js`, `i18n.js`, `index.html`): clicking an integration opens a modal with a details table and a toggle; width 500px; admin/superadmin see the switch

---

## [2026.05.021] - 2026-05-26

**Summary:** Connection status modal, viewer/operator role enforcement in pending actions, operator without delete/ignore, theme persistence without flicker, token regeneration for sentinel-alert agents.

### Added

- **Connection Status modal** (`chat_service.py`, `script.js`, `index.html`): clicking the online badge in the header opens a modal with an overview — hostname, port, version, uptime, WS clients, DB size, AI backend/URL/model/statistics, integration status (MQTT host:port, HA URL, Teams)
- **Backend proxy `/api/connection/status`**: aggregates data from the server configuration and metrics and exposes it safely to the frontend

### Fixed

- **Viewer/operator — pending actions modal** (`script.js`): the Execute/Edit/Re-analyze/Review/Delete buttons are hidden for `window.currentRole === 'viewer'`
- **Operator role — delete/ignore records** (`chat_service.py`): the ignore and delete icons in the issues HTML are rendered only for `admin`/`superadmin`; operator and viewer do not see them (previously an operator could ignore)
- **Theme persistence without flicker** (`index.html`, `script.js`): `toggleTheme()` stores the choice in `localStorage`; an inline `<script>` in `<head>` applies the class before the first paint — no white flash on load
- **Token regeneration for sentinel-alert agents** (`chat_service.py`, `script.js`): revoke-token now generates a new token (not NULL) and returns it; `revokeTokenSA()` shows the new token via `showTokenModal()`
- **Version** bumped to `2026.05.021`

---

## [2026.05.020] - 2026-05-26

**Summary:** Sentinel Satellites fixes — the badge counts both HW and Alert nodes, proxy for live sensor data, copyable token on HW registration, token regeneration on revoke, full translation of HISTORY.md into Czech.

### Fixed

- **Sentinel Satellites badge** (`script.js`): `updateSentinelAlertBadge()` now fetches both `/api/sentinel-alerts/list` and `/api/sentinel-hw/list` and shows the sum of both node types; the badge color reflects the online/offline state of the whole group
- **Live sensor data of HW devices** (`chat_service.py`, `script.js`): added a backend proxy endpoint `GET /api/sentinel-hw/<hostname>/live` — the server fetches `/api/live` from the device's `web_ui_url` and returns the data to the client; the direct fetch from the browser was removed (CORS/network problems)
- **Token on HW device registration** (`script.js`): `registerNewSentinelHW()` now shows the token via `showTokenModal()` instead of `alert()` — the token is copyable and shown only once
- **Token regeneration on revoke** (`chat_service.py`, `script.js`): `POST /api/sentinel-hw/<hostname>/revoke-token` now generates a new token (instead of NULL) and returns it; `revokeHWToken()` shows the new token via `showTokenModal()`

### Added

- **The whole HISTORY.md translated into Czech**: entries .001–.016 (previously in English) translated; the entire file is now in Czech
- **Version** bumped to `2026.05.020`

---

## [2026.05.019] - 2026-05-26

**Summary:** Big UI refactoring — unified Monitoring & Tools modal, standalone modals for sys info/ignored/RAG/queue/history/roles/integrations, "thinking" animation in chat, access rights (viewer/operator/admin/superadmin), auto-deletion of old records, copyable agent token after registration, 2048 token limit for file analysis.

### Added

- **Unified "Monitoring & Tools" modal** (`index.html`, `script.js`): Agent Health, Alert Timeline, Plugin Statistics, Maintenance Windows and KB Reindex are now in one tabbed modal; the quick menu is decluttered — one item instead of five
- **Improved Report modal**: the Export Markdown and Export CSV buttons moved directly into the footer of the Report modal; removed from the list of quick actions
- **Sys Info modal** (`/api/sys_info`): clicking "Server info" opens a standalone modal instead of printing to the chat
- **Ignored modal** (`/api/ignored`, `/api/ignored/<key_b64>`): list of ignored records in its own modal with a "Watch" button; removal via REST DELETE
- **RAG Info modal** (`/api/rag/info`): clicking the RAG badge in the header opens a modal with the knowledge base status (status, docs, chunks, provider, model, paths)
- **Queue Details modal** (`/api/queue/details`): clicking the queue badge opens a modal with queue details (pending, workers, latency, total requests)
- **History modal** (`/api/history`): clicking the version number next to the logo opens a modal with the rendered HISTORY.md
- **Role modal** (`/api/users/roles` GET/POST/DELETE): clicking the role badge opens role management; the superadmin can add/change/delete roles; other roles see the admin contact info
- **Integration Toggle modal** (`/api/integrations/<name>/toggle`): clicking the Teams / Home Assistant / MQTT badges opens a modal with an online/offline switch; the change is written to `config.yaml` and loaded immediately
- **Token modal** after agent registration: after a successful registration a dedicated modal with the token + a Copy button is shown (clipboard API + fallback); the token is shown only once
- **"Thinking" animation** in chat: after a query is sent, a Sentinel icon with animated dots is shown; replaced by the AI answer
- **Access roles** (`state.py`, `chat_service.py`): `user_roles` table in the DB; `check_auth()` checks the DB override before the default role; `_role_for_user()` helper; the LDAP branch distinguishes viewer/operator/admin/superadmin; `get_all_user_roles()`, `set_user_role()`, `delete_user_role()`
- **Auto-deletion of old problems** (`state.auto_resolve_old_problems(days)`): called every 60 s from the cleanup loop; deletes records older than N days (status != active/validating) and records with missing_count > 50

### Changed

- **Delete/ignore/unignore** commands return `{"silent": true}` → no output in the chat, only a silent UI refresh
- **File limit for AI analysis**: file content is truncated to 8,192 characters (~2,048 tokens) before being sent to the LLM; applies to chat and `analyze_single_file`
- **Welcome message** in chat: removed the "Available commands" section; a clean minimalist greeting
- **CSS**: added styles `.tools-tab` (tabs of the tabbed modal) and `.thinking-bubble` (thinking animation)
- **i18n**: added ~40 new keys in cs+en for all new modals and features
- **Version** bumped to `2026.05.019`

---

## [2026.05.018] - 2026-05-26

**Summary:** Dashboard overview modal — a mission control view with charts, statistics and a system overview.

### Added

- **Dashboard modal** (`sentinel/state.py`, `sentinel/chat_service.py`, `sentinel/static/script.js`, `sentinel/templates/index.html`):
  - `GET /api/dashboard` — aggregates data from active issues, agents, AI metrics, plugin statistics, recent alerts; responds in a single JSON object
  - `state.get_recent_issues(limit)` — the last N active issues ordered by `last_seen`
  - `state.get_queue_depth()` — number of pending items in `task_queue`
  - **Stat cards** (6): Active alerts, Snoozed, Agents, Pending actions, AI latency, Uptime
  - **System mini-bars**: CPU/RAM/Disk with colored progress bars (green/yellow/red by load)
  - **7-day trend bar chart** (Chart.js stacked, data from `/api/alerts/timeline`) + **Channel donut chart**
  - **Top 5 active plugins** (today / total) + **Recent 6 issues** feed with channel badges
  - Refresh button; `Promise.all` for parallel fetch of dashboard + timeline data
  - i18n: 21 new keys in cs+en

---

## [2026.05.017] - 2026-05-26

**Summary:** Issue comments — add text notes to alerts directly in the UI.

### Added

- **Issue comments** (`sentinel/state.py`, `sentinel/chat_service.py`, `sentinel/static/script.js`, `sentinel/templates/index.html`):
  - `issue_comments` DB table: `id, problem_key, author, text, created_at` (indexed on `problem_key`)
  - `GET /api/issues/<key_b64>/comments` — list of comments for the given alert
  - `POST /api/issues/<key_b64>/comments` — add a comment (author = logged-in user, max 2000 characters)
  - `DELETE /api/issues/comments/<id>` — delete a comment (admin+)
  - `GET /api/issues/comment_counts` — map `{key_b64: count}` for badge updates
  - Comment icon (`fa-comment-dots`) on every issue card — clicking opens a modal with the thread
  - After a comment is added, the icon changes to a filled one with a counter; `loadCommentCounts()` is called after every refresh of the issues modal
  - Keyboard shortcut: `Ctrl+Enter` submits the comment
  - i18n: 8 new keys in cs+en

---

## [2026.05.016] - 2026-05-26

**Summary:** Alert timeline heatmap, agent health overview, maintenance windows (automatic snooze scheduler), improved root access audit, plugin statistics and live log tail.

### Added

- **Alert Timeline / Heatmap** (`sentinel/state.py`, `sentinel/chat_service.py`, `sentinel/static/script.js`): `GET /api/alerts/timeline?days=N` (max 30) returns hourly heatmap data and daily counts by channel. The modal shows a colored 24×N-day heatmap (green→orange→red by intensity) and a stacked daily bar chart (Chart.js). Summary statistics: total alerts, busiest day, busiest hour. Switching the view between 7/14/30 days.
- **Agent health overview** (`sentinel/state.py`, `sentinel/chat_service.py`): `GET /api/agents/health` returns all registered agents enriched with alert counts per agent (24h/7d/total) and the time of the last alert. The modal shows a card for each agent with an online/offline indicator, the relative time of the last occurrence and alert counters.
- **Maintenance Windows / Snooze Scheduler** (`sentinel/state.py`, `sentinel/chat_service.py`): DB table `snooze_rules` (name, channels, start/end hour, days, enabled). `state.apply_snooze_rules()` is called every 60 s from `daily_cleanup_loop` — automatically snoozes matching active records until the end of the window. CRUD API: `GET/POST /api/snooze/rules`, `DELETE /api/snooze/rules/<id>`, `POST /api/snooze/rules/<id>/toggle`. UI modal with a form for adding and a list of rules showing the active window.
- **Root Audit improvements** (`sentinel/static/script.js`, `sentinel/templates/index.html`): Duration column (Xh Ym Zs), statistics row (active/total), an active-only filter checkbox, client-side CSV export. Fixed the hardcoded "AKTIVNÍ" → `t('root_active_badge')`.

### Changed

- **Version** bumped to `2026.05.016`.

---

## [2026.05.015] - 2026-05-26

**Summary:** Plugin statistics modal, live log tail (SSE streaming), i18n completion (all UI strings now translate correctly in both Czech and English).

### Added

- **Plugin statistics modal** (`sentinel/chat_service.py`, `sentinel/state.py`, `sentinel/static/script.js`, `sentinel/templates/index.html`): `GET /api/plugins/stats` returns alert counts per plugin grouped by `plugin_name` from the `problems` table — today, last 7 days, total and the time of the last occurrence. Accessible via the "Plugin Statistics" button in the quick actions sidebar. The table highlights plugins with detections today in red.
- **Live Log Tail (SSE)** (`sentinel/chat_service.py`, `sentinel/static/script.js`, `sentinel/templates/index.html`): the SSE endpoint `GET /api/logs/tail/<filename>` streams the last 50 lines of a log file on connect, then polls for new content every second. Reconnects automatically on a drop. Each file in the LOG Viewer now shows a satellite dish icon that opens a dedicated live-tail modal with an auto-scroll toggle and a delete button. Path validation via `_safe_log_path()`.
- **i18n keys for the new features** (`sentinel/static/i18n.js`): `plugin_stats`, `plugin_col`, `today_col`, `week_col`, `total_col`, `last_seen_col`; `live_tail`, `live_tail_btn`, `live_tail_connecting`, `live_tail_connected`, `live_tail_live`, `live_tail_reconnecting`, `live_tail_autoscroll` — in both languages `cs` and `en`.

### Changed

- **LOG Viewer file list** (`sentinel/static/script.js`): Each file entry now has a live-tail icon button next to the click area for viewing; file names in the list are now HTML-escaped via `_escape()`.

---

## [2026.05.014] - 2026-05-26

**Summary:** BM25-style RAG text search, security hardening (symlink path protection, upload limit), webhook notifications, DB retention, bulk record selection, printable HTML+CSV report with filters, Settings modal, one-click KB reindex, Hailo NPU temperature badge, AI chat fixes (English only, hailo message format, hallucination protection).

### Added

- **BM25-style TF×IDF text fallback search** (`sentinel/rag.py`): If the ChromaDB embedding is not ready (indexing) or returns no results, `_text_fallback()` now scores chunks using TF×IDF (IDF precomputed on load via `_build_idf_index()`). Phrase match bonus ×3, header line bonus ×2. Replaces the simple word-overlap scoring.
- **`POST /api/kb/reindex`** (`sentinel/chat_service.py`): Runs `build_kb.py` in a background thread (admin+). Immediately returns `{"status": "started"}`. The button in the header triggers this action.
- **Webhook notifications** (`sentinel/utils.py`, `sentinel/api.py`, `sentinel/actions.py`): Generic HTTP POST with an optional `X-Sentinel-Signature` header (HMAC-SHA256). Triggered on AI proposals. Configuration: `webhook.enabled`, `webhook.url`, `webhook.secret`.
- **DB retention** (`sentinel/config.py`, `sentinel/chat_service.py`): Config key `db_retention_days` (default 30). A daily maintenance loop at 03:00 deletes telemetry older than N days via `state.prune_telemetry(days=retention)`.
- **Bulk record selection** (`sentinel/static/script.js`, `sentinel/templates/index.html`): Bulk mode toggle in the records modal — adds checkboxes to each card. Panel: Select all, Ignore (selected), Delete (selected).
- **Record filter** (`sentinel/static/script.js`, `sentinel/templates/index.html`): Live text filter in the records modal. Persists and is re-applied after the modal content is refreshed.
- **Printable HTML report with filters** (`sentinel/chat_service.py`): `GET /api/export/incidents.html` — a standalone printable page. Query parameters: `channels=`, `plugins=`, `statuses=`, `host=` for selective export. Opened from the "Print Report" modal, where the user ticks the desired categories/plugins/statuses.
- **CSV export** (`sentinel/chat_service.py`): `GET /api/export/incidents.csv` — all active records as RFC 4180 CSV.
- **`GET /api/issues/meta`** (`sentinel/chat_service.py`): Returns live channels, plugins and statuses from the current active records. Used by the Print Report filter modal to populate dynamic checkboxes.
- **Settings modal** (`sentinel/templates/index.html`, `sentinel/static/script.js`): Gear icon in the header (superadmin only). Editable config fields (model, Hailo URL, ports, retention days) backed by `GET/POST /api/config/view|update`.
- **`GET /api/config/view`, `POST /api/config/update`** (`sentinel/chat_service.py`): Read/write selected config values at runtime (superadmin). Writes back to `/etc/sentinel/config.yaml`.
- **Hailo NPU temperature** (`sentinel/chat_service.py`): `_get_hailo_fw_info()` runs `hailortcli sensor-info` to read the NPU chip temperature. `render_sys_monitor_html()` shows a colored temperature badge: green < 70°C, yellow < 85°C, red ≥ 85°C. 30 s cache.
- **Alert grouping with collapsing** (`sentinel/chat_service.py`): `get_status_html()` groups records by `plugin_name`. Groups with more than 3 records collapse the excess cards behind a JS toggle.
- **MIT License** (`LICENSE`): License for free use added to the repository root.

### Changed

- **`call_ai_knowledge_base`** (`sentinel/chat_service.py`): Removed the "STRICTLY on documentation context" instruction that caused hallucinations when RAG returned unrelated chunks. Added a `has_context` check — context is included only if non-empty and non-trivial. The prompt now says to answer from general Linux/HPC expertise if the context is unrelated. Unified the hailo/non-hailo code branches.
- **File chat** (`sentinel/chat_service.py`): The active-file branch now uses a `system`/`user` message split for the hailo path (avoids the newline-stripping bug). Changed "Output in CZECH" to "Answer in ENGLISH".
- **`analyze_group_complex`** (`sentinel/chat_service.py`): File paths for log group members now go through `_safe_log_path()` for symlink path protection.
- **`.gitignore`**: Added patterns for local helper scripts.
- **`config.yaml.example`**: Added the `webhook` section and `db_retention_days`.

### Fixed

- **AI hallucinations on unrelated queries** (`sentinel/chat_service.py`): The query "Who is sentinel-user?" previously returned an 83 s answer with unrelated system documentation. Fixed by removing the STRICTLY lock and adding the `has_context` guard.
- **File chat CZECH output**: Changed to English for consistency with the rest of the UI.
- **File chat hailo path**: Used a raw string prompt (all newlines stripped → garbled context). Now uses the correct message format.

### Security

- **`_safe_log_path()`** (`sentinel/chat_service.py`): An `os.path.realpath()` check ensures the resolved path stays within `LOG_DIR`. Used in `set_active_log`, `view_log`, `analyze_single_file` and `analyze_group_complex`.
- **Upload size limit**: `upload_file()` reads at most `_MAX_UPLOAD_BYTES` (5 MB) + 1 byte to detect oversized files without buffering the whole upload.
- **`secure_filename`**: Applied to all user-supplied file names via werkzeug.

### Removed

- `chyba_sentinel` — debugging catch file
- `resume.sh` — local helper script (not part of the package)
- `config.yaml.bak` — redundant backup

---

## [2026.05.013] - 2026-05-25

**Summary:** Full UI i18n (CS/EN), echo bug fix, prompt optimization for qwen-coder, English AI answers, htop extension of hailo_models.py, config path fix, persistent model choice, complete rewrite of build_kb.py.

### Added

- **UI i18n — Czech/English** (`sentinel/static/i18n.js`, `sentinel/templates/index.html`, `sentinel/static/script.js`): Full bilingual interface. Czech is the default language. A compact `EN/CS` button in the header switches the language and stores the choice in `localStorage`. Implemented via the HTML attributes `data-i18n`, `data-i18n-placeholder`, `data-i18n-title` processed by `applyI18n()`. Dynamic JS strings replaced with `t(key, vars)` calls (~110 keys across 90 translations). Conditional Jinja2 titles handled via computed attribute keys: `data-i18n-title="{{ 'teams_active' if teams_enabled else 'teams_disabled' }}"`.
- **`i18n.js`** (`sentinel/static/i18n.js`): New file. Core API: `t(key, vars)` with `{placeholder}` interpolation, `applyI18n()`, `toggleLang()`, `_updateLangBtn()`. Loaded before `script.js`. `DOMContentLoaded` automatically triggers `applyI18n()`.
- **Language button CSS** (`sentinel/static/style.css`): Hover styles for `#lang-btn` — border and text color transition on mouse hover.
- **hailo_models.py — htop extension**: Added 3 new helper functions: `get_hailo_info()` (reads FW version + architecture from `hailortcli`, cached globally), `get_disk_stats(path)` (statvfs disk usage), `get_hailo_service_status()` (pings the hailo-ollama API, result cached for 5 s to avoid blocking the TUI). `draw_top_stats()` extended with two new rows: an `NVM [bar] used/total` disk bar and an info row `NPU HAILO10H FW:5.3.0  hailo-ollama: ● RUNNING  Sentinel active: qwen2.5-coder:1.5b`. Model list: the active model (from `/etc/sentinel/config.yaml`) highlighted in yellow with `>` markers. The header and list shifted down by 2 rows.
- **Persistent model choice** (`sentinel/chat_service.py`): `api_hailo_ollama_set_model` now writes the selected model back to `/etc/sentinel/config.yaml` via regex substitution after the in-memory update. The change survives a Sentinel restart.
- **`build_kb.py` — complete rewrite**: New architecture:
  - **Extractors**: `.md`, `.txt`, `.rst` (underline headings → `##`), `.docx` (heading styles + table → Markdown), `.pdf` (pypdf), `.xlsx/.csv` (pandas Markdown tables), `.yaml/.yml` (parsed + sensitive keys redacted), `.conf/.ini` (inline password redaction)
  - **Chunker**: split on all heading levels (`#` to `######`), oversized sections split by paragraph with a 300-character overlap between adjacent chunks for cross-boundary context continuity
  - **META section Sentinel**: automatically generated from the live `/etc/sentinel/config.yaml` (sanitized) + plugin list + document index
  - **MD5 deduplication**: identical chunks skipped across all sources
  - **CLI**: `-s/--sources`, `-o/--output`, `--no-meta`, `--dry-run`, `-v/--verbose`
  - **Progress output**: chunk count per file, totals per directory, final summary with character count, size, elapsed time
- **Bootstrap `knowledge_base.txt`**: Created from `docs/` (3 documents, 38 chunks, 34 KB). RAG indexes automatically on restart.

### Changed

- **`execute_ollama`** (`sentinel/chat_service.py`): Added parameter `max_tokens=None`; passed into the hailo-ollama payload if set.
- **`call_ai_knowledge_base`** (`sentinel/chat_service.py`): The Hailo path now uses a correct `system`/`user` message split (avoids the echo bug caused by the flat single-message format with newline stripping). History slice changed from `[-5:]` to `[-5:-1]` — excludes the current message, which was already added before this call. The system prompt changed from Czech to **English with a structured output instruction** ("Use clear structure: short paragraphs or bullet points. Be concise."). The standard (non-hailo) path updated identically.
- **Autofix prompt** (`sentinel/chat_service.py`): Switched to the `messages` format with a narrow system prompt ("Linux SysAdmin. Output ONLY valid JSON, no other text.") and a JSON-completion style user message. Limit `max_tokens=200`. The `chat_autofix` config override was removed from `/etc/sentinel/config.yaml`, so the new default code is active.
- **Remediation prompt** (`/etc/sentinel/config.yaml`): Replaced the verbose multi-line template with a single-line one: `'SysAdmin. Node: {node} Error: {raw_line} Output ONLY JSON: {"description":"one sentence fix","command":"exact bash command or N/A"}'`. The `ollama_service.py` hailo payload is limited to `max_tokens=200` for `ai_request` tasks, `max_tokens=512` for the others.
- **Single file analysis prompt** (`sentinel/chat_service.py`): Shortened, added "max 4 sentences", English.
- **Group analysis prompt** (`sentinel/chat_service.py`): Shortened, added "max 5 sentences", English.
- **Startup message** (`sentinel/__main__.py`): Now shows `config.HAILO_OLLAMA_MODEL` if hailo is enabled, instead of always showing the CPU fallback `config.OLLAMA_MODEL`.
- **`install.sh`**: `CONFIG_FILE` changed from `$SENTINEL_DIR/config.yaml` to `/etc/sentinel/config.yaml`. `/etc/sentinel` added to the `mkdir -p` loop in step 4.
- **`check.sh`**: Config path updated to `/etc/sentinel/config.yaml`. Removed the duplicate entry `/opt/Sentinel/config.yaml`.

### Fixed

- **Echo bug** (`sentinel/chat_service.py`): The model returned the exact user input as its answer. Cause 1 — `conversation_history.append()` runs before `call_ai_knowledge_base`, so the current message appeared twice in the context. Cause 2 — `prompt.replace('\n', ' ')` collapsed the whole 369-character flat blob, which made the small qwen model repeat the last text it saw. Fix: a correct system/user split + slice `[-5:-1]`.
- **hailo_models.py `import re`**: Added `import re as _re` to support regex parsing in `get_active_sentinel_model()`.

---

## [2026.05.012] - 2026-05-25

**Summary:** Autofix modal, unified Actions & AI Proposals panel, Allowed Commands DB, autonomous execution, UI polish (compact quick actions, thin scrollbars, merged buttons).

### Added

- **Autofix modal** (`sentinel/chat_service.py`, `sentinel/static/script.js`, `sentinel/templates/index.html`): The magic wand button in record lists now opens a dedicated modal instead of routing through the chat. The modal shows a spinner during AI analysis, then renders a result card (description + command + copy button + risk badge + Queue/Re-analyze buttons). The "Send to chat" button adds the result to the chat history. Fixed a b64 encoding bug — the wand button now passes the payload via the `data-payload` attribute and decodes it with `atob()`.
- **Unified "Actions & AI Proposals" button** (`sentinel/templates/index.html`, `sentinel/static/script.js`): Merged the two separate sidebar buttons ("Pending actions" + "AI Proposals") into one. The button shows an inline badge with the number of pending actions. Opens the unified pending-actions modal.
- **Action management in the pending-actions modal** (`sentinel/static/script.js`): Each action row now has the buttons Run ▶, Edit ✏️, Review 👁, Delete 🗑. Inline command editing without closing the modal. Running calls the new endpoint `/api/v1/actions/<id>/execute`.
- **Allowed Commands DB & UI** (`sentinel/state.py`, `sentinel/chat_service.py`, `sentinel/templates/index.html`, `sentinel/static/script.js`):
  - New table `allowed_commands`: `pattern` (fnmatch glob), `description`, `auto_execute`, `risk_max`, `note`, `created_at`.
  - Full CRUD API: `GET/POST /api/v1/allowed-commands`, `PUT/DELETE /api/v1/allowed-commands/<id>`.
  - Management modal accessible via "⚙️ Allowed Commands" in the footer of the actions panel.
- **Autonomous execution** (`sentinel/actions.py`): After the AI proposes a remediation command, `check_command_allowed()` checks the command against the allowlist. If `auto_execute=True` and `risk_score ≤ risk_max`, the command is executed immediately without human approval. The result is recorded in the audit trail and sent to Teams.
- **Chat command `save_action`** (`sentinel/chat_service.py`): Queues an autofix result directly from the chat as a pending action. Decodes the b64 JSON payload containing `command` + `description`, runs the safety classifier, creates a `dry_run` pending action.
- **New API endpoints** (`sentinel/chat_service.py`):
  - `POST /api/v1/actions/<id>/delete` — delete a pending action
  - `POST /api/v1/actions/<id>/execute` — immediate execution of an action (admin+)
  - `POST /api/v1/actions/<id>/update-command` — in-place command editing (admin+)
- **NPU firmware info in the sys monitor** (`sentinel/chat_service.py`): The output of `hailortcli fw-control identify` (firmware version, architecture) is cached and shown in the AI Engine panel row.
- **`raw_line` stored in actions** (`sentinel/state.py`, `sentinel/actions.py`): The original log line is stored in the column `actions.raw_line`. The "Re-analyze" button in the pending actions modal uses `raw_line` if available, otherwise falls back to `reason`.

### Changed

- **Quick actions panel** (`sentinel/static/style.css`): Panel width 280→260px. Both sections (quick actions + log groups) scroll independently. Quick actions limited to `max-height: 42%`. Font and padding reduced for a compact look.
- **Global scrollbar styling** (`sentinel/static/style.css`): Unified thin 4px scrollbar in all scrollable areas — transparent track, dark thumb matching the panel background, highlight on hover.
- **`autofix_text` handler** (`sentinel/chat_service.py`): Detects and decodes b64 payloads (for older code paths). Improved output HTML card: copy button on the command block, Queue/Re-analyze action buttons.
- **Chat command `pending`** (`sentinel/chat_service.py`): Now returns a compact inline message with the count + a button to open the Actions modal instead of rendering the full list of cards in the chat.

### Fixed

- **Wand button payload encoding** (`sentinel/chat_service.py`): Previously the wand button encoded the record text as base64 but passed it in raw form to the `autofix_text` handler, which processed it as plain text — the AI received garbled b64 instead of the real error. Fixed by using `openAutofixModal(b64)` + `atob()` decoding in the JS modal.
- **Hailo-10H NPU detection** (`sentinel/ollama_service.py`, `sentinel/chat_service.py`): All NPU activity checks now use `os.path.exists('/sys/module/hailo1x_pci')` in addition to `/dev/hailo0`. The Hailo-10H (AI HAT 2+) uses the PCIe driver `hailo1x_pci` — no `/dev/hailo0` node is created.

---

## [2026.05.011] - 2026-05-25

**Summary:** Full integration of the Hailo AI HAT 2+ (hailo-ollama 5.3.0) — LLM backend, model switcher, embedding isolation, init wizard, tests, service files.

### Added

- **Hailo AI HAT 2+ LLM backend** (`sentinel/config.py`, `sentinel/ollama_service.py`): Config variables `HAILO_OLLAMA_ENABLED/URL/MODEL`. When enabled, all LLM inference is routed to hailo-ollama (port 8000, OpenAI-compatible). CPU ollama stays on port 11434 for embeddings (nomic-embed-text is not supported by hailo-ollama).
- **Embedding URL isolation** (`sentinel/config.py`, `sentinel/rag.py`): New config key `EMBEDDING_OLLAMA_URL`. RAG always uses this URL (or derives it from `OLLAMA_URL`) for `nomic-embed-text` — ensures CPU ollama is used even when LLM traffic is processed through hailo-ollama.
- **Runtime model switcher** (`sentinel/chat_service.py`, `sentinel/static/script.js`):
  - `GET /api/hailo-ollama/status` — returns the enabled state, current model, models from hailo-ollama `/api/tags`, availability, NPU activity flag
  - `POST /api/hailo-ollama/model` — switches the active hailo model at runtime (admin+); no restart needed
  - AI Engine section info panel: inline model dropdown for all known 5.3.0 models with an NPU status indicator
- **Hailo-10H support in the init wizard** (`sentinel_init.py`): `detect_hailo()` now distinguishes the Hailo-10H (AI HAT 2+, PCIe `1e60:000b`, LLM) from the Hailo-8/8L (computer vision). Detects the `hailo-ollama` binary. `select_ai_backend()` offers a dedicated hailo-ollama choice with a model list; `generate_config()` writes the `hailo_ollama:` section.
- **TUI hailo_models.py** (`hailo_models.py`): Moved to `/opt/Sentinel`. Added CLI arguments `--url`/`--models-dir` (env: `HAILO_OLLAMA_URL`, `OLLAMA_MODELS`). Fixed the default models path to `/mnt/nvme/hailo_system/models`. The footer shows the active URL and models directory. Added a full module docstring with usage examples.
- **Reference service files** (`service/`): `hailo-ollama.service`, `ollama.service`, `open-webui.service` — reference copies with env `OLLAMA_MODELS`, `TimeoutStartSec=90`, `StandardOutput=journal`. Deployment via `sudo cp service/*.service /etc/systemd/system/ && sudo systemctl daemon-reload`.
- **Test suite** (`tests/`): 58 automated tests across 5 modules:
  - `test_safety.py` (13): AI-action protection
  - `test_config.py` (9): defaults and load_config()
  - `test_state.py` (18): DB schema, ON CONFLICT, token verification, task queue, watchdog threshold 180s
  - `test_hailo.py` (13): hailo-ollama routing, argparse, detect_hailo() contracts
  - `test_rag.py` (5): embedding URL selection, fallback 404→text search

### Changed

- **ollama_service.py**: `process_single_task()` now has three paths: hailo-ollama → external Ollama → local binary. `ollama_monitor()` checks the hailo-ollama `/models` endpoint if `HAILO_OLLAMA_ENABLED`. `_log_hailo_status()` reports both the Hailo-10H LLM and the Hailo-8/8L embedding chip.

---

## [2026.05.010] - 2026-05-22

**Summary:** Sentinel Satellites UI (HW Devices & Alert Nodes), integration of the physical Sentinel HW device, individual LED configuration, MQTT broker fix and a web UI for HW configuration.

### Added

- **Sentinel Satellites – HW Devices tab** (`sentinel/templates/index.html`, `sentinel/static/script.js`): Reworked the existing Sentinel-Alert modal into a two-tab panel. The "Alert Nodes" tab keeps the existing sentinel-alert registration procedure. The new "HW Devices" tab allows registration of physical Sentinel HW devices (RPi robots) with a hostname and web UI URL.
- **Device detail modal** (`sentinel/templates/index.html`, `sentinel/static/script.js`): Clicking an agent or HW device row opens a detail modal. For agents it shows active records filtered by hostname. For HW devices it additionally loads live sensor data (state, illuminance in lux, presence, record count) directly from the device web UI's `/api/live` endpoint via a cross-origin fetch.
- **Sentinel HW REST API** (`sentinel/chat_service.py`): Four new authenticated endpoints for HW device management:
  - `GET /api/sentinel-hw/list` — list of all registered HW devices (hostname prefix `sentinel-hw-`) with status, last_seen, active_issues count and web_ui_url
  - `POST /api/sentinel-hw/register` — registers a new device, automatically adds the `sentinel-hw-` prefix to the hostname, generates a 32-byte hex token, stores web_ui_url in the `agents.notes` field; requires the `superadmin` role
  - `POST /api/sentinel-hw/<hostname>/revoke-token` — renews the token for a device
  - `POST /api/sentinel-hw/<hostname>/delete` — removes the device record
- **Agents table schema migration** (`sentinel/state.py`): Idempotent migration `ALTER TABLE agents ADD COLUMN notes TEXT DEFAULT ''` added to `_ensure_schema()`. Used to store `web_ui_url` for HW devices without breaking the schema of existing deployments.
- **Agent list filtering** (`sentinel/static/script.js`, `loadAgentsList`): The agents table no longer shows `sentinel-alert-*` and `sentinel-hw-*` records — these are managed in the dedicated Satellites UI.
- **Badge icon update** (`sentinel/templates/index.html`): The badge icon in the top bar changed from `fa-tower-broadcast` to `fa-satellite`; the section renamed from "Sentinel-Alert Network" to **"Sentinel Satellites"** throughout the UI.

### Fixed

- **MQTT Disconnected**: The Python library `paho-mqtt` was missing in the system, which caused the MQTT connection to be silently skipped even though the broker was available. Fixed by installing `paho-mqtt` via pip. Sentinel reconnects to the broker at `192.168.2.202:1883` on the next start.

### External — Sentinel HW project (`/opt/sentinel-hw`)

The following work was done in the companion physical device project:

- **Web UI** (`web_ui.py`): New Flask application on port 5055 with session-based authentication. 8-tab SPA (Overview / LEDs / Sensors / Eyes / Behavior / Connection / Logs / Tests). Log ring-buffer (deque 500), deep-merge config saving, GPIO pin validation with collision detection.
- **Individual LED configuration** (`drivers/leds.py`): `set_status_individual(status, scale, individual)` — a two-phase algorithm: direct LEDs (react_to list) are evaluated first, then linked LEDs copy the target color (`link_to` index). Prevents circular dependencies; chained links are intentionally not supported.
- **SentinelAPI Polling client** (`drivers/sentinel_api.py`): `_poll_once()` extracted for testability. Tracks the `_known_keys` set; fires the `on_new_incident` callback only for newly created record keys. Thread-safe with `threading.Lock`.
- **Local simulation** (`tests/`): `mock_hardware.py` (MockDisplay, MockLEDs, MockBuzzer, …), `mock_chat_service.py` (HTTP server simulating `/api/v1/issues` with an inject endpoint for scenarios), `run_local.py` (monkey-patches the drivers before import, optional `--mock-api` flag).
- **Automated tests**: 46 tests across `test_leds.py` (10), `test_sentinel_api.py` (18), `test_web_ui.py` (18) — all passing.

---

## [2026.05.009] - 2026-05-18

### Added
- **Central API optimization**: Added an explicit alias `resolve_problem(key)` in `api.py` pointing to `state.mark_resolved(key)`. Prevents runtime daemon crashes when the auto-healing mechanism is triggered by modern detectors.
- **Watchdog Inotify Core**: Implemented the `on_moved` event handler in `watcher.py`. Provides full native support for atomic file swapping via `os.replace`, eliminating the need to rely on clumsy filesystem tricks.
- **Log Aggregator & Deduplicator**: Implemented an in-memory buffer in `system_detector.py` to limit log spam. If the same error repeats multiple times on a node, only one compressed report formatted as `(X events) Last: <text>` is sent.

### Changed
- **Universal Watcher**: Completely removed the hardcoded `_snapshot_files` array from `watcher.py`. File pointer resets now work fully dynamically based on inotify state changes and file size decreases.
- **Web UI routing**: Reworked the filtering matrix inside the `generate_modal_issues_html` and `status_check` methods in `chat_services.py`. Record display in the "Security Center" now fully respects the assigned `channel_type` and no longer requires the old forced `AGENT|` prefix.
- **Record channeling**: All output structures originating from `AUDIT_DET_ECTOR` (security updates, debsecan vulnerabilities and restart flags) are now strictly routed to the `security` channel.

### Fixed
- **Crash on multi-line ZFS**: Fixed log parsing in `storage_detector.py`. When `zpool status -x` returns a multi-line error output, the detector no longer crashes or spams the database, but safely joins the lines with a safe separator.
- **Web UI outage**: Resolved an issue where newly generated logs from the concurrent asynchronous Python orchestrator did not appear in the records panel due to the watchdog's blindness to atomic writes and incorrect modal channel assignment.

## 2026.05.008

**Summary:** Unified MQTT telemetry payload, extended Home Assistant sensor set, live MQTT broker status badge in the UI and resilience against float casting errors.

### Features and improvements

* **Unified telemetry broadcast loop:** Migrated all MQTT messaging into one synchronized 15-second background loop (`mqtt_telemetry_loop`) in `chat_service.py`. Ensures universal transmission of the complete multi-key JSON payload, fully resolves the "Unknown" state bug in Home Assistant caused by fragmented state updates.
* **Extended auto-discovery set for Home Assistant:** Extended the MQTT discovery architecture to instantly generate 13 native entities in Home Assistant. Added explicit support, icons and precise state classes for: log disk usage, swap space, database size, active server threads, total AI requests, average AI latency, AI queue depth, active connected clients, RAG engine status and server uptime.
* **Live MQTT status badge in the UI:** Integrated a dynamic network icon directly into the web UI header (`index.html`). The badge reacts in real time to the broker lifecycle, glows green (`#107c10`) with a CSS shadow when active and blinks warning red (`var(--error)`) on connection loss.

### Bug fixes and refactoring

* **Decimal number casting fix:** Fixed a critical exception `ValueError: invalid literal for int() with base 10: '0.0'` that caused the MQTT backend thread to stop completely during metrics collection. Implemented safe `int(float(...))` parsing wrappers to handle decimal values encoded as strings.
* **API state serialization sync:** Improved the REST endpoint `/api/status_check` to explicitly expose backend config variables (`mqtt_enabled` and `mqtt_connected`) to the frontend JS runtime loop, enabling accurate rendering of the status badge.
* **Telemetry pollution cleanup:** Removed older isolated MQTT publish hooks from `state.py` across the `save_telemetry_snapshot`, `mark_resolved`, `delete_problem` and `save_problem` logic to eliminate race conditions and prevent data pollution against the new centralized telemetry matrix.

## 2026.05.007

**Summary:** Direct real-time P2P chat, 24/7 Android background service, dynamic UI theme and implementation of Device-ID routing.

### Features and improvements

* **Direct P2P chat client (Admin-to-Client):** Designed a real-time peer-to-peer messaging protocol using private Flask-SocketIO rooms. Administrators can now start direct, volatile (no server-side history) conversations with any connected client (Web or mobile) directly from the active clients matrix.
* **24/7 Android Background Service:** Integrated `flutter_background_service` to deploy a persistent Android Foreground Service. The mobile app can now keep an active WebSocket connection, ensuring reception of critical alerts and direct messages via push notifications even when the app is closed, terminated or the screen is locked.
* **Routing via unique Device ID (UUID):** Reworked the backend and frontend connection trackers to use a persistent `device_id` mapping instead of IP addresses. Guarantees accurate message routing to mobile devices that frequently switch networks (Wi-Fi/LTE) and prevents message echo effects when multiple devices are logged in under the same username.
* **Dynamic Theme Engine (Light/Dark mode):** Completely refactored the mobile UI to support switching between light and dark mode on the fly. Eradicated hardcoded hex colors (`0xff161616`, `Colors.white`) across all screens (Dashboards, Modals, Chat Bubbles) in favor of reactive `Theme.of(context)` bindings managed by `StorageService`.
* **Background Service toggle:** Introduced a dedicated toggle in the mobile settings that lets administrators manually enable or pause the 24/7 background listener, providing granular control over device battery consumption versus real-time availability.
* **Interactive UI Chat Triggers:** Updated the web UI (`script.js`) and mobile UI (`info_screen.dart`) with a client table tree. A dynamic chat icon now appears next to active clients and intelligently hides for the physical device the user is currently working on, to prevent self-sending loops.

### Bug fixes and refactoring

* **Provider Lifecycle crash fix:** Fixed the critical exception `SentinelProvider was used after being disposed`. Separated the `refreshIssues` and `refreshMetrics` data loading code from the biometric auto-login sequence, preventing an app crash when the `LoginGate` screen is destroyed during fast navigation.
* **Notification library migration:** Upgraded and refactored the `flutter_local_notifications` implementation to comply with the strict syntax changes of `v21.0.0`, replacing positional arguments with required named parameters (`channelId`, `channelName`).
* **Constant decoration compile errors:** Fixed multiple `Invalid constant value` and `Color can't be assigned to BorderSide` compile failures in the Flutter widget tree caused by applying `const` modifiers to dynamically evaluated theme properties.
* **LDAP/API header security:** Ensured that the mobile app universally passes the `X-Device-ID` header together with `X-Client-User` and fallback Basic Auth values, preventing 401 Unauthorized loops during the background socket handshake.

## 2026.06.006

**Summary:** Introduction of the native Android app, mobile API improvements and optimization of the secure authentication flow.

### Features and improvements

* **Introducing Sentinel Client (Android):** Launched the first official native Android companion app (`sentinel-app`) built in Flutter. The app provides a fully functional mobile command center for working with the Sentinel infrastructure, with a modern dark UI.
* **Biometric security & authentication (`local_auth`):** Integrated hardware biometric authentication (fingerprint/face recognition) into the Android client. The app securely stores credentials and requires successful biometric verification for simplified passwordless access to the dashboard.
* **API key authentication (`X-API-Key`):** Reworked the Python backend (`chat_service.py`) to support a secure header-based API key authentication method designed specifically for external clients and agents. Eliminates the need to send credentials in plain text over Basic Auth across the network for every request.
* **Hybrid session tracking (Connection Tracker):** Upgraded the global connection tracker to smoothly distinguish between web UI users and mobile app users. Mobile clients are automatically marked with the suffix `(Mobile)` in the list of active connections.
* **Unified native JSON endpoint (`/api/v1/issues`):** Implemented a dedicated high-performance JSON endpoint designed to bypass the HTML formatting layers. The endpoint delivers raw SQLite record data (including the doubly mapped attributes `channel_type` and `channelType`) for reliable parsing by strongly typed mobile data models (`IssueModel.fromJson`).
* **Real-time rendering of mobile telemetry:** The Android app integrates interactive real-time widgets (`SysMonitorWidget`) mirroring the web UI status badges. Includes color-coded severity indicators, active client counts, AI latency and queue depth, all refreshed automatically without user intervention.
* **Interactive mobile records matrix:** Designed a drill-down architecture for the mobile dashboard. Tapping any status badge (`LOGS`, `AGENTS`, `ROOT`, `SECURITY`) opens a dedicated `IssueDetailsScreen` showing parsed logs with action buttons for AI Autofix, sharing, ignoring and deleting records directly from the phone.
* **Native push notifications:** Implemented system Android push notifications (`flutter_local_notifications`). The app can now receive background alarms from the Sentinel core, with a dedicated toggle and test functionality built directly into the mobile settings.
* **Mobile AI chat redesign:** Transformed the mobile chat interface to handle raw Ollama output elegantly. Added a custom HTML parser (`_cleanHtml`) that strips formatting tags (`<b>`, `<br>`), presenting AI answers in clean, readable chat bubbles with distinct visual identities for the user and the Sentinel Daemon.

### Bug fixes and refactoring

* **Preventing mobile viewport overflow:** Fixed critical rendering exceptions (`Vertical viewport was given unbounded height` and horizontal `AppBar` overflow) by replacing nested `ListView` structures with `CustomScrollView` (`SliverFillRemaining`), `Expanded` and `FittedBox` wrappers, ensuring stable rendering across all Android screens.
* **Preventing UI component destruction:** Migrated the mobile app's navigation core to the `IndexedStack` architecture. Prevents destructive rebuilding of screens when switching tabs, preserves the live state of dashboards and chat histories while significantly improving performance.
* **Fallback Basic Auth (API Safety Net):** Hardened the mobile `api_service.dart` to safely transmit Basic Auth credentials together with the API key as a fallback mechanism, preventing silent 401 Unauthorized outages on key verification mismatch.
* **Biometric context initialization fix:** Moved the biometric prompt trigger into the `WidgetsBinding.instance.addPostFrameCallback` lifecycle hook, preventing native Android `FragmentActivity` crashes caused by calling hardware dialogs before the UI shell has fully loaded.

## 2026.05.005

**Summary:** Transition to stateful management of the multi-window UI, network port profiling, protection against duplicate notifications and centralized migration of the logs modal.

### Features and improvements

* **Multi-domain window architecture:** Extended the header UI badges and the server state managers to support 4 fully independent, isolated monitoring categories (`LOGS OK`, `AGENTS: OK`, `ROOT: OK`, `SECURITY: OK`). Clicking any badge opens a dedicated matrix modal view for that domain, significantly reducing alert fatigue and freeing the main AI console for uncluttered interaction.
* **Network socket monitoring & drift profiling:** Upgraded the remote agent daemon to build an isolated baseline profile snapshot of TCP/UDP listening sockets via the diagnostic tool `ss -tulpn`. Sentinel immediately raises a warning whenever an unauthorized network socket exposure or listener modification occurs behind the host's security firewall after initialization.
* **Alert anti-flapping & state filters:** Reworked the agent telemetry loop and the server database validation layer (`state.save_problem`) for a strict state delta tracking model. Telemetry loops and notifications are suppressed until an infrastructure metric or service profile undergoes a real state transition.
* **Home Assistant & MS Teams notification hardening:** Extracted deep state indicators in SQLite queries to track the alert lifecycle. Push notifications routed to Home Assistant and critical Teams webhooks are strictly synchronized and limited to newly registered or reopened active exceptions, completely eliminating duplicate message spam during daemon updates or server restarts.
* **Centralized logs panel migration:** Separated the structural `status` panel of log monitoring from the main scrolling AI chat feed and moved it into an autonomous modal window (the `infra` channel). Complete programmatic hooks preserved for real-time `Autofix` execution proposals, bulk truncation and sharing of events directly from the isolated view.
* **UI aesthetics unification:** Hardened the JS frontend badge renderers (`updateStatus()`) to visually align the root session tracker with the green steady-state properties (`ROOT: OK`) of the platform whenever zero active shells are detected on cluster nodes.

### Bug fixes and refactoring

* **Robust substring plugin routing:** Switched strict text equality conditions inside `agent_ingest_payload` to flexible substring matching (`'root_monitor' in p_check`), eliminating critical misplacements of ingestion where remote prefixes (e.g. `AGENT_`) caused data to overflow into generic agent queues instead of the safe root channels.
* **Structural SQL conflict overrides:** Improved database conflict resolution parameters (`ON CONFLICT(key) DO UPDATE`) to explicitly re-evaluate and overwrite the relational attribute `channel_type`, enabling smooth live reassignment of cached telemetry data sheets.

## 2026.05.004

**Summary:** Hybrid monitoring evolution, lightweight Python agent daemon, secure push ingest API, real-time UI streaming and an automated TUI deployment suite.

### Features and improvements

* **Hybrid monitoring architecture:** Transformed Sentinel into a powerful hybrid monitoring system by complementing the existing passive log monitoring model (Pull) with an active distributed agent (Push) framework enabling direct infrastructure reporting.
* **Secure Ingest API Endpoint:** Designed a high-throughput authenticated route (`/api/v1/agent/ingest`) in `chat_service.py` secured with cryptographic Bearer Tokens. The endpoint dynamically authenticates connecting daemons, validates the identities of the associated nodes and immediately injects incoming event streams into the core of the state engine with standardized severity levels (`CRITICAL`, `WARNING`, `OK`).
* **Lightweight multifunction agent (`sentinel_agent.py`):** Developed a zero-dependency, low-footprint Python daemon running as an isolated systemd service on managed server nodes. The agent contains customizable verification subroutines:
    * **Stateful delta reporting system:** Integrated an internal memory tracking scheme (`self.last_reported_states`) that evaluates operational variables locally. The agent now suppresses identical persistent alert spam and exclusively sends state packets whenever the infrastructure metric profile undergoes a real state transition.
    * **Network socket baseline profiler:** The autorun engine captures an isolated baseline snapshot of all local listening interfaces and process bindings (`ss -tulpn`) at initialization. Immediate warning telemetry is triggered when unauthorized network socket drift or deployment of disallowed ports behind the system firewall is detected after setup.
    * **Service watchdog:** Interfaces directly with `systemctl` to evaluate the runtime health of defined key services.
    * **Block storage mountpoint engine:** Validates the accessibility of target paths to immediately report stale or disconnected filesystems.
    * **Real-time Security Profiler:** Monitors active root shell access (`who`), queries local package managers (`apt`/`dnf`) to report pending security updates and public CVE vulnerabilities, and aggregates brute-force statistics from local firewalls (`fail2ban`).
* **Asynchronous Agent Watchdog (Reaper):** Implemented a non-blocking background thread loop (`agent_watchdog_loop`) in `state.py`. The watchdog continuously scans the relational database structures and automatically switches missing nodes to the `OFFLINE` state if their live heartbeat signal exceeds the strict 3-minute window.
* **Smooth live UI synchronization:** Connected the agent data pipeline directly to frontend layout events. High-severity records are immediately transmitted over WebSockets (`self.socketio.emit`) to force real-time UI state updates and display red pulsing alert indicators on the dashboard without the client needing a manual refetch.
* **State mirroring to Home Assistant:** Extended the endpoint loop to automatically mirror incoming agent record data into the active Home Assistant framework (`utils.send_ha_alert`), enabling immediate notification delivery on critical hardware or security anomalies of remote nodes.
* **Interactive TUI Init Wizard** (`sentinel_agent_init.py`): Injected a colorful ANSI-driven command-line tool to automate remote agent deployments. The wizard parses existing configuration parameters as defaults, allows granular menu-driven modifications of service monitoring ranges, mountpaths and network ports, automatically generates valid `systemd` unit files and provides quick commands (`start`, `restart`, `enable`) backed by immediate log feedback.
* **Diagnostic test pipeline:** Equipped the agent daemon with an on-demand CLI argument `--test`. The trigger injects an artificial high-priority diagnostic record into the active pipeline and pauses its lifecycle, allowing operators to visually follow the data routing and verification workflow across the entire application stack before sending the auto-resolution cleanup packet.

### Bug fixes and refactoring

* **Case-insensitive database state mapping:** Refactored the state injection handlers in the ingest route to strictly compile record flags as lowercase (`"active"`), successfully resolving a structural database misalignment where case-sensitive SQLite queries filtered out or misinterpreted active agent records.
* **UI template payload optimization:** Reworked the dictionary payload generated by agent events to explicitly provide legacy context fields (`"host"`, `"plugin_name"`, `"last_line"`), ensuring full compatibility with existing frontend renderers and the data sheets of the `status` command.

## 2026.05.003

**Summary:** Implementation of mobile responsiveness, viewport hardening and stabilization of the UI/UX layout.

### Features and improvements

* **Off-Canvas mobile drawer layout:** Transformed the rigid two-column desktop flexbox interface into a dynamic mobile layout. When the screen width drops to `850px` or less, the tools panel (`#tools-panel`) is automatically hidden off-screen (`left: -320px`) and can be smoothly toggled via an animated off-canvas sliding mechanism.
* **Semi-transparent mobile backdrop:** Introduced a dark overlay element (`#mobile-backdrop`) dynamically rendered behind the active off-canvas panel. Tapping anywhere on this backdrop immediately collapses the side menu to improve mobile navigation and UX.
* **Dynamic viewport height hardening:** Migrated the main layout constraints from the standard `100vh` to the modern dynamic viewport height unit (`100dvh`). Effectively bypasses severe mobile browser problems where a virtual keyboard or address bar panels pushed the chat input section off-screen.
* **Layout defenses against flex-shrinkage:** Hardened the chat input layout (`#input-area` and `#file-name-display`) by explicitly defining `flex-shrink: 0`. Strictly guarantees that the user input container retains its dimensions and visibility even while the chat context wrapper fills with heavy system logs.
* **Multi-line header refactoring:** Refactored the core `<header>` block to remove its strict `55px` limit on mobile screens. It now automatically wraps into two distinct, vertically stacked rows when space is limited, keeping essential elements, badges and quick action icons perfectly aligned.
* **Automatic menu capture context:** Injected a global event handler mapper into the frontend lifecycle. Tapping any action button, expanding a log directory tree or attaching a specific file block immediately forces the mobile sidebar drawer to close, returning focus to the live terminal console.

## 2026.05.002

**Summary:** Advanced thread diagnostics, Vector DB compatibility for strict environments and OS Watchdog Heartbeats.

### Features and improvements

* **ChromaDB patching for enterprise environments:** Resolved a critical startup-blocking issue where standard system environments lacked the modern database extensions required by the vector knowledge engine. Sentinel now intercepts the initialization path in `__main__.py` and `rag.py` to dynamically substitute the default platform module with `pysqlite3`.
* **Asynchronous vector indexing pool:** Moved the heavy text chunk loading and index compilation steps inside `rag.py` into a separate asynchronous background loop (`_ingest_worker`). Ensures that the live web interface can immediately accept user queries on port `5050` even while huge multi-megabyte administrator documentation folders are actively being processed into vectors.
* **Systemd Service state synchronization:** Improved background runtime visibility by establishing a direct socket integration with the OS init system. The process now sends operational telemetry flags (`READY=1`) after the self-check phase completes and maintains regular heartbeat checks (`WATCHDOG=1`) to prevent forced kills by the systemd service supervisor.

### Bug fixes and refactoring

* **Diagnostic dump before kill:** Upgraded the internal web UI supervisor script for monitoring connection health. On multiple consecutive communication outages, the watchdog system automatically captures the full volatile footprint via `get_ram_usage()` and triggers a thread stack-trace snapshot (`dump_stack_traces()`) before safely restarting the service instance.

## 2026.05.001

**Summary:** Decoupling the core into a plugin architecture, an ecosystem of external plugins, unified OS support and a telemetry engine.

### Features and improvements

* **Transformation into a decoupled architecture:** Performed a major system refactoring eliminating all hardcoded infrastructure and operating system monitoring logic from the core binary distribution tree. The engine was completely converted into a clean, extensible framework driven exclusively by standard configurations and dynamic hooks.
* **External ecosystem repositories:** Established a separate distribution repository `sentinel-plugins`. Predefined system detectors (such as Slurm managers, temperature watchdogs and authentication monitoring) now reside externally, allowing system administrators to build, distribute and update their own plugins independently.
* **Automated deployment and onboarding toolchain:** Designed a specialized initialization tool (`sentinel_init.py`). The script fully automates target server evaluation, directory permission setup, configuration skeleton generation and synchronization of standard plugins, minimizing manual deployment errors.
* **Unified cross-OS compatible pipeline:** Standardized environment code paths across enterprise and open-source Linux ecosystems. System hooks, process control bindings, memory-mapped logging pipelines and background watchers were thoroughly hardened and verified for out-of-the-box operation on RHEL, Debian and Ubuntu.
* **Predictive telemetry and trend engine:** Implemented a backend data science tracking framework backed by a structured `telemetry` database schema inside `state.py` and processed via `analytics.py`.
    * Deployed time-series smoothing pipelines using specialized moving averages to filter erratic telemetry noise.
    * Integrated advanced trend analysis models requiring tight mathematical reliability (`MIN_R_SQUARED = 0.90`) to map trajectories and alert on persistent drift.
    * Enabled precise Time-To-Critical (TTC) calculations to warn operators days in advance of filesystem saturation or hardware metric drift outside healthy bounds.
* **Action block lifetime isolation:** Introduced a dedicated garbage collection cycle (`action_cleanup_loop`) running in parallel with the core services inside `state.py`. The daemon continuously scans the relational database structures and automatically expires pending remediation proposals exceeding a strict 15-minute window, preserving database integrity.

## 2026.01.16

**Summary:** Introduction of the Sentinel Commander V2 web GUI, a context-aware knowledge base and Sniper Search algorithms.

### Features and improvements

* **Advanced knowledge base engine:** Deployed an automated compilation pipeline script (`build_kb.py`) designed to systematically parse raw technical administrator files in the `admindocs/` folder. The script strips non-textual visual covers, optimizes whitespace and assembles a consolidated clean reference block (`knowledge_base.txt`).
* **Sniper Hierarchy Search logic:** Reworked the backend query routing layers in `chat_service.py` to use a multi-level data hunting architecture. Match weight metrics are boosted when terms intersect standard Markdown headings, while strict infrastructure mapping filters remove volatile log traces to prevent contamination of the LLM context.
* **Sentinel Commander V2 Frontend architecture:** Drew up a comprehensive blueprint of a web interface operating over a Socket.IO connection on port `5050`. A responsive dark/light operational dashboard exposes real-time status statistics and a console for immediate interaction.
* **Natural language command translation:** Injected middle translation layers capable of mapping multilingual operational input directly to predictable system command chips (`STAV`, `LOG`, `INFO`), simplifying query handling across multiple clusters.
* **MS Teams message improvements:** Upgraded system background notifications to map directly to rich HTML structures, improving message layout with explicit headers and tracking contexts.

### Bug fixes and refactoring

* **Case-insensitive cooling detection with debouncing:** Hardened the cooling system alert handlers inside `detectors.py` to process unstructured input case-insensitively, backing state transition checks with an internal counter to prevent alert flapping.
* **Prompts to prevent hallucinations:** Reworked the internal system prompt constraints to force the integrated LLM models into strict answers based on injected vector segments, rejecting unfounded contextual assumptions.

## 2026.01.02

**Summary:** Standardization of rich Teams notifications, granular compute resource abuse classifiers and cluster-aware Slurm tracking.

### Features and improvements

* **Rich visual notification strategy:** Completely refactored the background communication layers inside `utils.py` to use an extensible dictionary mapping module. Outgoing alerts now automatically bundle relevant contextual operational symbols (🚨, ⚠️, ✅) and specific color schemes.
* **Granular compute node abuse trackers:** Upgraded the compute monitoring pipelines to actively track log traces emitted from `cluster-login-compute.py`. The updated parser cleanly extracts classification ranges, measures resource boundaries and flags priority events with the explicit flag `CRITICAL LOGIN ABUSE`.
* **Host-aware Slurm Reboot Reporting:** Refactored the internal cluster reboot tracking mechanics (`detect_slurm_reboot`) to extract structural topological context from server hostnames. The change enables fine-grained tracking of machine transitions across infrastructure regions (e.g. Cluster-A, Cluster-B) and direct reporting of stuck states.
* **Admin alert noise suppression:** Updated the state manager module (`state.py`) to keep notification distribution loops free of "Resolved" status messages across root administrator paths.

## 2025.12.10

**Summary:** HPC connectivity monitoring integration, dynamic service remediation and Git version tracking.

### Features and improvements

* **HPC infrastructure failover monitoring:** Integrated automated monitoring layers (`detect_hpc_connectivity`) designed to parse SNMP failures. The module tracks connectivity outages across explicit infrastructure target lists and marks records as resolved only on the return of stable data blocks.
* **Dynamic remediation extraction:** Upgraded the system remediation module to bypass rigid static strings when identifying service errors. The system uses automated regular expressions to capture the exact failing daemon target (e.g. `netcfg.service`) and pass it directly into the remediation logic.
* **Automated Git version tracking:** Injected code paths into `config.py` that query the local repository tree at application startup. The function automatically loads the short Git SHA identifier (`SUBVERSION`), prints it into the system logging pipelines and web footers for audit tracking.
* **Two-level environmental warning logic:** Extended the safety wrappers of hardware sensors by creating a distinct two-level threshold evaluation pipeline. Oxygen depletion states below `14.2%` trigger a priority danger warning, while standard high-boundary variances are evaluated independently.

## 2025.12.08

**Summary:** Launch of autonomous AI remediation proposals and contextual cluster state tracking.

### Features and improvements

* **Remediation proposal engine (`actions.py`):** Created a brand new automated operations module. Instead of generating plain text error alerts, Sentinel now sends raw record telemetry directly into internal Ollama worker pipelines to construct explicit remediation operational proposals.
* **Isolated sandbox authorization loops:** Configured remediation control flows to route all proposed terminal execution scripts into isolated evaluation channels, ensuring inspection and verification of code sequences by system administrators before execution.
* **Contextual log segment tracking:** Reworked the `detect_cluster` parsing state machines to dynamically track active block ranges (such as Mounts, SSSD or IB checks), ensuring errors are reported together with their technical sub-component context.

## 2025.12.05

**Summary:** Record tracking refactoring, ECC error checks with debouncing and protection against log rotation.

### Features and improvements

* **Granular record tracking lifecycle:** Reworked system state tracking to isolate problems to specific hosts, services or process descriptors instead of grouping warnings at the broad log file level.
* **ECC Error Flapping Debounce:** Hardened the memory error validation routines (`detect_ecc_errors`) by introducing a debouncing mechanism (`missing_count`). Records are now safely deleted from active tracking only after disappearing from the system streams for 3 consecutive run loops.
* **State-Aware Log Rotation Handlers:** Rewrote the file watchdogs for log monitoring to adapt cleanly to platform `logrotate` deployments. File-tracking observers capture deletion or reallocation events, automatically resetting pointers to prevent gaps in tracking.
