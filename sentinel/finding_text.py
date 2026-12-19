"""Readable agent finding texts in the user's language (CS/EN).

The agent sends an English message in a fixed format. Values are extracted from
it here and a short sentence is built: what happened · where · what to do. Works
for older agents too (no new protocol). An unknown message is returned unchanged.

The agent also sends file changes in structured form (params.files) — the
sentence is built from them directly, without regexes.
"""
import re

# (regex over the English message, cs template, en template). First match wins.
_CATALOG = [
    # overwatch (local reporter on infrastructure servers)
    (r"^(?P<n>\d+) nodes in state (?P<s>[\w+-]+): not responding to slurmctld$",
     "Uzlů ve stavu {s}: {n} — neodpovídají slurmctld.",
     "Nodes in state {s}: {n} — not responding to slurmctld."),
    (r"^(?P<n>\d+) nodes in state (?P<s>[\w+-]+): (?P<r>.+)$",
     "Uzlů ve stavu {s}: {n} — důvod: {r}",
     "Nodes in state {s}: {n} — reason: {r}"),
    (r"^no monitored InfiniBand port is ACTIVE \((?P<n>\d+) ports\)",
     "Žádný sledovaný port InfiniBand není aktivní (portů: {n}).",
     "No monitored InfiniBand port is active ({n} ports)."),
    (r"^InfiniBand port (?P<p>\S+) is not ACTIVE \((?P<st>[^)]*)\)",
     "Port InfiniBand {p} není aktivní ({st}).",
     "InfiniBand port {p} is not active ({st})."),
    (r"^sssd is not active \((?P<st>[^)]*)\)",
     "Služba sssd neběží ({st}) — přihlašování přes adresář nemusí fungovat.",
     "The sssd service is not running ({st}) — directory logins may fail."),
    (r"^unit (?P<u>\S+) failed$",
     "Jednotka {u} selhala. Příčinu ukáže: systemctl status {u}",
     "Unit {u} failed. Find the cause: systemctl status {u}"),
    (r"^slurmctld is not responding and sinfo fails too",
     "slurmctld neodpovídá a sinfo také selhává.",
     "slurmctld is not responding and sinfo fails too."),
    (r"^(?P<v>.+): (?P<n>\d+) occurrences at the end of the log$",
     "{v}: {n}× na konci logu.",
     "{v}: {n} times at the end of the log."),
    (r"^AI agent running as root: (?P<ai>.+?)\.?$",
     "AI agent běží pod rootem: {ai_cs}.",
     "AI agent running as root: {ai}."),
    (r"Systemd service '(?P<s>[^']+)' shifted to unexpected state: (?P<st>[\w-]+)",
     "Služba {s} je ve stavu „{st}“. Zkontrolujte ji: systemctl status {s}.",
     "Service {s} is in state '{st}'. Check: systemctl status {s}."),
    (r"Systemd subsystem alert! Failed units detected: (?P<u>.+)",
     "Selhané jednotky systemd: {u}. Příčinu ukáže: systemctl status {u1}",
     "Failed systemd units: {u}. Find the cause: systemctl status {u1}"),
    (r"Storage path '(?P<p>[^']+)' did not respond within (?P<t>[\d.]+)s",
     "Svazek {p} je připojený, ale neodpovídá (víc než {t} s). Zkontrolujte síťové úložiště.",
     "Mount {p} is mounted but not responding (over {t} s). Check the network storage."),
    (r"Storage path '(?P<p>[^']+)' is missing or detached",
     "Svazek {p} není připojený.",
     "Mount {p} is not mounted."),
    (r"Storage target '(?P<p>[^']+)' has exceeded (?P<l>warning|critical) capacity threshold\..*?Space Used: (?P<u>[\d.]+)%",
     "Disk {p} je zaplněný na {u} %.",
     "Disk {p} is {u}% full."),
    (r"RAM utilization has exceeded (?P<l>warning|critical) threshold",
     "Dochází paměť RAM (překročen {l_cs} práh).",
     "RAM is running low ({l} threshold exceeded)."),
    (r"Swap space utilization has exceeded (?P<l>warning|critical) threshold",
     "Swap je využitý nad {l_cs} práh.",
     "Swap usage exceeded the {l} threshold."),
    (r"CPU thermal (crisis|pressure)!.*?Current temperature: (?P<t>[\d.]+)C",
     "Teplota CPU je {t} °C. Zkontrolujte chlazení.",
     "CPU temperature is {t} °C. Check the cooling."),
    (r"I/O Hang Detected! Processes stuck in uninterruptible sleep: (?P<p>.+)",
     "Procesy čekají na disk nebo síťové úložiště (stav D): {p}.",
     "Processes are stuck waiting for disk or network storage (state D): {p}."),
    (r"Out-Of-Memory \(OOM\) killer context triggered\. (?P<n>\d+) processes terminated",
     "Došla paměť — jádro muselo ukončit procesy (počet: {n}).",
     "Out of memory — the kernel killed {n} processes (OOM)."),
    (r"Drive '(?P<d>[^']+)' reports failing sectors: (?P<f>.+?)\. Back up",
     "Disk {d} má vadné sektory ({f_cs}). Zálohujte data a disk vyměňte.",
     "Drive {d} has failing sectors ({f}). Back up and replace the drive."),
    (r"SMART health FAILED for drive '(?P<d>[^']+)'",
     "Disk {d} neprošel testem SMART. Zálohujte a disk vyměňte.",
     "Drive {d} failed its SMART health check. Back up and replace it."),
    (r"Remaining Life Estimate: (?P<p>\d+)%",
     "SSD má odhadem {p} % zbývající životnosti.",
     "The SSD has about {p}% of its rated life left."),
    (r"RAID Matrix Alert! Degraded",
     "Pole RAID je degradované. Zkontrolujte /proc/mdstat a vyměňte disk.",
     "A RAID array is degraded. Check /proc/mdstat and replace the drive."),
    (r"RAID Matrix Warning\. Active reconstruction",
     "Pole RAID se právě obnovuje (resync).",
     "A RAID array is rebuilding (resync)."),
    (r"Unregistered listening ports identified after initialization: (?P<pl>\[[^\]]*\]|.+)(?:\. Owners: (?P<o>.+))?",
     "Nové naslouchající porty: {pl_x}.{o_cs} Pokud jsou očekávané, povolte je v allowed_ports (číslo portu) nebo allowed_port_owners (proces / user:účet).",
     "New listening ports: {pl_x}.{o_en} If expected, add them to allowed_ports (port number) or allowed_port_owners (process / user:account)."),
    (r"Blocked after repeated failed logins \((?P<n>\d+) in the last (?P<h>\d+) h\): (?P<l>.+?)\. A person must review and close this\.",
     "Zablokováno kvůli opakovaným neúspěšným přihlášením ({n} za posledních {h} h): {l}. Případ musí zkontrolovat a uzavřít člověk.",
     "Blocked after repeated failed logins ({n} in the last {h} h): {l}. A person must review and close this."),
    (r"No source was blocked for repeated failed logins in the last (?P<h>\d+) h\.",
     "Za posledních {h} h nebyl kvůli neúspěšným přihlášením zablokován žádný zdroj.",
     "No source was blocked for repeated failed logins in the last {h} h."),
    (r"A ban did not go through for: (?P<l>.+)\.",
     "Zablokování se nepodařilo pro: {l}. Zkontrolujte fail2ban jaily na stroji.",
     "A ban did not go through for: {l}. Check the fail2ban jails on the machine."),
    (r"Repeated failed logins in the last (?P<w>\d+)m \((?P<n>[\d-]+) attempts\), most from (?P<z>.+?)\.(?=\s+Most|\s*$)(?: Most tried key: (?P<k>\S+?)\.)?(?: Most targeted account: (?P<a>[^.]+)\.)?",
     "Neúspěšná přihlášení za {w} min: {n}, nejvíc z {z}{k_cs}{a_cs}.",
     "Failed logins in {w} min: {n}, mostly from {z}{k_en}{a_en}."),
    (r"Privilege escalation attempts! (?P<n>\d+) sudo/su authentication failures",
     "{n} neúspěšných pokusů o sudo/su od posledního cyklu.",
     "{n} failed sudo/su attempts since the last cycle."),
    (r"User SSH keys present where they are not allowed: (?P<n>\d+) user\(s\) with ~/\.ssh/authorized_keys: (?P<u>.+)",
     "Uživatelé s vlastními SSH klíči, kde nejsou povolené ({n}): {u}.",
     "Users with their own SSH keys where not allowed ({n}): {u}."),
    (r"Security updates pending for (?P<n>\d+) package\(s\): (?P<s>[^.]+)\. Top: (?P<t>.+)",
     "Čekají bezpečnostní aktualizace: {n} balíčků ({s}). Nejzávažnější: {t}",
     "Security updates pending: {n} packages ({s}). Most severe: {t}"),
    (r"Security updates pending longer than (?P<h>\d+) h for (?P<n>\d+) package\(s\) \(oldest (?P<d>\d+) d\): (?P<p>.+)",
     "Bezpečnostní aktualizace čekají déle než {h} h: {n} balíčků (nejstarší {d} d): {p}",
     "Security updates waiting longer than {h} h: {n} packages (oldest {d} d): {p}"),
    (r"System is vulnerable! Found (?P<n>\d+) unpatched security updates/CVE vectors\. Affected: (?P<p>.+)",
     "Čekající bezpečnostní aktualizace ({n}): {p}",
     "{n} security updates pending: {p}"),
    (r"System software array is drifting out of date\. Found (?P<n>\d+) pending updates",
     "Čeká {n} aktualizací.",
     "{n} updates pending."),
    (r"Newer kernel installed \((?P<k>[^)]+)\) but (?P<r>\S+) is running",
     "Je nainstalované novější jádro ({k}), běží {r}. Opravy platí až po restartu.",
     "A newer kernel ({k}) is installed but {r} is running. Fixes apply after a reboot."),
    (r"Reboot required! Installed security patches",
     "Nainstalované opravy platí až po restartu.",
     "Installed fixes take effect after a reboot."),
    (r"PBS backups are stale or missing in (?P<n>\d+) group\(s\): (?P<g>.+)",
     "Zálohy PBS chybí nebo jsou staré ({n} skupin): {g}",
     "PBS backups missing or stale ({n} groups): {g}"),
    (r"Unable to resolve test target domain '(?P<d>[^']+)'",
     "Nefunguje DNS: nepřeloží se {d}.",
     "DNS is not working: {d} does not resolve."),
    (r"System reference clock drift warning",
     "Čas není synchronizovaný (NTP).",
     "The clock is not synchronised (NTP)."),
    (r"Suspicious process activity detected: '(?P<pr>[^']+)' \(PID (?P<pid>\d+)\) running from deleted binary: (?P<b>\S+)",
     "Proces {pr} (PID {pid}) běží ze souboru, který mezitím zmizel: {b}. Bývá to po aktualizaci programu; neznámý proces prověřte.",
     "Process {pr} (PID {pid}) runs from a file that has since been deleted: {b}. Common after a program update; check it if unknown."),
    (r"Suspicious process activity detected: (?P<f>.+)",
     "Podezřelý proces: {f}",
     "Suspicious process: {f}"),
    (r"Userland rootkit suspected! /etc/ld\.so\.preload is active with: (?P<c>.+)",
     "Možný rootkit: /etc/ld.so.preload obsahuje {c}.",
     "Possible rootkit: /etc/ld.so.preload contains {c}."),
    (r"Non-root accounts with UID 0: (?P<u>.+)",
     "Účty s UID 0 kromě roota: {u}.",
     "Accounts with UID 0 besides root: {u}."),
    (r"SUID binaries planted in temp dirs.*?: (?P<f>.+)",
     "SUID soubory v dočasném adresáři: {f}.",
     "SUID files in a temp directory: {f}."),
    (r"New SUID/SGID binaries appeared since baseline: (?P<f>.+)",
     "Nové SUID/SGID soubory: {f}",
     "New SUID/SGID files: {f}"),
    (r"New kernel module\(s\) loaded since baseline: (?P<m>[^.]+)",
     "Načten nový modul jádra: {m}.",
     "New kernel module loaded: {m}."),
    (r"New member\(s\) added to privilege-granting groups: (?P<m>[^.]+)",
     "Noví členové privilegovaných skupin: {m}.",
     "New members of privileged groups: {m}."),
    (r"Network interface\(s\) in promiscuous mode.*?: (?P<i>.+)",
     "Síťové rozhraní v promiskuitním režimu (odposlech): {i}.",
     "Network interface in promiscuous mode (sniffing): {i}."),
    (r"SSL Certificate target '(?P<c>[^']+)'.*?Days remaining: (?P<d>-?\d+)",
     "Certifikát {c} vyprší za {d} dní.",
     "Certificate {c} expires in {d} days."),
    (r"Defunct process accumulation detected.*?Active Defunct Count: (?P<n>\d+)",
     "Zombie procesů: {n}.",
     "Zombie processes: {n}."),
    (r"UPS '(?P<u>[^']+)' on battery",
     "UPS {u} běží na baterii — výpadek proudu.",
     "UPS {u} is on battery — mains power lost."),
    (r"Disk (?P<p>\S+) will be full in about (?P<d>\d+) days at the current rate \((?P<u>\d+)% used, \+(?P<r>[\d.]+)% per day\)",
     "Disk {p} se při současném tempu zaplní asi za {d} dní (teď {u} %, +{r} % denně).",
     "Disk {p} will be full in about {d} days at the current rate ({u}% now, +{r}% a day)."),
    (r"(?P<w>.+?) on (?P<d>\S+) grew from (?P<a>\d+) to (?P<b>\d+) in the last 7 days",
     "{w_cs} na {d} za 7 dní přibylo: {a} → {b}. Předzvěst poruchy hardwaru.",
     "{w} on {d} grew from {a} to {b} in 7 days — early sign of hardware failure."),
    (r"Integrity Alert! Critical auth files modified since baseline: (?P<f>[^.]+?)\. Verify",
     "Změnily se soubory s účty: {f}. Ověřte, že šlo o správu účtů.",
     "Account files changed: {f}. Verify it was account administration."),
    (r"Persistence Alert! SSH keys / cron entries changed since baseline: (?P<f>[^.]+?)\. Attackers",
     "Změnily se SSH klíče nebo plánované úlohy: {f}. Ověřte, že ji udělal správce.",
     "SSH keys or scheduled jobs changed: {f}. Verify an administrator made it."),
    (r"Fail2ban blocking (?P<n>[\d-]+) attackers across: (?P<j>[^.]+)",
     "Fail2ban právě blokuje {n} útočníků ({j}).",
     "Fail2ban is blocking {n} attackers ({j})."),
    (r"Kernel status flag is TAINTED \(Value: (?P<v>\d+)\)",
     "Jádro je označené jako „tainted“ (hodnota {v}) — proprietární moduly nebo hlášená chyba hardwaru.",
     "The kernel is tainted (value {v}) — proprietary modules or a reported hardware error."),
    (r"AI processes would be terminated \(rezim dry_run[^)]*\): (?P<p>.+?)\.?$",
     "Nepovolené AI nástroje (jen záznam, nic se neukončilo): {p}.",
     "Unapproved AI tools (record only, nothing was stopped): {p}."),
    (r"AI processes terminated by automatic response: (?P<p>.+?)\.?$",
     "Automatická reakce ukončila AI nástroje: {p}.",
     "Automatic response stopped AI tools: {p}."),
    # ── log detectors and Sentinel's own detectors ──
    # ── Nagios/Icinga check output (generic plugin shapes) ──
    (r"^connect to address (?P<ip>\S+) and port (?P<p>\d+): Connection refused",
     "Služba na {ip}, port {p}, odmítá spojení.",
     "The service on {ip}, port {p}, refuses connections."),
    (r"^CRITICAL - Socket timeout",
     "Kontrola nedostala odpověď (vypršel čas spojení).",
     "The check got no answer (connection timed out)."),
    (r"NFS CRITICAL: (?P<a>\d+) of (?P<b>\d+) mandatory mounts available",
     "Připojeno je jen {a} z {b} povinných NFS svazků.",
     "Only {a} of {b} required NFS mounts are available."),
    (r"^(?P<n>[\w.-]+) (?P<s>drain|down|fail)[*$~#]* (?P<r>.+)",
     "Uzel {n} je ve Slurmu ve stavu {s}: {r}.",
     "Node {n} is in Slurm state {s}: {r}."),
    (r"^CHECK_NRPE: Error - Could not connect to (?P<ip>[^:]+): (?P<e>.+)",
     "Monitoring se nespojil s agentem NRPE na {ip}: {e}.",
     "Monitoring could not reach the NRPE agent on {ip}: {e}."),
    (r"^PING CRITICAL - Packet loss = (?P<p>\d+)%",
     "Stroj neodpovídá na ping (ztráta {p} %).",
     "The host does not answer ping ({p} % loss)."),
    (r"^CRITICAL - load average per CPU: (?P<a>[\d.]+)",
     "Vysoká zátěž: {a} na jedno jádro.",
     "High load: {a} per CPU core."),
    (r"^PROCS CRITICAL: (?P<n>\d+) processes with STATE = Z",
     "Na stroji je {n} zombie procesů.",
     "The host has {n} zombie processes."),
    (r"^SYSTEMD CRITICAL - (?P<u>\S+): (?P<s>\w+)",
     "Jednotka {u} je ve stavu {s}.",
     "Unit {u} is {s}."),
    (r"^CRITICAL - Host Unreachable \((?P<ip>[^)]+)\)",
     "Stroj {ip} je nedostupný.",
     "Host {ip} is unreachable."),
    (r"^NTP CRITICAL: Offset unknown",
     "Nejde zjistit odchylku času (NTP neodpovídá).",
     "The clock offset cannot be determined (NTP not answering)."),
    (r"^CRITICAL: (?P<n>\d+) interface\(s\) down: (?P<i>\S+)",
     "Síťové rozhraní {i} je vypnuté (down).",
     "Network interface {i} is down."),
    (r"^CRITICAL: postfix mailq is (?P<n>\d+)",
     "Ve frontě pošty čeká {n} zpráv.",
     "{n} messages are waiting in the mail queue."),
    (r"^CRITICAL - Plugin timed out",
     "Kontrola nestihla doběhnout (vypršel čas).",
     "The check did not finish in time."),
    (r"^CHECK_NRPE: Error - Could not connect to (?P<ip>[\d.]+)\. Check system logs",
     "Monitoring se nespojil s agentem NRPE na {ip}.",
     "Monitoring could not reach the NRPE agent on {ip}."),
    (r"^NRPE: Call to popen\(\) failed",
     "Agent NRPE nedokázal spustit kontrolu.",
     "The NRPE agent could not run the check."),
    (r"^PROCS CRITICAL: (?P<n>\d+) processes$",
     "Na stroji běží {n} procesů, nad limitem.",
     "{n} processes are running, above the limit."),
    (r"^CRITICAL: Interface (?P<i>\S+) has wrong MTU value set: (?P<a>\d+) instead of (?P<b>\d+)",
     "Rozhraní {i} má MTU {a} místo {b}.",
     "Interface {i} has MTU {a} instead of {b}."),
    (r"^CRITICAL: interfaces reporting incorrect statuses: (?P<i>.+)",
     "Rozhraní hlásí chybný stav: {i}.",
     "Interfaces report a wrong state: {i}."),
    (r"^SNMP CRITICAL - (?P<m>\S+) \*(?P<v>[^*]+)\*",
     "Hodnota {m} je mimo rozsah: {v}.",
     "Value {m} is out of range: {v}."),
    (r"^CRITICAL: lustre filesystem not available",
     "Souborový systém Lustre není dostupný.",
     "The Lustre filesystem is not available."),
    (r"^SMC CRITICAL - (?P<a>\d+) of (?P<b>\d+) sensors on (?P<h>\S+) need attention",
     "{a} z {b} čidel na {h} hlásí problém.",
     "{a} of {b} sensors on {h} need attention."),
    (r"^ILO2_HEALTH CRITICAL - (?P<r>.+)",
     "Hardware podle iLO hlásí problém: {r}",
     "Hardware reports a problem via iLO: {r}"),
    (r"^CRITICAL - At least one run failed in last (?P<n>\d+) minutes",
     "Za posledních {n} minut selhal aspoň jeden běh.",
     "At least one run failed in the last {n} minutes."),
    (r"^CRITICAL: (?P<n>\S+) state is not running",
     "Kontejner {n} neběží.",
     "Container {n} is not running."),
    (r"^HTTP CRITICAL(?: -|:) (?:Invalid HTTP response received from host on port \d+: )?HTTP/[\d.]+ (?P<c>\d{3}) (?P<t>[A-Za-z -]+?)(?: -|$)",
     "Web vrací chybu {c} ({t}).",
     "The web returns error {c} ({t})."),
    (r"^CRITICAL: Interface (?P<i>\S+) is down",
     "Síťové rozhraní {i} je vypnuté (down).",
     "Network interface {i} is down."),
    (r"^CRITICAL: Bonding interface (?P<i>\S+) .*is down",
     "Agregované rozhraní {i} je vypnuté (down).",
     "Bonded interface {i} is down."),
    (r"^CRITICAL: Could not write in (?P<p>\S+) in (?P<n>\d+) sec",
     "Do {p} nejde zapisovat ani za {n} s — svazek nejspíš visí.",
     "Cannot write to {p} within {n} s — the mount is probably stale."),
    (r"^CRITICAL: (?P<p>\S+): SFP Send and Receive Error",
     "Port {p} hlásí chyby přenosu (SFP).",
     "Port {p} reports transfer errors (SFP)."),
    (r"^DISK CRITICAL - (?P<r>.+)",
     "Kritický stav disku: {r}",
     "Disk critical: {r}"),
    # ── Sentinel log detectors ──
    (r"^Security: Port list changed on (?P<h>\S+)\. Added: (?P<a>[\d,]+)",
     "Na {h} se otevřely nové síťové porty: {a}.",
     "New network ports opened on {h}: {a}."),
    (r"^Security: Port list changed on (?P<h>\S+)\. Removed: (?P<a>[\d,]+)",
     "Na {h} se zavřely síťové porty: {a}.",
     "Network ports closed on {h}: {a}."),
    (r"^Podpeti nebo vypadek v siti \((?P<v>[\d.]+) V\): (?P<e>.+)",
     "Nízké napětí nebo výpadek v síti: {v} V ({e}).",
     "Low voltage or power outage: {v} V ({e})."),
    (r"^Dostupna aktualizace: (?P<n>.+)",
     "Dostupná aktualizace: {n}.",
     "Update available: {n}."),
    (r"^Systemd service failed: (?P<s>\S+) on (?P<h>\S+)",
     "Na {h} selhala služba {s}. Zjistit příčinu: systemctl status {s}.",
     "Service {s} failed on {h}. Find out why: systemctl status {s}."),
    (r"^Local disk capacity warning on (?P<p>\S+): (?P<n>\d+)% used",
     "Disk {p} je zaplněný na {n} %.",
     "Disk {p} is {n} % full."),
    (r"^Critical: Node (?P<h>\S+) is unreachable via ICMP",
     "Stroj {h} neodpovídá na ping.",
     "Host {h} does not answer ping."),
    (r"^Server (?P<h>\S+) se necekane probudil",
     "Stroj {h} je zase dostupný.",
     "Host {h} is reachable again."),
    (r"^System reboot required",
     "Je potřeba restart systému (čekají aktualizace jádra nebo knihoven).",
     "A system reboot is required (kernel or library updates are pending)."),
    (r"^Warning: High temperature: (?P<t>[\d.]+)C",
     "Vysoká teplota: {t} °C.",
     "High temperature: {t} °C."),
    (r"^High brute-force pressure detected\. Fail2ban actively blocking (?P<n>\d+) attackers",
     "Silný tlak na přihlášení: fail2ban právě blokuje {n} útočníků.",
     "Heavy login pressure: fail2ban is blocking {n} attackers right now."),
    (r"OOM Killer invoked: .*?Killed process (?P<pid>\d+) \((?P<p>[^)]+)\)",
     "Došla paměť: jádro ukončilo proces {p} (PID {pid}).",
     "Out of memory: the kernel killed process {p} (PID {pid})."),
    (r"^NEW host (?P<ip>\S+) \([^)]*\) ports=(?P<p>\S+)",
     "V síti se objevil nový stroj {ip} (otevřené porty: {p_cs}).",
     "A new host appeared on the network: {ip} (open ports: {p_en})."),
    (r"^Filesystem\(s\) remounted READ-ONLY[^:]*: (?P<m>.+)",
     "Souborový systém {m} se přepnul jen pro čtení — disk nebo SD karta nejspíš selhává.",
     "Filesystem {m} was remounted read-only — the disk or SD card is probably failing."),
    (r"^Nenačetlo se (?P<n>\d+) z (?P<m>\d+) detektorů z config\.yaml: (?P<s>[^.]+)\.",
     "Nenačetlo se {n} z {m} detektorů: {s}. Logy, které mají na starost, nikdo nezpracovává.",
     "{n} of {m} detectors failed to load: {s}. Nobody processes the logs they are responsible for."),
    (r"^Persistence Alert! SSH keys / cron entries changed since baseline: (?P<f>.+?)\. Attackers",
     "Změnil se soubor, kterým se útočník může na stroji uchytit (SSH klíče, cron): {f}. Ověřte, že změna byla oprávněná.",
     "A file an attacker could use to persist changed (SSH keys, cron): {f}. Verify the change was legitimate."),
    (r"^Checks paused after repeatedly failing or running too slow: (?P<c>.+?)\. The other checks carry on",
     "Kontroly agenta jsou pozastavené, protože opakovaně selhaly nebo běžely příliš dlouho: {c}. Ostatní kontroly běží dál a pozastavené se po čase zkusí znovu.",
     "Agent checks are paused because they repeatedly failed or ran too slow: {c}. The other checks carry on and the paused ones are tried again after a while."),
    (r"^The local record of the agent's reactions \((?P<p>[^)]+)\) was tampered with or damaged: (?P<w>.+)\.$",
     "Místní záznam reakcí agenta ({p}) byl změněn nebo poškozen: {w}. Někdo mohl zakrývat stopy; porovnejte s hlášeními reakcí na serveru.",
     "The local record of the agent's reactions ({p}) was tampered with or damaged: {w}. Someone may be covering tracks; compare with the reaction reports on the server."),
    (r"^The agent is being traced \(ptrace\) by PID (?P<p>\d+) \((?P<n>[^)]*)\)",
     "K agentovi je připojen jiný proces přes ptrace (PID {p}, {n}): někdo čte nebo mění jeho paměť. Zjistěte, co to je; u ladění správcem to je očekávané, jinak jde o útok na monitoring.",
     "Another process is attached to the agent with ptrace (PID {p}, {n}): someone is reading or changing its memory. Find out what it is; expected during debugging by an administrator, otherwise an attack on the monitoring."),
    (r"^Executable code from a writable or deleted location is mapped into the agent: (?P<f>.+?)(?: \.\.\.)?\.$",
     "V agentovi je namapovaný spustitelný kód z místa, kam smí zapisovat běžný uživatel, nebo ze smazaného souboru: {f}. Může jít o vložení kódu do agenta.",
     "Executable code from a place a normal user can write to, or from a deleted file, is mapped into the agent: {f}. This may be code injected into the agent."),
    (r"^The agent was started with LD_PRELOAD=(?P<v>.+)\.$",
     "Agent byl spuštěn s LD_PRELOAD={v}: knihovna se vloží do každého jeho volání. Zkontrolujte jednotku a prostředí služby.",
     "The agent was started with LD_PRELOAD={v}: that library is loaded into every call it makes. Check the unit and the service environment."),
    (r"^The agent configuration, which holds the token, was read by another program: (?P<w>.+?)\. If that was not you",
     "Konfiguraci agenta, která obsahuje token, přečetl jiný program: {w}. Pokud to nebyli vy ani vaše automatizace, považujte token za odcizený a vyměňte ho.",
     "The agent configuration, which holds the token, was read by another program: {w}. If that was not you or your automation, treat the token as stolen and rotate it."),
    (r"^Log files that record logins were truncated or removed \(covering tracks\?\): (?P<f>.+)\.$",
     "Soubory s logy přihlášení byly zkráceny nebo odstraněny (zahlazování stop?): {f}. Zkontrolujte, kdo byl v tu dobu přihlášen, a porovnejte se záznamy na serveru.",
     "Log files that record logins were truncated or removed (covering tracks?): {f}. Check who was logged in at that time and compare with the records on the server."),
    (r"^A logging service that was running is stopped or disabled: (?P<s>.+)\.$",
     "Logovací služba, která dřív běžela, je zastavená nebo zakázaná: {s}. Pokud to nebyla plánovaná změna, někdo vypíná záznam událostí.",
     "A logging service that was running is stopped or disabled: {s}. Unless that was a planned change, someone is switching off event recording."),
    (r"^Agent proposes (?P<n>\d+) reaction\(s\) waiting for approval: (?P<s>.+)\.$",
     "Agent navrhuje reakce ({n}), které čekají na schválení: {s}. Rozhodněte v okně „Reakce čekající na schválení“; bez vašeho souhlasu se nic neprovede.",
     "The agent proposes reactions ({n}) waiting for approval: {s}. Decide in the window \"Reactions waiting for approval\"; nothing is run without your consent."),
    (r"^Approved reaction was carried out \((?P<t>[^)]+)\)\.$",
     "Schválená reakce byla provedena ({t}).",
     "The approved reaction was carried out ({t})."),
    (r"^Approved reaction was not carried out \((?P<t>[^)]+)\): (?P<r>.+)\.$",
     "Schválená reakce nebyla provedena ({t}): {r}.",
     "The approved reaction was not carried out ({t}): {r}."),
    (r"^The agent could not reach the server and dropped (?P<n>\d+) event\(s\) \(the offline buffer holds only (?P<m>\d+)\); last loss at (?P<t>[\d: -]+)\. Evidence",
     "Agent se nemohl spojit se serverem a zahodil {n} událostí (offline buffer pojme jen {m}); poslední ztráta {t}. Důkazy z té doby chybí.",
     "The agent could not reach the server and dropped {n} event(s) (the offline buffer holds only {m}); last loss at {t}. Evidence from that period is missing."),
    (r"^The clock of this machine is about (?P<n>\d+) minutes behind Sentinel's time\. The agent signs with the corrected time, but the machine's own time is wrong: check NTP\.$",
     "Hodiny tohoto stroje jdou pozadu za časem Sentinelu o asi {n} min. Agent podepisuje opraveným časem, ale vlastní čas stroje je špatný: zkontrolujte NTP.",
     "The clock of this machine is about {n} minutes behind Sentinel's time. The agent signs with the corrected time, but the machine's own time is wrong: check NTP."),
    (r"^The clock of this machine is about (?P<n>\d+) minutes ahead of Sentinel's time\. The agent signs with the corrected time, but the machine's own time is wrong: check NTP\.$",
     "Hodiny tohoto stroje předbíhají čas Sentinelu o asi {n} min. Agent podepisuje opraveným časem, ale vlastní čas stroje je špatný: zkontrolujte NTP.",
     "The clock of this machine is about {n} minutes ahead of Sentinel's time. The agent signs with the corrected time, but the machine's own time is wrong: check NTP."),
    (r"^Agent updated from (?P<a>\S+) to (?P<b>\S+): the first cycle ran (?P<n>\d+) checks, (?P<m>\d+) failed: (?P<c>.+)$",
     "Agent byl aktualizován z verze {a} na {b}: první cyklus spustil {n} kontrol, {m} selhalo: {c}. Zkontrolujte log agenta.",
     "Agent updated from {a} to {b}: the first cycle ran {n} checks, {m} failed: {c}. Check the agent log."),
    (r"^Agent updated from (?P<a>\S+) to (?P<b>\S+): the first cycle ran (?P<n>\d+) checks, 0 failed$",
     "Agent byl aktualizován z verze {a} na {b}: první cyklus spustil {n} kontrol, všechny proběhly.",
     "Agent updated from {a} to {b}: the first cycle ran {n} checks, all of them ran."),
    (r"^The last Alert backup cannot be restored: (?P<d>.+)$",
     "Poslední záloha Alertu nejde obnovit: {d}. Záloha se tedy nedá použít; zkontrolujte místo na disku a složku záloh Alertu a vyžádejte novou zálohu v nastavení.",
     "The last Alert backup cannot be restored: {d}. It cannot be used; check the disk space and Alert's backup folder and make a new backup in the settings."),
    (r"^GeoLite2 database missing or older than (?P<n>\d+) days: (?P<d>.+)$",
     "Databáze GeoLite2 chybí nebo je starší než {n} dní: {d}. Stáhněte ji z MaxMind a vložte do data/ Alertu, jinak bude mapa útoků a pravidla zemí a ASN pracovat se zastaralými údaji.",
     "GeoLite2 database missing or older than {n} days: {d}. Download it from MaxMind and place it in Alert's data/ directory, otherwise the attack map and the country and ASN rules work with outdated data."),
    (r"^A remote session comes from (?P<a>.+?), which nothing protects from the ban of failed logins\. Add its network to checks\.security\.auto_response\.protected_networks, otherwise a mistyped password can lock you out\.$",
     "Vzdálené přihlášení přichází z {a}, které nic nechrání před blokací neúspěšných přihlášení. Přidejte jeho síť do checks.security.auto_response.protected_networks, jinak vás překlep v hesle může zamknout venku.",
     "A remote session comes from {a}, which nothing protects from the ban of failed logins. Add its network to checks.security.auto_response.protected_networks, otherwise a mistyped password can lock you out."),
    (r"^Services restarted by systemd (?P<n>\d+) or more times: (?P<u>.+)$",
     "Služby, které systemd restartoval {n}krát nebo víckrát: {u}. Zjistěte příčinu: systemctl status <služba>, journalctl -u <služba>.",
     "Services restarted by systemd {n} or more times: {u}. Find the cause: systemctl status <service>, journalctl -u <service>."),
    (r"^Backup is stale or missing in (?P<n>\d+) repository\(ies\): (?P<r>.+)$",
     "Záloha je zastaralá nebo chybí v {n} repozitářích: {r}. Zkontrolujte, zda záložní úloha běží (cron, časovač) a zda je cílové úložiště dostupné.",
     "Backup is stale or missing in {n} repository(ies): {r}. Check that the backup job runs (cron, timer) and that the target storage is reachable."),
    (r"^Containers with excessive privileges: (?P<c>.+)$",
     "Kontejnery s nadměrnými oprávněními: {c}. Privilegovaný kontejner nebo přístup k socketu kontejnerů je prakticky root na hostiteli; odeberte oprávnění, nebo kontejner uveďte v `allow`.",
     "Containers with excessive privileges: {c}. A privileged container or access to the container socket is effectively root on the host; remove the privilege, or list the container in `allow`."),
    (r"^Files of the agent package were changed outside the package manager \((?P<n>\d+)\): (?P<f>.+?)(?: \.\.\.)?\. Reinstall",
     "Soubory balíčku agenta byly změněny mimo správce balíčků ({n}): {f}. Přeinstalujte balíček a hledejte příčinu; někdo mohl agenta podvrhnout.",
     "Agent package files were changed outside the package manager ({n}): {f}. Reinstall the package and look for the cause; someone may have tampered with the agent."),
    (r"^The agent configuration changed at (?P<t>\d{4}-\d\d-\d\d \d\d:\d\d) \(keys: (?P<k>.+?)\)\. Check that",
     "Konfigurace agenta se změnila v {t} (klíče: {k}). Ověřte, že změnu udělali vy nebo vaše automatizace; hodnoty se neposílají.",
     "The agent configuration changed at {t} (keys: {k}). Check that the change was made by you or your automation; values are not reported."),
    (r"^The agent configuration (?P<p>\S+) has mode (?P<m>\d+): it holds the token",
     "Konfigurace agenta {p} má oprávnění {m}: obsahuje token a nesmí být čitelná pro ostatní uživatele (chmod 600).",
     "The agent configuration {p} has mode {m}: it holds the token and must not be readable by other users (chmod 600)."),
    (r"^The agent's systemd unit has lost protection or was changed: (?P<s>.+)\.$",
     "Jednotka agenta přišla o ochranu nebo se změnila: {s}.",
     "The agent's systemd unit has lost protection or was changed: {s}."),
    (r"^The agent that started at (?P<t>\d{4}-\d\d-\d\d \d\d:\d\d) did not stop cleanly \(crash, SIGKILL, watchdog or power loss\)\.(?: Automatic restarts by systemd since the service was started: (?P<n>\d+)\.)?",
     "Agent spuštěný v {t} neskončil čistě (pád, SIGKILL, watchdog nebo výpadek proudu). Pokud se to opakuje, něco agenta zabíjí.",
     "The agent that started at {t} did not stop cleanly (crash, SIGKILL, watchdog or power loss). If it repeats, something is killing the agent."),
    (r"^The agent was stopped and started again by hand at (?P<t>\d{4}-\d\d-\d\d \d\d:\d\d) \(no package manager was running\)\. Logged in at that moment: (?P<w>.+)\.$",
     "Agent byl ručně zastaven a znovu spuštěn v {t} (žádný správce balíčků neběžel). V tu chvíli byl přihlášen: {w}.",
     "The agent was stopped and started again by hand at {t} (no package manager was running). Logged in at that moment: {w}."),
    (r"^The agent was restarted by a package update at (?P<t>\d{4}-\d\d-\d\d \d\d:\d\d) \(version (?P<a>\S+) to (?P<b>\S+)\)\.$",
     "Agent byl restartován aktualizací balíčku v {t} (verze {a} na {b}).",
     "The agent was restarted by a package update at {t} (version {a} to {b})."),
    (r"^The agent was restarted by a package manager at (?P<t>\d{4}-\d\d-\d\d \d\d:\d\d) \(version (?P<v>\S+)\)\.$",
     "Agent byl restartován správcem balíčků v {t} (verze {v}).",
     "The agent was restarted by a package manager at {t} (version {v})."),
    (r"^Agent check cycle is slower than the limit \((?P<l>\d+) s\); slowest checks: (?P<k>[^.]+)\.(?: Last cycle (?P<c>\d+) s)?",
     "Cyklus kontrol agenta trvá déle než limit ({l} s, naposledy {c} s); nejpomalejší: {k}. Server ho mezi odesláními vidí offline.",
     "Agent check cycle is slower than the limit ({l} s, last {c} s); slowest: {k}. Between pushes the server sees it as offline."),
    (r"^Agent check cycle is back within the limit",
     "Cyklus kontrol agenta je zase v limitu.",
     "Agent check cycle is back within the limit."),
    (r"^Insecure installation \[initial_password\]: (?P<f>.+)$",
     "Není nastavené heslo webu, používá se náhodné počáteční heslo ze souboru {f} (čte ho jen root). Nastavte web.password_hash v config.yaml a službu restartujte; soubor se pak smaže.",
     "No web password is configured; the random initial password from {f} (readable by root only) is in use. Set web.password_hash in config.yaml and restart; the file is then removed."),
    (r"^Insecure installation \[plaintext_password\]: (?P<f>.+)$",
     "Heslo účtu {f} je v config.yaml uložené čitelně. Uložte bcrypt otisk jako web.password_hash: python3 -c \"import bcrypt,getpass;print(bcrypt.hashpw(getpass.getpass().encode(),bcrypt.gensalt()).decode())\" a řádek web.password smažte.",
     "The password of account {f} is stored readable in config.yaml. Store a bcrypt hash as web.password_hash: python3 -c \"import bcrypt,getpass;print(bcrypt.hashpw(getpass.getpass().encode(),bcrypt.gensalt()).decode())\" and delete the web.password line."),
    (r"^Insecure installation \[plain_http\]: (?P<f>.+)$",
     "Webové rozhraní ({f}) je dostupné po síti přes holé HTTP: přihlášení a cookie čte každý na síti. Zapněte HTTPS (příkaz sentinel-tls, pak sekce https v config.yaml), nebo nastavte web.host na 127.0.0.1 a dejte před něj reverzní proxy s TLS.",
     "The web interface ({f}) is reachable over plain HTTP: logins and cookies can be read by anyone on the network. Enable HTTPS (the sentinel-tls command, then the https section of config.yaml), or set web.host to 127.0.0.1 and put a TLS reverse proxy in front."),
    (r"^Insecure installation \[config_readable\]: (?P<f>.+)$",
     "Konfigurace čitelná pro všechny uživatele stroje: {f}. Obsahuje hesla a tokeny. Spusťte chmod 640 a nastavte skupinu služby.",
     "The configuration is readable by every user of the machine: {f}. It holds passwords and tokens. Run chmod 640 and set the service group."),
    (r"^Insecure installation \[secret_files\]: (?P<f>.+)$",
     "Soubory s tajemstvími jsou přístupné dalším uživatelům: {f}. Spusťte chmod 600 na každý z nich.",
     "Secret files are accessible to other users: {f}. Run chmod 600 on each."),
    (r"^Insecure installation \[data_dir_open\]: (?P<f>.+)$",
     "Datový adresář je otevřený ostatním uživatelům: {f}. Obsahuje databáze. Spusťte chmod 750 (nebo 700).",
     "The data directory is open to other users: {f}. It holds the databases. Run chmod 750 (or 700)."),
    (r"^Insecure installation \[ldap_plain\]: (?P<f>.+)$",
     "Přihlášení přes LDAP ({f}) jde po síti nešifrovaně. Použijte ldaps:// nebo ldap.use_ssl: true.",
     "LDAP login ({f}) goes over the network unencrypted. Use ldaps:// or ldap.use_ssl: true."),
    (r"^Sentinel health \[disk_low\]: (?P<f>.+)$",
     "Na disku databází zbývá málo místa: {f}. Při zaplnění přestane Sentinel ukládat nálezy. Uvolněte místo, zkraťte retenci (okno Zálohy a retence) nebo disk zvětšete.",
     "The disk of the databases is running out of space: {f}. When it is full Sentinel cannot store findings. Free space, shorten the retention (Backups and retention window) or enlarge the disk."),
    (r"^Sentinel health \[db_large\]: (?P<f>.+)$",
     "Databáze je velká: {f}. Zkraťte retenci telemetrie a nálezů (okno Zálohy a retence) a zvažte VACUUM.",
     "A database is large: {f}. Shorten the retention of telemetry and findings (Backups and retention window) and consider VACUUM."),
    (r"^Sentinel health \[wal_large\]: (?P<f>.+)$",
     "Write-ahead log je neobvykle velký: {f}. Obvykle ho drží dlouho otevřené čtení; restart služby ho ořízne, pokud se vrací, hledejte zaseklou úlohu.",
     "The write-ahead log is unusually large: {f}. A long-running read usually holds it; a restart of the service trims it, if it comes back look for a stuck task."),
    (r"^Sentinel health \[db_integrity\]: (?P<f>.+)$",
     "Kontrola integrity databáze selhala: {f}. Databáze je poškozená: obnovte ji ze zálohy (python -m sentinel --restore-backup) a zjistěte příčinu (disk, vypnutí napájení).",
     "The database integrity check failed: {f}. The database is damaged: restore it from a backup (python -m sentinel --restore-backup) and find the cause (disk, power loss)."),
    (r"^Sentinel health \[backup_old\]: (?P<f>.+)$",
     "Zálohy jsou zastaralé: {f}. Podívejte se do logu na chybu zálohování a v okně Zálohy a retence vytvořte zálohu ručně.",
     "Backups are out of date: {f}. Look for a backup error in the log and make one by hand in the Backups and retention window."),
    (r"^Sentinel health \[backup_unverified\]: (?P<f>.+)$",
     "Nejnovější záloha neprošla kontrolou: {f}. Záloha, ze které nejde obnovit, nemá cenu: vytvořte novou v okně Zálohy a retence a zjistěte, proč se poškodila (disk, místo).",
     "The newest backup failed its check: {f}. A backup that cannot be restored is worth nothing: make a new one in the Backups and retention window and find out why it was damaged (disk, space)."),
    (r"^Sentinel health \[audit_chain\]: (?P<f>.+)$",
     "Řetěz auditu je porušený: {f}. Někdo záznam změnil nebo smazal, nebo se poškodil soubor auditu. Okno Audit ukáže, od kterého záznamu; porovnejte s kontrolním bodem v logu aplikace.",
     "The audit chain is broken: {f}. A record was changed or removed, or the audit file is damaged. The Audit window shows from which record; compare with the checkpoint in the application log."),
    (r"^Sentinel health \[vuln_data_old\]: (?P<f>.+)$",
     "Data o zranitelnostech jsou zastaralá: {f}. Zkontrolujte, že server dosáhne na osv-vulnerabilities.storage.googleapis.com, cisa.gov a epss.empiricalsecurity.com, nebo data aktualizujte v okně Zranitelnosti.",
     "The vulnerability data are out of date: {f}. Check that the server can reach osv-vulnerabilities.storage.googleapis.com, cisa.gov and epss.empiricalsecurity.com, or update the data in the Vulnerabilities window."),
    (r"^Sentinel health \[webhooks_failing\]: (?P<f>.+)$",
     "Odchozí webhooky selhávají: {f}. Zkontrolujte adresu a dostupnost příjemce.",
     "Outgoing webhooks are failing: {f}. Check the address and that the receiver is reachable."),
    (r"^Sentinel health \[ai_gateway_down\]: (?P<f>.+)$",
     "AI brána neodpovídá: {f}. Analýzy a chat nebudou fungovat. Zkontrolujte službu sentinel-ai-gateway a její backendy.",
     "The AI gateway does not answer: {f}. Analyses and chat will not work. Check the sentinel-ai-gateway service and its backends."),
    (r"^Sentinel health \[cert_expiring\]: (?P<f>.+)$",
     "Certifikát webu: {f}. Obnovte ho (sentinel-tls, nebo vlastní CA) a službu restartujte.",
     "The web certificate: {f}. Renew it (sentinel-tls, or your own CA) and restart the service."),
    (r"^Sentinel health \[process_memory\]: (?P<f>.+)$",
     "Proces Sentinelu zabírá hodně paměti: {f}. Sledujte, jestli roste; restart ji uvolní. Pokud roste stále, nahlaste to.",
     "The Sentinel process holds a lot of memory: {f}. Watch whether it keeps growing; a restart frees it. If it grows steadily, report it."),
    (r"^Sentinel health \[process_threads\]: (?P<f>.+)$",
     "Proces Sentinelu má neobvykle mnoho vláken: {f}. Obvykle je to zaseknuté spojení nebo úloha; restart pomůže.",
     "The Sentinel process has an unusual number of threads: {f}. Usually a stuck connection or task; a restart helps."),
    (r"^Sentinel health \[process_cpu\]: (?P<f>.+)$",
     "Proces Sentinelu dlouho zatěžuje procesor: {f}. Podívejte se, co zrovna běží (sken, import, AI fronta); trvá-li to, nahlaste to.",
     "The Sentinel process keeps the processor busy: {f}. Look at what is running (a scan, an import, the AI queue); if it lasts, report it."),
    (r"^Sentinel health \[agents_unsigned\]: (?P<f>.+)$",
     "Stroje hlásí bez podepsání požadavků: {f}. Token putuje v každém požadavku; v konfiguraci agenta nastavte sign_requests na auto (nebo only) a agenta aktualizujte.",
     "Machines report without signing their requests: {f}. The token travels in every request; set sign_requests to auto (or only) in the agent configuration and update the agent."),
    (r"^Sentinel health \[restart_loop\]: (?P<f>.+)$",
     "Sentinel se restartuje příliš často: {f}. Podívejte se do journalu (journalctl -u sentinel) na důvod: chyba v configu, watchdog, nedostatek paměti.",
     "Sentinel restarts too often: {f}. Look at the journal (journalctl -u sentinel) for the reason: a config error, the watchdog, out of memory."),
    (r"^Sentinel health \[queue_stuck\]: (?P<f>.+)$",
     "Fronta úloh se zasekla: {f}. Úlohy na pozadí (AI, reakce) se nezpracovávají; zkontrolujte AI backend a log, případně restartujte službu.",
     "The task queue is stuck: {f}. Background tasks (AI, reactions) are not processed; check the AI backend and the log, or restart the service."),
    (r"^Sentinel health \[agent_pending\]: (?P<f>.+)$",
     "Nový stroj čeká na schválení: {f}. Stroj se zaregistroval sám sdíleným tokenem a jeho data se zatím nepřijímají. Pokud ho znáte, schvalte ho v seznamu strojů; jinak ho smažte.",
     "A new machine is waiting for approval: {f}. It registered itself with the shared token and its data are not accepted yet. If you know it, approve it in the agents list; otherwise delete it."),
    (r"^Detektory bez novych dat: (?P<s>.+?)\. Jejich vstupni logy",
     "Detektory bez nových dat: {s}. Jejich vstupní logy se nemění — zdroj dat nejspíš přestal zapisovat.",
     "Detectors without new data: {s}. Their input logs are not changing — the data source has probably stopped writing."),
    (r"^host offline: (?P<h>\S+)",
     "Stroj {h} je offline.",
     "Host {h} is offline."),
    (r"Pending security updates: (?P<n>\d+) packages available",
     "Čekající bezpečnostní aktualizace: {n}.",
     "{n} security updates pending."),
    (r"^(?P<p>[A-Z]+) hit :(?P<port>\d+) from (?P<ip>\S+) \((?P<kde>[^)]+)\)",
     "Honeypot: pokus o {p} na port {port} z {ip} ({kde}).",
     "Honeypot: {p} attempt on port {port} from {ip} ({kde})."),
    (r"^banned (?P<ip>\S+) on (?P<j>[\w.-]+)(?: \((?P<z>[^)]+)\))?",
     "Fail2ban zablokoval {ip} ({j}{z_cs}).",
     "Fail2ban banned {ip} ({j}{z_en})."),
    (r"^System anomaly detected: (?:\(\d+x událostí\) Poslední: )?(?P<l>.+)",
     "Chyba v systémovém logu: {l}",
     "System log error: {l}"),
    (r"Telemetry anomálie (?P<d>[↑↓]): (?P<m>\S+) = (?P<v>[\d.]+) \(průměr (?P<a>[\d.]+)",
     "Hodnota {m} je {v}, obvykle kolem {a} ({d}). Jde o neobvyklý průběh, ne o překročení limitu.",
     "Value of {m} is {v}, usually around {a} ({d}). This is an unusual pattern, not a limit being exceeded."),
    (r"^service (?P<n>.+?) \((?P<u>[^)]+)\) is DOWN",
     "Služba {n} neodpovídá ({u}).",
     "Service {n} is not responding ({u})."),
    (r"^\[(?P<ip>\d+) IP / (?P<n>\d+) pokusů\] Top: (?P<t>[^|]+)",
     "Útoky na přihlášení: {n} pokusů z {ip} adres. Nejvíc: {t}",
     "Login attacks: {n} attempts from {ip} addresses. Most: {t}"),
    (r"Pristup na sledovanou cestu\. Odkud: (?P<z>\S+), klient: (?P<k>.+)",
     "Přístup na sledovanou cestu API z {z} (klient {k}).",
     "Access to a watched API path from {z} (client {k})."),
    (r"\[ACTIVE\] (?P<t>\S+) from (?P<z>.+?) \(since (?P<s>[^)]+)\)",
     "Root je přihlášený: {t} z {z} od {s}.",
     "Root is logged in: {t} from {z} since {s}."),
    # agent: user VPNs and tunnels (checks/netconfig.py)
    (r"^User VPN/tunnel present: (?P<vp>.+?)\. Such a path bypasses",
     "Vlastní VPN nebo tunel: {vp_cs}. Taková cesta obchází firewall a skrývá skutečný zdroj spojení.",
     "User VPN or tunnel: {vp}. Such a path bypasses the firewall and hides the real source of connections."),
    (r"^No user VPN or tunnel present\.$",
     "Žádná vlastní VPN ani tunel.",
     "No user VPN or tunnel."),
]

# Fixed English fragments the agent puts inside otherwise translated sentences
# (address notes, AI session report). Czech only — English stays as sent.
_CS_FRAGMENTS = (
    (" (no PTR)", " (bez PTR)"),
    (", PTR mismatch)", ", PTR nesedí)"),
    (" (unknown tool)", " (neznámý nástroj)"),
    # the agent's own unit check (checks/selfprotect.py) lists its problems in English
    ("the unit is not the packaged one (", "jednotka není ta z balíčku ("),
    ("RefuseManualStop is off", "RefuseManualStop je vypnuto"),
    ("the watchdog is off", "watchdog je vypnutý"),
    ("drop-in: ", "doplňkový soubor (drop-in): "),
)

_COUNTERS_CS = {"Reallocated sectors": "Realokovaných sektorů", "Pending sectors": "Čekajících sektorů",
                 "Media integrity errors": "Chyb média", "Correctable memory (ecc) errors": "Opravitelných chyb paměti (ECC)"}


def _files(files, lang):
    cs = lang == "cs"
    parts = []
    for z in files or []:
        d = []
        if z.get("details", 1) is None:
            d.append("předchozí obsah neznámý" if cs else "previous content unknown")
        for k, (cs_label, len_) in (("added", ("přidáno", "added")), ("removed", ("odebráno", "removed")),
                                ("changed", ("změněno", "changed"))):
            if z.get(k):
                d.append("%s: %s" % (cs_label if cs else len_, ", ".join(str(x) for x in z[k][:5])))
        when = z.get("mtime")
        who = ", ".join(z.get("logged_in") or [])
        info = "; ".join(d) or ("obsah změněn" if cs else "content changed")
        if when:
            info += ("; změna %s" if cs else "; changed %s") % when
        if who:
            info += ("; přihlášen: %s" if cs else "; logged in: %s") % who
        parts.append("%s (%s)" % (z.get("path"), info))
    intro = "Změna hlídaných souborů: " if cs else "Watched files changed: "
    ending = " Ověřte, že ji udělal správce." if cs else " Verify an administrator made it."
    return intro + " | ".join(parts) + "." + ending


# ── Unusual metric values (telemetry_anomaly) ────────────────────────────────
_GENERIC_CATEGORIES = {"", "hardware", "cluster", "network", "system", "general"}


def metric_info(category: str, metric: str):
    """(host, (name_cs, name_en), unit) for a telemetry metric."""
    host = "" if str(category or "").lower() in _GENERIC_CATEGORIES else str(category)
    m = str(metric or "")
    for pref in ("temp:", "temp."):
        if m.startswith(pref):
            return host or m[len(pref):], ("teplota", "temperature"), "°C"
    if m == "temp_cpu":
        return host, ("teplota CPU", "CPU temperature"), "°C"
    if m.startswith("disk_used_pct:"):
        path = m.split(":", 1)[1]
        return host, ("zaplnění disku " + path, "disk usage " + path), "%"
    for pref, cs, en, j in (("smart_realloc:", "přemapované sektory", "reallocated sectors", ""),
                            ("smart_pending:", "čekající sektory", "pending sectors", ""),
                            ("smart_media_errors:", "chyby média", "media errors", ""),
                            ("smart_wear_used_pct:", "opotřebení SSD", "SSD wear", "%"),
                            ("edac_ce:", "opravené chyby paměti", "corrected memory errors", "")):
        if m.startswith(pref):
            what = m[len(pref):]
            return host, ("%s %s" % (cs, what), "%s %s" % (en, what)), j
    if m == "ai_sessions":
        return host, ("počet AI sezení", "number of AI sessions"), ""
    if m.startswith("rt_tickets_"):
        kind = {"new": ("nových", "new"), "open": ("otevřených", "open"), "total": ("všech", "all")}.get(m[11:], (m[11:], m[11:]))
        return host, ("počet %s tiketů RT" % kind[0], "number of %s RT tickets" % kind[1]), ""
    lower = m.lower()
    unit = ("°C" if lower.startswith("teplota") or "temp" in lower or "ambient" in lower
                else "%" if lower.startswith("vlhkost") else "")
    return host, (m, m), unit


def _number(v):
    try:
        v = float(v)
    except (TypeError, ValueError):
        return str(v)
    return str(int(round(v))) if abs(v - round(v)) < 0.05 or abs(v) >= 100 else ("%.1f" % v)


def _anomaly(p, lang):
    host, detector_name, unit = metric_info(p.get("category"), p.get("metric"))
    en = lang == "en"
    name = detector_name[1 if en else 0]
    name = name[:1].upper() + name[1:]
    u = (" " + unit) if unit else ""
    v, a = _number(p.get("value")), _number(p.get("mean"))
    if not en:
        v, a = v.replace(".", ","), a.replace(".", ",")
    v, a = v + u, a + u
    upward = p.get("direction") != "↓"
    where = ((" on " if en else " na ") + host) if host else ""
    if en:
        return ("%s%s is %s, usually around %s — much %s than normal. This is an unusual pattern, "
                "not a limit being exceeded." % (name, where, v, a, "higher" if upward else "lower"))
    return ("%s%s je %s, obvykle kolem %s — výrazně %s než běžně. Jde o neobvyklý průběh, "
            "ne o překročení limitu." % (name, where, v, a, "víc" if upward else "méně"))


_UNIT_LEVELS = (("critical", "kritické", "critical"), ("high", "vysoké", "high"),
                    ("medium", "střední", "medium"), ("low", "nízké", "low"))


def _units(units, lang):
    """Failed systemd units by severity (agent 2026.12.031+)."""
    en = lang == "en"
    parts, first = [], None
    for k, cs, en_label in _UNIT_LEVELS:
        if units.get(k):
            first = first or units[k][0]
            parts.append("%s: %s" % (en_label if en else cs, ", ".join(units[k])))
    if en:
        return "Failed systemd units — %s. Find the cause: systemctl status %s" % ("; ".join(parts), first)
    return "Selhané jednotky systemd — %s. Příčinu ukáže: systemctl status %s" % ("; ".join(parts), first)


def _detector_description(plugin, message, lang):
    """A detector from another package may supply its own texts: method describe(message, lang)."""
    if not plugin:
        return None
    try:
        from . import plugin_manager
        for _, inst in plugin_manager.active_plugins:
            if getattr(inst, "name", None) != plugin:
                continue
            # describe() is the current name; popis() is kept for older detector packages.
            fn = getattr(inst, "describe", None) or getattr(inst, "popis", None)
            if callable(fn):
                return fn(message, lang) or None
    except Exception:
        return None
    return None


_ANOM_RE = re.compile(r"anomálie (?P<d>[↑↓]): \S+ = (?P<v>[\d.]+) \(průměr (?P<a>[\d.]+)")


def _agent_offline(p: dict, lang: str) -> str:
    h, when, reason = p.get("host"), p.get("since") or "?", p.get("reason") or "SIGTERM"
    if p.get("stopped"):
        if lang == "en":
            return (f"The agent on {h} was stopped ({reason}) and has not reported since {when} UTC. "
                    f"If this was not planned, check who stopped the sentinel-agent service.")
        return (f"Agent na {h} byl zastaven ({reason}) a od {when} UTC se nehlásí. "
                f"Pokud to nebyl plánovaný zásah, ověřte, kdo službu sentinel-agent zastavil.")
    if lang == "en":
        return (f"The agent on {h} has not reported since {when} UTC — the machine is off, "
                f"unreachable over the network, or the agent ended without saying goodbye.")
    return (f"Agent na {h} se od {when} UTC nehlásí — stroj je vypnutý, nedostupný po síti, "
            f"nebo agent skončil bez rozloučení.")


def _root_host(key):
    parts = (key or "").split("|")
    if len(parts) == 3 and parts[2] == "agent_security_root_monitor":
        return parts[1]
    return None


def _root_people(key) -> dict:
    host = _root_host(key)
    if not host:
        return {}
    try:
        from . import root_audit
        return root_audit.session_people(host)
    except Exception:
        return {}


def _root_who(part: str, people: dict, lang: str) -> str:
    """Who is behind the terminal of one root session (from the root audit)."""
    m = re.search(r"\[ACTIVE\] (\S+)", part)
    p = people.get(m.group(1)) if m else None
    if not p:
        return ""
    en = str(lang).lower().startswith("en")
    kind, label = p.get("kind"), p.get("label") or ""
    if kind == "key":
        return (" Key: %s." if en else " Klíč: %s.") % label
    if kind == "vpn":
        return (" VPN user: %s." if en else " Uživatel VPN: %s.") % label
    if kind == "unknown_key":
        return " Unknown key." if en else " Neznámý klíč."
    if kind == "password":
        return " Password login." if en else " Přihlášení heslem."
    return ""


def text(message: str, lang: str = "cs", code: str = None, params: dict = None, plugin: str = None,
         key: str = None) -> str:
    """Readable sentence in language `lang` (cs/en); an unknown message is returned unchanged.
    After IP addresses, appends what is known about them (DNS name, VPN user, type)."""
    result = _text(message, lang, code, params, plugin, key)
    if not str(lang).lower().startswith("en"):
        for frag, cs in _CS_FRAGMENTS:
            result = result.replace(frag, cs)
    try:
        from . import address_info
        return address_info.enrich(result, lang)
    except Exception:
        return result


def _text(message: str, lang: str = "cs", code: str = None, params: dict = None, plugin: str = None,
          key: str = None) -> str:
    lang = "en" if str(lang).lower().startswith("en") else "cs"
    # Older unusual-value records have no params — the metric is in the key
    # TELEMETRY_ANOMALY|<category>|<metric>, the values are in the message.
    if not params and str(key or "").startswith("TELEMETRY_ANOMALY|"):
        m = _ANOM_RE.search(message or "")
        parts = str(key).split("|", 2)
        if m and len(parts) == 3:
            code, params = "telemetry_anomaly", {"category": parts[1], "metric": parts[2],
                                                  "value": m["v"], "mean": m["a"], "direction": m["d"]}
    custom = _detector_description(plugin, message or "", lang)
    if custom:
        return custom
    if code == "telemetry_anomaly" and params and params.get("metric"):
        return _anomaly(params, lang)
    if code in ("prediction", "seccenter") and params and params.get("text_cs"):
        return params.get("text_en" if lang == "en" else "text_cs") or params["text_cs"]
    if code == "failed_units" and params and isinstance(params.get("units"), dict):
        return _units(params["units"], lang)
    if code == "file_changed" and params and params.get("files"):
        return _files(params["files"], lang)
    if code == "agent_offline" and params and params.get("host"):
        return _agent_offline(params, lang)
    msg = message or ""
    if "[ACTIVE]" in msg and (" | " in msg or _root_host(key)):
        people = _root_people(key)
        return " ".join(text(part.strip(), lang) + _root_who(part, people, lang) for part in msg.split(" | "))
    for pattern, cs, en in _CATALOG:
        m = re.search(pattern, msg)
        if not m:
            continue
        g = {k: (v or "") for k, v in m.groupdict().items()}
        g["k_cs"] = (", klíč %s" % g["k"]) if g.get("k") else ""
        g["k_en"] = (", key %s" % g["k"]) if g.get("k") else ""
        g["a_cs"] = (", cílový účet %s" % g["a"]) if g.get("a") else ""
        g["a_en"] = (", target account %s" % g["a"]) if g.get("a") else ""
        g["w_cs"] = _COUNTERS_CS.get(g.get("w", ""), g.get("w", ""))
        g["p_cs"] = "žádné" if g.get("p") == "none" else g.get("p", "")
        g["u1"] = re.split(r"[,\s]+", g["u"].strip())[0] if g.get("u") else ""
        g["l_cs"] = {"warning": "varovný", "critical": "kritický"}.get(g.get("l", ""), g.get("l", ""))
        g["f_cs"] = (g.get("f", "").replace("reallocated sectors", "přemapovaných sektorů")
                     .replace("pending sectors", "čekajících sektorů").replace("uncorrectable sectors", "neopravitelných sektorů")
                     .replace("media errors", "chyb média"))
        g["pl_x"] = re.sub(r"[\[\]']", "", g.get("pl", "")).replace("tcp:", "tcp/").replace("udp:", "udp/")
        _o = g.get("o", "").replace("tcp:", "tcp/").replace("udp:", "udp/")
        g["o_cs"] = (" Drží je: %s." % _o.replace("unknown process", "neznámý proces")
                     .replace("(user ", "(uživatel ").replace("packaged service", "služba z balíčku").replace("shortly after boot", "krátce po startu stroje")) if _o else ""
        g["o_en"] = (" Held by: %s." % _o) if _o else ""
        g["p_en"] = "none" if g.get("p") == "none" else g.get("p", "")
        g["vp_cs"] = (g.get("vp", "").replace("(process, user=", "(proces, uživatel ")
                      .replace(", from ", ", z ").replace(" tunnel", " tunel"))
        g["z_cs"] = (", " + g["z"]) if g.get("z") and "{z_cs}" in cs else g.get("z_cs", "")
        g["z_en"] = (", " + g["z"]) if g.get("z") and "{z_en}" in en else g.get("z_en", "")
        g["ai_cs"] = (g.get("ai", "").replace(" (started by ", " (spustil ").replace(" from ", " z ")
                      .replace("unknown", "neznámo"))
        try:
            out = (cs if lang == "cs" else en).format(**g)
        except (KeyError, IndexError):
            return msg
        if lang == "cs":
            # decimal comma for percent, degrees and volts ("85,5 %")
            out = re.sub(r"(\d)\.(\d+)(?=\s?(?:%|°C|V\b))", r"\1,\2", out)
        return out
    return msg


# ── Human-readable detector names ───────────────────────────────────────────
# Agent checks and Sentinel's own/public detectors. Detectors from other
# packages carry their name themselves (attribute display_name = {"cs": .., "en": ..}),
# so internal detector names do not have to be written here.
DETECTOR_NAMES = {
    "agent_offline": ("Agent se nehlásí", "Agent not reporting"),
    "agent_kernel_io_monitor": ("Čekání na disk (I/O)", "Disk I/O wait"),
    "agent_security_root_monitor": ("Přihlášení roota", "Root login"),
    "agent_security_suspicious_activity": ("Podezřelá aktivita", "Suspicious activity"),
    "agent_backup_repos": ("Záloha restic/borg/rsnapshot", "Backup of restic/borg/rsnapshot"),
    "agent_containers": ("Oprávnění kontejnerů", "Container privileges"),
    "agent_service_restarts": ("Opakované restarty služeb", "Repeated service restarts"),
    "agent_systemd_global_monitor": ("Selhané jednotky systemd", "Failed systemd units"),
    "agent_network_port_security": ("Nové síťové porty", "New network ports"),
    "agent_process_zombie_monitor": ("Zombie procesy", "Zombie processes"),
    "agent_security_vulnerability_scan": ("Bezpečnostní aktualizace", "Security updates"),
    "agent_memory_monitor": ("Paměť", "Memory"),
    "agent_security_auth_failures": ("Neúspěšná přihlášení", "Failed logins"),
    "agent_security_auth_ban": ("Zablokované zdroje útoku", "Blocked attack sources"),
    "agent_security_auth_ban_failed": ("Selhalo zablokování zdroje", "Source ban failed"),
    "agent_storage_capacity_monitor": ("Zaplnění disku", "Disk usage"),
    "agent_network_dns_monitor": ("DNS", "DNS"),
    "agent_kernel_oom_monitor": ("Nedostatek paměti (OOM)", "Out of memory (OOM)"),
    "agent_security_user_ssh_keys": ("SSH klíče uživatelů", "User SSH keys"),
    "agent_security_firewall_fail2ban": ("Fail2ban", "Fail2ban"),
    "agent_mounts_monitor": ("Připojené svazky", "Mounts"),
    "agent_system_time_sync": ("Synchronizace času", "Time sync"),
    "agent_security_reboot_required": ("Potřeba restartu", "Reboot needed"),
    "agent_security_priv_groups": ("Privilegované skupiny", "Privileged groups"),
    "agent_kernel_taint_monitor": ("Stav jádra (taint)", "Kernel taint"),
    "agent_ai_response": ("Reakce na AI nástroje", "AI tool response"),
    "agent_ai_session_monitor": ("AI sezení", "AI sessions"),
    "agent_services_monitor": ("Služby", "Services"),
    "agent_temperature_monitor": ("Teplota", "Temperature"),
    "agent_core_updater": ("Aktualizace agenta", "Agent updates"),
    "agent_ssd_wearout_monitor": ("Opotřebení a sektory disku", "Disk wear and sectors"),
    "agent_filesystem_readonly_monitor": ("Souborový systém jen pro čtení", "Read-only filesystem"),
    "agent_disk_health_monitor": ("Zdraví disku (SMART)", "Disk health (SMART)"),
    "agent_raid_monitor": ("RAID", "RAID"),
    "agent_backup_pbs": ("Zálohy PBS", "PBS backups"),
    "agent_ssl_cert_monitor": ("Certifikáty", "Certificates"),
    "agent_security_needrestart": ("Služby se starými knihovnami", "Services using old libraries"),
    "agent_security_unattended_upgrades": ("Automatické aktualizace", "Automatic updates"),
    "agent_security_kernel_cve": ("Zranitelnosti jádra", "Kernel vulnerabilities"),
    "agent_security_package_integrity": ("Integrita balíčků", "Package integrity"),
    "agent_security_outbound_monitor": ("Podezřelá odchozí spojení", "Suspicious outbound connections"),
    "agent_netfilter_monitor": ("Tabulka spojení firewallu", "Firewall connection table"),
    "agent_network_reachability": ("Dostupnost cílů", "Reachability"),
    "agent_network_http_monitor": ("Kontrola HTTP", "HTTP check"),
    "agent_network_ip_monitor": ("Změna IP adresy", "IP address change"),
    "agent_network_bandwidth_monitor": ("Datový tok", "Bandwidth"),
    "agent_fan_monitor": ("Ventilátory", "Fans"),
    "agent_ups_monitor": ("UPS", "UPS"),
    "agent_network_mdns_monitor": ("Konflikt jména v síti (mDNS)", "mDNS name conflict"),
    "agent_rpi_power_monitor": ("Napájení Raspberry Pi", "Raspberry Pi power"),
    "agent_user_load": ("Zátěž od uživatelů", "User load"),
    "agent_netconfig_firewall": ("Změna firewallu", "Firewall change"),
    "agent_netconfig_routes": ("Změna směrování", "Routing change"),
    "agent_netconfig_vpn": ("Vlastní VPN / tunel", "User VPN / tunnel"),
    "agent_netconfig_dns": ("Změna DNS", "DNS change"),
    "hw_trend": ("Předpověď hardwaru", "Hardware forecast"),
    "seccenter": ("Security Center", "Security Center"),
    "sensor_trend": ("Předpověď senzorů", "Sensor forecast"),
    "agent_cycle_monitor": ("Doba cyklu agenta", "Agent cycle time"),
    "system_detector": ("Chyby v systémovém logu", "System log errors"),
    "services_detector": ("Služby", "Services"),
    "telemetry_anomaly": ("Neobvyklá hodnota metriky", "Unusual metric value"),
    "service_monitor": ("Dostupnost služeb", "Service availability"),
    "sentinel_self_check": ("Kontrola Sentinelu", "Sentinel self-check"),
    "agent_self_integrity": ("Integrita agenta", "Agent integrity"),
    "agent_self_config": ("Konfigurace agenta", "Agent configuration"),
    "agent_self_unit": ("Jednotka agenta", "Agent unit"),
    "agent_self_restart": ("Restarty agenta", "Agent restarts"),
    "agent_reaction_pending": ("Reakce čeká na schválení", "Reaction waiting for approval"),
    "agent_response_approved": ("Schválená reakce agenta", "Approved agent reaction"),
    "agent_self_admin": ("Ochrana správce před blokací", "Administrator protected from bans"),
    "agent_clock": ("Hodiny stroje", "Machine clock"),
    "agent_upgrade": ("Aktualizace agenta", "Agent update"),
    "sentinel_alert_backup": ("Záloha dat Alertu", "Alert data backup"),
    "sentinel_alert_geoip_db": ("Databáze GeoLite2 v Alertu", "GeoLite2 databases in Alert"),
    "agent_event_loss": ("Ztracené události agenta", "Lost agent events"),
    "agent_check_breaker": ("Pozastavené kontroly agenta", "Paused agent checks"),
    "agent_audit_log": ("Záznam reakcí agenta", "Agent reaction record"),
    "agent_self_tamper": ("Zásah proti agentovi", "Tampering with the agent"),
    "agent_log_integrity": ("Integrita logů", "Log integrity"),
    "sentinel_api_watch": ("Dohled nad API", "API watch"),
    "port_security": ("Skenování portů", "Port scans"),
    "port_detector": ("Síťové porty", "Network ports"),
    "fail2ban_honeypot": ("Honeypot", "Honeypot"),
    "fail2ban": ("Fail2ban", "Fail2ban"),
    "audit_detector": ("Audit systému", "System audit"),
    "ha_detector": ("Home Assistant", "Home Assistant"),
    "temperature_detector": ("Teplota", "Temperature"),
    "capacity_detector": ("Kapacita", "Capacity"),
    "availability_detector": ("Dostupnost", "Availability"),
    "detector_security": ("Bezpečnostní log", "Security log"),
}


def detector_name(plugin: str, lang: str = "cs") -> str:
    """Human-readable detector name: detector display_name -> DETECTOR_NAMES -> readable ID."""
    p = str(plugin or "")
    i = 1 if str(lang).lower().startswith("en") else 0
    try:
        from . import plugin_manager
        for _, inst in plugin_manager.active_plugins:
            if getattr(inst, "name", None) == p and isinstance(getattr(inst, "display_name", None), dict):
                dn = inst.display_name
                return dn.get("en" if i else "cs") or dn.get("cs") or p
    except Exception:
        pass
    if p in DETECTOR_NAMES:
        return DETECTOR_NAMES[p][i]
    name = p
    for pref in ("agent_", "detector_"):
        if name.startswith(pref):
            name = name[len(pref):]
    name = name.replace("_", " ").strip()
    return (name[:1].upper() + name[1:]) if name else p
