"""Srozumitelne texty nalezu agenta v jazyce uzivatele (CS/EN).

Agent posila anglickou zpravu v pevnem formatu. Tady se z ni vytahnou hodnoty
a sestavi kratka veta: co se stalo · kde · co delat. Funguje i pro starsi
agenty (zadny novy protokol). Neznamou zpravu vrati beze zmeny.

Zmeny souboru posila agent i strukturovane (params.files) — z nich se veta
sklada primo, bez regexu.
"""
import re

# (regex nad anglickou zpravou, sablona cs, sablona en). Prvni shoda vyhrava.
_KATALOG = [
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
    # ── detektory logu a vlastni detektory Sentinelu ──
    # ── vystupy kontrol Nagios/Icinga (obecne tvary pluginu) ──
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
    # ── detektory logu Sentinelu ──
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
    (r"^Agent check cycle is slower than the limit \((?P<l>\d+) s\); slowest checks: (?P<k>[^.]+)\.(?: Last cycle (?P<c>\d+) s)?",
     "Cyklus kontrol agenta trvá déle než limit ({l} s, naposledy {c} s); nejpomalejší: {k}. Server ho mezi odesláními vidí offline.",
     "Agent check cycle is slower than the limit ({l} s, last {c} s); slowest: {k}. Between pushes the server sees it as offline."),
    (r"^Agent check cycle is back within the limit",
     "Cyklus kontrol agenta je zase v limitu.",
     "Agent check cycle is back within the limit."),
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
]

_POCITADLA_CS = {"Reallocated sectors": "Realokovaných sektorů", "Pending sectors": "Čekajících sektorů",
                 "Media integrity errors": "Chyb média", "Correctable memory (ecc) errors": "Opravitelných chyb paměti (ECC)"}


def _soubory(files, lang):
    cs = lang == "cs"
    casti = []
    for z in files or []:
        d = []
        if z.get("details", 1) is None:
            d.append("předchozí obsah neznámý" if cs else "previous content unknown")
        for k, (lcs, len_) in (("added", ("přidáno", "added")), ("removed", ("odebráno", "removed")),
                                ("changed", ("změněno", "changed"))):
            if z.get(k):
                d.append("%s: %s" % (lcs if cs else len_, ", ".join(str(x) for x in z[k][:5])))
        kdy = z.get("mtime")
        kdo = ", ".join(z.get("logged_in") or [])
        info = "; ".join(d) or ("obsah změněn" if cs else "content changed")
        if kdy:
            info += ("; změna %s" if cs else "; changed %s") % kdy
        if kdo:
            info += ("; přihlášen: %s" if cs else "; logged in: %s") % kdo
        casti.append("%s (%s)" % (z.get("path"), info))
    uvod = "Změna hlídaných souborů: " if cs else "Watched files changed: "
    konec = " Ověřte, že ji udělal správce." if cs else " Verify an administrator made it."
    return uvod + " | ".join(casti) + "." + konec


# ── Neobvykle hodnoty metrik (telemetry_anomaly) ────────────────────────────
_OBECNE_KATEGORIE = {"", "hardware", "cluster", "network", "system", "general"}


def metrika(kategorie: str, metric: str):
    """(stroj, (nazev_cs, nazev_en), jednotka) pro metriku telemetrie."""
    host = "" if str(kategorie or "").lower() in _OBECNE_KATEGORIE else str(kategorie)
    m = str(metric or "")
    for pref in ("temp:", "temp."):
        if m.startswith(pref):
            return host or m[len(pref):], ("teplota", "temperature"), "°C"
    if m == "temp_cpu":
        return host, ("teplota CPU", "CPU temperature"), "°C"
    if m.startswith("disk_used_pct:"):
        cesta = m.split(":", 1)[1]
        return host, ("zaplnění disku " + cesta, "disk usage " + cesta), "%"
    for pref, cs, en, j in (("smart_realloc:", "přemapované sektory", "reallocated sectors", ""),
                            ("smart_pending:", "čekající sektory", "pending sectors", ""),
                            ("smart_media_errors:", "chyby média", "media errors", ""),
                            ("smart_wear_used_pct:", "opotřebení SSD", "SSD wear", "%"),
                            ("edac_ce:", "opravené chyby paměti", "corrected memory errors", "")):
        if m.startswith(pref):
            co = m[len(pref):]
            return host, ("%s %s" % (cs, co), "%s %s" % (en, co)), j
    if m == "ai_sessions":
        return host, ("počet AI sezení", "number of AI sessions"), ""
    if m.startswith("rt_tickets_"):
        druh = {"new": ("nových", "new"), "open": ("otevřených", "open"), "total": ("všech", "all")}.get(m[11:], (m[11:], m[11:]))
        return host, ("počet %s tiketů RT" % druh[0], "number of %s RT tickets" % druh[1]), ""
    nizke = m.lower()
    jednotka = ("°C" if nizke.startswith("teplota") or "temp" in nizke or "ambient" in nizke
                else "%" if nizke.startswith("vlhkost") else "")
    return host, (m, m), jednotka


def _cislo(v):
    try:
        v = float(v)
    except (TypeError, ValueError):
        return str(v)
    return str(int(round(v))) if abs(v - round(v)) < 0.05 or abs(v) >= 100 else ("%.1f" % v)


def _anomalie(p, lang):
    host, nazev, jednotka = metrika(p.get("category"), p.get("metric"))
    en = lang == "en"
    jm = nazev[1 if en else 0]
    jm = jm[:1].upper() + jm[1:]
    u = (" " + jednotka) if jednotka else ""
    v, a = _cislo(p.get("value")), _cislo(p.get("mean"))
    if not en:
        v, a = v.replace(".", ","), a.replace(".", ",")
    v, a = v + u, a + u
    nahoru = p.get("direction") != "↓"
    kde = ((" on " if en else " na ") + host) if host else ""
    if en:
        return ("%s%s is %s, usually around %s — much %s than normal. This is an unusual pattern, "
                "not a limit being exceeded." % (jm, kde, v, a, "higher" if nahoru else "lower"))
    return ("%s%s je %s, obvykle kolem %s — výrazně %s než běžně. Jde o neobvyklý průběh, "
            "ne o překročení limitu." % (jm, kde, v, a, "víc" if nahoru else "méně"))


_UROVNE_JEDNOTEK = (("critical", "kritické", "critical"), ("high", "vysoké", "high"),
                    ("medium", "střední", "medium"), ("low", "nízké", "low"))


def _jednotky(units, lang):
    """Selhane jednotky systemd po zavaznosti (agent 2026.12.031+)."""
    en = lang == "en"
    casti, prvni = [], None
    for k, cs, enl in _UROVNE_JEDNOTEK:
        if units.get(k):
            prvni = prvni or units[k][0]
            casti.append("%s: %s" % (enl if en else cs, ", ".join(units[k])))
    if en:
        return "Failed systemd units — %s. Find the cause: systemctl status %s" % ("; ".join(casti), prvni)
    return "Selhané jednotky systemd — %s. Příčinu ukáže: systemctl status %s" % ("; ".join(casti), prvni)


def _popis_detektoru(plugin, message, lang):
    """Detektor z jineho baliku muze dodat vlastni texty: metoda popis(zprava, lang)."""
    if not plugin:
        return None
    try:
        from . import plugin_manager
        for _, inst in plugin_manager.active_plugins:
            if getattr(inst, "name", None) == plugin and callable(getattr(inst, "popis", None)):
                return inst.popis(message, lang) or None
    except Exception:
        return None
    return None


_ANOM_RE = re.compile(r"anomálie (?P<d>[↑↓]): \S+ = (?P<v>[\d.]+) \(průměr (?P<a>[\d.]+)")


def _agent_offline(p: dict, lang: str) -> str:
    h, kdy, duvod = p.get("host"), p.get("since") or "?", p.get("reason") or "SIGTERM"
    if p.get("stopped"):
        if lang == "en":
            return (f"The agent on {h} was stopped ({duvod}) and has not reported since {kdy} UTC. "
                    f"If this was not planned, check who stopped the sentinel-agent service.")
        return (f"Agent na {h} byl zastaven ({duvod}) a od {kdy} UTC se nehlásí. "
                f"Pokud to nebyl plánovaný zásah, ověřte, kdo službu sentinel-agent zastavil.")
    if lang == "en":
        return (f"The agent on {h} has not reported since {kdy} UTC — the machine is off, "
                f"unreachable over the network, or the agent ended without saying goodbye.")
    return (f"Agent na {h} se od {kdy} UTC nehlásí — stroj je vypnutý, nedostupný po síti, "
            f"nebo agent skončil bez rozloučení.")


def text(message: str, lang: str = "cs", code: str = None, params: dict = None, plugin: str = None,
         key: str = None) -> str:
    """Srozumitelna veta v jazyce `lang` (cs/en); neznama zprava beze zmeny.
    Za IP adresy doplni, co je o nich zname (jmeno z DNS, uzivatel VPN, typ)."""
    vysledek = _text(message, lang, code, params, plugin, key)
    try:
        from . import adresy
        return adresy.obohat(vysledek, lang)
    except Exception:
        return vysledek


def _text(message: str, lang: str = "cs", code: str = None, params: dict = None, plugin: str = None,
          key: str = None) -> str:
    lang = "en" if str(lang).lower().startswith("en") else "cs"
    # Starsi zaznamy neobvyklych hodnot nemaji params — metrika je v klici
    # TELEMETRY_ANOMALY|<kategorie>|<metrika>, hodnoty ve zprave.
    if not params and str(key or "").startswith("TELEMETRY_ANOMALY|"):
        m = _ANOM_RE.search(message or "")
        casti = str(key).split("|", 2)
        if m and len(casti) == 3:
            code, params = "telemetry_anomaly", {"category": casti[1], "metric": casti[2],
                                                  "value": m["v"], "mean": m["a"], "direction": m["d"]}
    vlastni = _popis_detektoru(plugin, message or "", lang)
    if vlastni:
        return vlastni
    if code == "telemetry_anomaly" and params and params.get("metric"):
        return _anomalie(params, lang)
    if code == "prediction" and params and params.get("text_cs"):
        return params.get("text_en" if lang == "en" else "text_cs") or params["text_cs"]
    if code == "failed_units" and params and isinstance(params.get("units"), dict):
        return _jednotky(params["units"], lang)
    if code == "file_changed" and params and params.get("files"):
        return _soubory(params["files"], lang)
    if code == "agent_offline" and params and params.get("host"):
        return _agent_offline(params, lang)
    msg = message or ""
    if " | 🟢 [ACTIVE]" in msg:
        return " ".join(text(cast.strip(), lang) for cast in msg.split(" | "))
    for vzor, cs, en in _KATALOG:
        m = re.search(vzor, msg)
        if not m:
            continue
        g = {k: (v or "") for k, v in m.groupdict().items()}
        g["k_cs"] = (", klíč %s" % g["k"]) if g.get("k") else ""
        g["k_en"] = (", key %s" % g["k"]) if g.get("k") else ""
        g["a_cs"] = (", cílový účet %s" % g["a"]) if g.get("a") else ""
        g["a_en"] = (", target account %s" % g["a"]) if g.get("a") else ""
        g["w_cs"] = _POCITADLA_CS.get(g.get("w", ""), g.get("w", ""))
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
        g["z_cs"] = (", " + g["z"]) if g.get("z") and "{z_cs}" in cs else g.get("z_cs", "")
        g["z_en"] = (", " + g["z"]) if g.get("z") and "{z_en}" in en else g.get("z_en", "")
        g["ai_cs"] = (g.get("ai", "").replace(" (started by ", " (spustil ").replace(" from ", " z ")
                      .replace("unknown", "neznámo"))
        try:
            out = (cs if lang == "cs" else en).format(**g)
        except (KeyError, IndexError):
            return msg
        if lang == "cs":
            # desetinna carka u procent, stupnu a voltu ("85,5 %")
            out = re.sub(r"(\d)\.(\d+)(?=\s?(?:%|°C|V\b))", r"\1,\2", out)
        return out
    return msg


# ── Lidske nazvy detektoru ──────────────────────────────────────────────────
# Kontroly agenta a vlastni/verejne detektory Sentinelu. Detektory z jinych
# baliku si nazev nesou samy (atribut display_name = {"cs": .., "en": ..}),
# aby se nazvy vnitrnich detektoru nemusely psat sem.
NAZVY = {
    "agent_offline": ("Agent se nehlásí", "Agent not reporting"),
    "agent_kernel_io_monitor": ("Čekání na disk (I/O)", "Disk I/O wait"),
    "agent_security_root_monitor": ("Přihlášení roota", "Root login"),
    "agent_security_suspicious_activity": ("Podezřelá aktivita", "Suspicious activity"),
    "agent_systemd_global_monitor": ("Selhané jednotky systemd", "Failed systemd units"),
    "agent_network_port_security": ("Nové síťové porty", "New network ports"),
    "agent_process_zombie_monitor": ("Zombie procesy", "Zombie processes"),
    "agent_security_vulnerability_scan": ("Bezpečnostní aktualizace", "Security updates"),
    "agent_memory_monitor": ("Paměť", "Memory"),
    "agent_security_auth_failures": ("Neúspěšná přihlášení", "Failed logins"),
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
    "sensor_trend": ("Předpověď senzorů", "Sensor forecast"),
    "agent_cycle_monitor": ("Doba cyklu agenta", "Agent cycle time"),
    "system_detector": ("Chyby v systémovém logu", "System log errors"),
    "services_detector": ("Služby", "Services"),
    "telemetry_anomaly": ("Neobvyklá hodnota metriky", "Unusual metric value"),
    "service_monitor": ("Dostupnost služeb", "Service availability"),
    "sentinel_self_check": ("Kontrola Sentinelu", "Sentinel self-check"),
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


def nazev(plugin: str, lang: str = "cs") -> str:
    """Lidsky nazev detektoru: display_name detektoru -> NAZVY -> citelne ID."""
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
    if p in NAZVY:
        return NAZVY[p][i]
    jm = p
    for pref in ("agent_", "detector_"):
        if jm.startswith(pref):
            jm = jm[len(pref):]
    jm = jm.replace("_", " ").strip()
    return (jm[:1].upper() + jm[1:]) if jm else p
