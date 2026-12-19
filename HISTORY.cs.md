# Historie změn

## v2026.12.151

- **Oprava, oznámení „Automaticky vyřešeno“:** hlášení `ok` o nálezu, který není otevřený, se už nepočítá jako vyřešení. Alert takové hlášení posílá každou minutu (stav databází GeoLite2), takže souhrn v telefonu měl každých deset minut deset stejných řádků. Do souhrnu se teď dostanou jen nálezy, které byly opravdu otevřené.
- **Seznam strojů:** tlačítko **Schválit vybrané** schválí několik strojů čekajících na schválení najednou. Schválí se jen ty čekající, po potvrzení s výpisem jejich názvů; jen superadmin, každé schválení se zapisuje jako dosud.
- **Text nálezu:** nález Alertu o záloze, kterou nejde obnovit, se zobrazuje česky i anglicky.
- **Testy:** hlídá se, že sudo pravidlo z balíčku pro uživatele `sentinel` povolí přesně `systemctl restart sentinel` a nic jiného.

## v2026.12.150

- **Stav pro dashboardy:** `GET /api/v1/status` vrací jen čísla (otevřené nálezy podle závažnosti, stroje online a offline, verze, čas) pro libovolný API klíč s rozsahem `read` nebo přihlášení. Bez jmen strojů a textů nálezů, takže uniklý klíč prozradí, kolik je problémů, ne jak infrastruktura vypadá; respektuje strojový rozsah klíče.
- **Ověření zálohy:** jednou týdně (`selfcheck.backup_verify_days`, výchozí 7) se nejnovější záloha zkontroluje tak, jak by ji četla obnova: kontrolní součet každého souboru a `integrity_check` SQLite, na kopii v dočasném adresáři; živá data se nedotknou. Záloha, která neprojde, otevře nález `backup_unverified` se závažností vysoká a nález zůstane otevřený do dalšího úspěšného týdenního ověření. Zálohy nad 2 GB se přeskočí; chybějící záloha je dál věcí `backup_old`.
- **Text nálezu:** hlášení o aktualizaci agenta (stará a nová verze, jak dopadl první cyklus) se zobrazuje česky i anglicky.
- **UI:** centrum událostí má rozbalovací seznam *Změny za 24 h* (z `/api/digest/changes`: otevřené a zavřené nálezy, nové a ztichlé stroje) a okno zranitelností tlačítko **SBOM** (všechny stroje a v detailu jeden stroj). Ověřeno v prohlížeči, česky i anglicky.
- **Text nálezu:** nález Alertu o chybějících nebo starých databázích GeoLite2 se zobrazuje česky i anglicky.
- **Export SBOM:** `GET /api/sbom/cyclonedx` (správci) vrací inventáře balíčků a nalezené zranitelnosti jako CycloneDX 1.5 JSON, pro všechny stroje, které smíte vidět, nebo pro jeden (`?host=`). Stroje jsou komponenty `device` závislé na svých balíčcích (package URL), zranitelnosti ukazují na zasažené balíčky. Ověřeno proti oficiálnímu schématu CycloneDX 1.5.
- **Co se změnilo:** `GET /api/digest/changes?hours=24` vypíše otevřené a zavřené nálezy (s důvodem, poznámkou a autorem) a stroje, které přibyly nebo umlkly, jako holá data bez AI, omezená rozsahem strojů volajícího. Balíčky a porty v něm nejsou (Sentinel jejich historii neukládá).
- **Hromadné zavření nálezů:** tlačítko **Zavřít** v liště výběru v okně nálezů zavře vybrané nálezy jako vyřešené s povinnou poznámkou (`/api/issues/bulk_resolve`, admin, nejvýše 200). U každého nálezu zůstane, kdo ho zavřel a proč; centrum událostí ukazuje poznámku vedle jména.
- Text nálezu agentní kontroly `agent_containers`, česky i anglicky.
- Text nálezu agentní kontroly `agent_backup_repos`, česky i anglicky.
- Text nálezu agentní kontroly `agent_service_restarts`, česky i anglicky.
- **Centrum událostí:** u zavřeného nálezu je vedle důvodu vidět, kdo ho zavřel (`resolved_by` je v `/api/issues/history`).
- Text nálezu agentní kontroly `agent_self_admin` (ochrana správce před blokací), česky i anglicky.
- **Špatné hodiny agenta:** odmítnutí kvůli příliš vzdálenému času nově nese čas Sentinelu (`reason: skew`, `server_time`), takže agent může opravit podpis; nález má český i anglický text.
- **Týdenní údržba databáze:** po `VACUUM` se obnoví statistiky plánovače dotazů (`PRAGMA optimize`).
- **Samokontrola `restart_loop`:** restart, který způsobí nasazení (verze se liší od předchozího startu), se už nepočítá, takže den nasazování nevypadá jako smyčka restartů. Počítají se jen restarty téže verze; starty zapsané staršími verzemi se počítají dál.

## v2026.12.149

- **Hlášení při startu o statických souborech:** služba (neprivilegovaný uživatel) už nehlásí `Static assets: 0 minified (Permission denied)`; soubory, které vyrobil instalační skript, se poznají jako aktuální. Instalační skript je přestaví s `--force`, takže návrat na starší verzi nenechá balíčky souborů z novější.
- **Oznámení nálezů samokontroly:** nález předá své závažnost oznámení, takže uživatel, který chce jen vysokou závažnost, se dozví o strojích čekajících na schválení (dřív se závažnost nastavila až po rozhodnutí o oznámení).
- **Self-check `agents_unsigned`:** nález vypíše stroje, jejichž poslední hlášení nebylo podepsané (token putuje nešifrovaně). Alert a hardwarová čidla se vynechávají; při vypnutém podepisování se nic nezobrazí.
- **Limit příjmu na agenta:** 30 požadavků/min na ověřeného agenta (`security.rate_limit_ingest_host`) a ochrana proti záplavě 600/min na zdrojovou adresu (`security.rate_limit_ingest`, dřív 120/min). Mnoho agentů za jedním NATem nebo přeposílačem už není odmítnuto společně.
- **Self-check `process_cpu`:** nález, když proces Sentinelu mezi dvěma kontrolami drží víc než `selfcheck.cpu_warn_pct` (výchozí 150 %) jednoho jádra. Vlastní metriky zátěže agentů (`agent_cpu_pct`, `agent_rss_mb`, `agent_threads`) se nevyhodnocují jako anomálie.
- **Nárazová dávka událostí nespustí stovky vláken:** oznámení, automatická náprava, synchronizace issue a analýza alertů Aegis běží v malých omezených fondech (`sentinel/background.py`: 4, 2, 2 a 3 vlákna, fronta 200, úloha, která se nevejde, se odmítne a zaloguje). Dřív každá událost spustila vlastní vlákno.
- **Jednotka systemd (balíček):** `Nice=5`, `CPUWeight=50`, `IOWeight=50`, `MemoryHigh=60 %`, `MemoryMax=75 %`, `TasksMax=1024`.

## v2026.12.148

- **Oprava 147 na strojích s HTTPS:** webový server běží jako uživatel `sentinel` a nemohl číst TLS klíč (`root:root 0640`), takže nenastartoval. Instalační skript teď klíči (v `/etc/sentinel/tls` i ten z `https.key_file`) nastaví skupinu `sentinel` a čtení pro skupinu.

## v2026.12.147

- **Běží pod neprivilegovaným uživatelem.** Balíček při instalaci i upgradu vytvoří uživatele `sentinel`, předá mu, co služba zapisuje, soubory agenta v `/var/lib/sentinel` nechá rootovi, config zpřístupní skupině a přidá sudo pravidlo pro restart sebe sama, pokud žádné není. Když se uživatel nevytvoří, služba zůstane na rootovi a instalace to řekne. Opraveno také: čerstvá instalace nevytvářela `/var/log/sentinel/logs`, takže služba v sandboxu verze 145 padala ve smyčce.

## v2026.12.146

- **Nový stroj se může zaregistrovat, i když jeho agent podepisuje požadavky** (`sign_requests: auto` nebo `only`). Podpis se ověřoval jen proti tokenům už známých strojů, takže nový stroj se sdíleným registračním tokenem dostal `401 signature bad` a nikdy se neobjevil. Stroj bez vlastního tokenu teď smí podepsat sdíleným tokenem; při prvním hlášení dostane vlastní a od té chvíle se sdílený odmítá. Neznámý stroj se špatným podpisem se dál odmítá.
- **Stroj, který se zaregistruje sám, čeká na schválení.** Se sdíleným registračním tokenem nový stroj dostane vlastní token, ale jeho hlášení se nepřijímají, dokud ho superadmin neschválí v seznamu strojů; nález (`agent_pending`) ukazuje, kdo čeká. Ručně registrované stroje a všechny dosavadní jsou schválené.

## v2026.12.145

- **Silnější systemd jednotka** (`systemd-analyze security` 8.0 → 4.0 na Raspberry Pi 5): systémové a domovské adresáře jen pro čtení kromě vlastních (`/etc/sentinel`, `/var/lib/sentinel`, `/var/log/sentinel`, `data`, statické soubory), soukromé `/tmp`, jen síťové a netlink sockety, žádné namespaces, sada syscallů `@system-service` a bez `CAP_SYS_ADMIN` / `CAP_SYS_PTRACE` a dalších nepoužívaných schopností. `NoNewPrivileges` zůstává vypnuté (jednotka může běžet jako neprivilegovaný uživatel, který volá `sudo` a `ping`).

## v2026.12.144

- **Jednotné přihlášení do Sentinel Alertu:** s `sso.enabled`, `alert_url` a tajemstvím sdíleným s Alertem je v uživatelské nabídce *Otevřít Alert*. Sentinel podepíše krátkodobý jednorázový lístek (uživatel, role, platnost, jedinečné id; HMAC-SHA256) a přesměruje prohlížeč do Alertu, který založí vlastní relaci bez dalšího přihlášení. `admin` a `superadmin` jsou v Alertu admin, ostatní viewer. Mezi servery není potřeba žádné volání; tajemství kratší než 32 znaků funkci nechá vypnutou. Vydání lístku se zapíše do auditu.

## v2026.12.143

- **Úklid kódu beze změny chování:** pryč funkce, které nic nevolá (starý vláknový worker nahrazený asynchronními, pomocné funkce pro parsování odpovědí modelu, zapisovač root auditu, pomocná funkce Mann-Kendall), asi 60 řádků HTML tlačítek, která se v kartě nálezu sestavila a zahodila, 85 nepoužitých importů, nepoužité proměnné a názvy v `global`. Lint v CI je teď blokující a pravidla ruff (`pyproject.toml`) už nepřehlížejí nepoužité importy.
- **Čtyři největší soubory rozdělené podle témat, beze změny chování:** `routes/issues.py` (3 600 řádků) na moduly `issues_*`, `routes/system.py` (3 500) na `system_*`, `state_issues.py` (3 200) na `state_issues_*` a `chat_service.py` (2 800) na mixiny `chat_*`. Každá cesta (416) i každé jméno na úrovni modulu zůstává na svém místě; vstupní moduly je znovu exportují.
- **Repozitář:** pryč interaktivní instalátory `install.sh` a `sentinel_init.py`, `setup.py` a `check.sh` (instalace z balíčku, nebo ze zdrojů s virtuálním prostředím podle INSTALL.md); odstraněn `allowed_commands_home.json` (nepoužitý export s poznámkami o jedné instalaci); README, INSTALL a CONTRIBUTING odpovídají kódu (Python 3.10+, skutečná mapa modulů, aktuální související moduly).

## v2026.12.142

- **Restart agenta už není neviditelný.** Agent 2026.12.064 řekne, jak byl zastaven; nález *Restarty agenta* to teď uvádí: *ručně zastaven a znovu spuštěn* (varování, s tím, kdo byl v tu chvíli přihlášen) nebo *restartován aktualizací balíčku* (verze stará na novou, informativní). Vypnutí systému zůstává tiché. Přidané české a anglické texty.

## v2026.12.141

- **Oprávnění a rozsah strojů** (výchozí vypnuto, `user_scope`): 12 oprávnění a rozsah strojů a clusterů u každého uživatele, nastavuje superadmin v okně uživatelů. Uživatel s rozsahem vidí všude jen své stroje: nálezy, agenty, zranitelnosti, Security Center, root audit, přehled, živé události a notifikace; co se podle strojů rozdělit nedá, je zavřené. Noví uživatelé začínají s minimem, stávající si chování ponechají. `incidents.act` dovolí viewerovi potvrzovat, komentovat a štítkovat. I API klíč může mít rozsah strojů. Každá cesta je zařazená (jinak selže test) a crawl všech GET cest dokazuje, že nic z cizího stroje neuniká.
- **Samokontrola zdraví Sentinelu:** 14 hodinových kontrol (disk, velikost databáze, WAL, integrita, zálohy, řetěz auditu, data zranitelností, webhooky, AI brána, certifikát, paměť, vlákna, smyčka restartů, zaseknutá fronta), každá s textem v obou jazycích a s návodem.
- **Oprava zabezpečení:** `join_private` pustil kohokoli přihlášeného do místností `auth` a `root` podle jména a přijímat ROOT události; už ne. Živé události, které šly každému spojení, jdou nově jen těm, kdo je smějí vidět.

## v2026.12.140

- **Zranitelnosti:** filtr podle stavu opravy (lze opravit / zatím bez opravy / vše, s počty) v seznamu strojů, podle CVE, v pohledu stroje i v Security Center; klikací dlaždice přehledu; jeden nález na řádek s popisem CVE a `nainstalováno → opraveno`; pruh závažnosti u stroje; seskupení podle balíčku. Pohled stroje je teď společný pro obě okna.

## v2026.12.139

- **Stránka CVE:** každé CVE (seznamy zranitelností, okno stroje, nový pohled **Podle CVE**) otevře stránku se závažností, EPSS, KEV, popisem (stahuje se na vyžádání z OSV a cachuje; `vulnerabilities.fetch_details`), opravenými verzemi podle distribuce, postiženými stroji a tlačítky na cve.org a NVD.
- **Okno Zranitelnosti:** záložky Stroje / Podle CVE, hledání, řazení, filtry závažnosti s počty, CSV, načítání dalších řádků, součty, přilepené hlavičky. **Security Center:** celý řádek otevře stroj, filtry přežijí zavření okna.

## v2026.12.138

- **Osobní údaje (GDPR)** v okně Zálohy a retence: export všeho, co se drží o uživateli Sentinelu (tajemství zamaskovaná), a výmaz uživatele (osobní záznamy smazány, jméno jinde nahrazeno jedním pseudonymem; tabulky se hledají ve schématu). Audit log se záměrně nemění. Odmítne účet z configu, vás samotné a posledního superadmina.
- **Retenci** telemetrie, nálezů a historie nálezů jde měnit z okna (superadmin, s potvrzením, zapíše se do configu).

## v2026.12.137

- Okno **Zálohy a retence** (superadmin): vytvoření, ověření (kontrolní součty + integrita databází), stažení a smazání záloh všech databází Sentinelu; volitelné plánované zálohy (`backup:`), config je ve výchozím stavu vynechán. Obnova je krok offline: `python -m sentinel --restore-backup FILE`. Okno ukazuje i to, jak dlouho se jednotlivá data drží.

## v2026.12.136

- **Audit** (superadmin, menu Bezpečnost): log změn nastavení a uživatelů, akcí nad nálezy, přihlášení a relací a čtení citlivých dat, kde každý záznam nese otisk předchozího; **Ověřit integritu** najde upravený, vložený nebo smazaný záznam a hodinový kontrolní bod v logu aplikace zachytí záznamy useknuté z konce. Hledání, filtr, stránkování, bezpečné CSV.
- **Relace:** odhlásit osobu všude, odhlásit všechny ostatní; obojí se zapíše do auditu.

## v2026.12.135

- **Stroje bez agenta** v Security Center (`agentless_scan`, vypnuto, dokud se nenastaví): obyčejné TCP spojení na běžné porty, bez přihlášení; online či offline, otevřené porty a rizikové označené. Jen adresy v `allowed_ranges`, nikdy stroj, který má agenta.

## v2026.12.134

- **Menu:** skupina *Bezpečnost* (dřív *Bezpečnost a audit*) teď obsahuje Security Center, Zranitelnosti, Aegis, Reakce čekající na schválení, Audit a forenzní analýzu a AI uživatele; Infrastruktura si nechává zbytek.
- **Security Center, seznam:** hledání, řazení podle sloupce, filtry (úroveň, systém, cluster, slabé místo), seskupení podle clusteru, CSV a tisknutelný report, výběr s hromadnými akcemi (přijmout riziko s povinnou poznámkou a časovým limitem, ignorovat nález, kopírovat seznam).
- **Security Center, jeden stroj:** okno na každý stroj s přehledem (postoj, každé slabé místo s vysvětlením a příkazy, které ho opraví), zranitelnostmi (hledání, filtry, řazení, CSV), balíčky (hledání), nálezy a časovou osou postoje a AI analýzou s prioritizovaným plánem. Karta nálezu Security Center má tlačítko, které stroj otevře.
- Přijatá rizika se zapisují do auditu a lze je vrátit.
- Karta neúspěšných přihlášení jmenuje zdroje zablokované ve fail2ban.

## v2026.12.133

- Karta nálezu neúspěšných přihlášení ukazuje **Zablokováno ve fail2ban** s adresami, které agent zabanoval (jsou jmenované v jeho nálezu o banu), takže zablokovaný zdroj je vidět tam, kde se hlásí neúspěšná přihlášení.

## v2026.12.132

- **Nálezy a notifikace Security Center** (každou hodinu): jeden nález na stroj a slabé místo; kritické (další UID 0, prázdné heslo) jdou hned do Bezpečnosti, ostatní do nové kategorie *Security Center* (výchozí denní souhrn). Nález se sám zavře, když slabé místo zmizí. `security_center.exclude_hosts` vynechá stroje. Zranitelnost bez opravy nález není.

## v2026.12.131

- **Security Center** (administrátoři): postoj každého stroje s agentem (konec podpory systému, firewall, fail2ban, efektivní nastavení SSH, účty bez hesla, čekající restart) spojený s výsledky zranitelností do jedné tabulky s úrovní rizika, dlaždicemi a filtry podle slabého místa. Menu **Infrastruktura → Security Center**, API `/api/security_center`. Nezakládají se z něj žádné nálezy.

## v2026.12.130

- **Oprava: přihlášení přes LDAP nefungovalo s `ldap.use_ssl: true`.** K adrese se přidávala předpona `ldap://`, která vypíná TLS, takže Sentinel mluvil nešifrovaně na šifrovaný port a každé přihlášení selhalo. Předpona se teď řídí `use_ssl` (výslovně zadané `ldap://` nebo `ldaps://` v configu zůstává).

## v2026.12.129

- **Zranitelnosti:** v seznamu je každý stroj s agentem, i ten, který neposlal seznam balíčků (a říká to). Závažnost se při chybějícím hodnocení distribuce bere ze skóre CVSS 3.x (asi polovina záznamů, které ukazovaly „neznámá“); zbytek se zobrazí jako „bez hodnocení“. Data se jednou stáhnou znovu, aby se nové hodnocení uplatnilo.

## v2026.12.128

- Karta nálezu Aegis ukazuje blokaci zdroje na routeru i tehdy, když blokace vznikla kvůli jiné signatuře (třeba blacklistu), takže zablokovaný útočník je vidět u každého nálezu z jeho adresy.
- Autonomní aktualizace nechávají na pokoji stroj, který se zapíná jen občas: stroj s offline agentem se nezkouší, aktualizace, která selže, protože se na stroj nedá dostat, se jen zapíše do logu, neúspěšný pokus čeká `failure_cooldown_hours` (12) a skutečná chyba se ohlásí jednou čitelnou větou místo surové chyby ssh.

## v2026.12.127

- Nález *Zablokované zdroje útoku* z banů agentů zavře **jen člověk**: ne OK od agenta, ne hodiny zastaralých nálezů, ne automatické ověření. Texty a zobrazovaný název česky i anglicky.

## v2026.12.126

- Okno Zranitelnosti: značka závažnosti v detailu stroje už neukazuje nadbytečnou „1“.

## v2026.12.125

- **Zranitelnosti** (administrátoři): seznam balíčků z agentů se porovnává s offline upozorněními OSV, seznamem CISA KEV a skóre EPSS, které si Sentinel jednou denně sám stahuje do samostatného databázového souboru. Okno **Infrastruktura → Zranitelnosti** a API `/api/vulns/*`. Debian, Ubuntu, Rocky Linux a Red Hat Enterprise Linux; hodnotí se jen běžící jádro; na zranitelnost se nezakládá nález. Porovnání verzí balíčků (pravidla rpm a dpkg) v čistém Pythonu.

## v2026.12.124

- **Oprava:** `--check-config` přijímá `web.password_hash` (samotný bcrypt hash je heslo); dřív hlásil výchozí heslo a shodil kontrolu nasazení.

## v2026.12.123

- **Známý externí přístup** (`root_known_external` v config.yaml: vzor vlastníka klíče a zdrojová adresa nebo síť). Root relace, která odpovídá oběma, se zapíše do root auditu a jednou se oznámí, a neotevře nález, dokud je každá otevřená relace na stroji takový přístup. Jiná relace na stroji, nebo stejný klíč z jiné adresy, nález drží jako dřív.

## v2026.12.122

- Názvy a české i anglické texty nálezů ze zpevnění agenta (agent 2026.12.053): zásahy proti agentovi, integrita logů, záznam reakcí, pozastavené kontroly.

## v2026.12.121

- Položka Aegis v nabídce nástrojů se ukáže jen tam, kde se sonda hlásí, stejně jako ikona v záhlaví (dřív nabídka otevřela prázdné okno i na instancích bez Aegis).

## v2026.12.120

- **Reakce čekající na schválení:** agent nastavený na `response.approval.mode: require` posílá plánovanou reakci jako návrh. Okno *Infrastruktura → Reakce čekající na schválení* je vypisuje (stroj, spouštěč, kroky; vše od agenta se zobrazuje jako text) a správce je schválí nebo zamítne; nález na stroji říká, že něco čeká. Schválení jen pojmenuje návrh, plán spustí agent, který ho drží. API: `GET /api/agent_proposals`, `POST /api/agent_proposals/<host>/<id>/<approve|reject>`. Nerozhodnuté návrhy po 48 hodinách vyprší.
- **Limity na API klíč:** požadavků za minutu podle klíče a scope (read 600, read:root 60, write 300, admin 300; `security.api_key_rate_limits` je mění, 0 = bez limitu). Klíč nad limitem dostane 429 s `Retry-After`; ostatní klíče a uživatelé nejsou dotčeni.

## v2026.12.119

- **Podepsané požadavky agentů** se ověřují (`agent_protocol.signature`: `off`, `verify` (výchozí: kontroluje se, je-li podpis přítomný, požadavek bez něj se přijme) nebo `require`). Podepsaný požadavek bearer token nepotřebuje, změněný, starý nebo zopakovaný se odmítne (nonce se pamatuje deset minut, paměť je omezená) a požadavek, který podpis nese, ho musí mít správný, i když nese i platný token.
- **Rotace tokenů** (`agent_protocol.token_rotate_days`, 0 = vypnuto, výchozí): po zadaném počtu dní dostane agent, který schopnost hlásí, nový token; předchozí platí hodinu a agent, který s ním ještě hlásí, dostane prostě znovu ten aktuální. Agenti na sdíleném registračním tokenu se nerotují.
- **Nouzové pozastavení** (`agent_protocol.pause_reactions: true`): každý agent, který tomu rozumí, přestane jednat a jen hlásí své plány; stačí znovu načíst konfiguraci.
- Agenti s každým hlášením oznamují své schopnosti; server použije funkci jen u agenta, který ji oznámil v posledním hlášení.

## v2026.12.118

- Nálezy kontrol, kterými agent hlídá sám sebe (změněné soubory balíčku, změna konfigurace, oslabená jednotka, nečisté ukončení), mají názvy a české i anglické texty.

## v2026.12.117

Zabezpečení instalace: žádné výchozí heslo, adresa podle rozhraní, samokontrola.

- Čerstvá instalace už nepřijme `admin/admin`. Když není heslo webu nastavené nebo je zástupné (`admin`, `CHANGE_ME`, `password` …), vygeneruje se náhodné heslo a jednou se zapíše do `/var/lib/sentinel/initial_admin_password` (jen root); do logu jde jen název souboru. Účet viewer se zástupným heslem neexistuje. **Poznámka k aktualizaci:** instance, jejíž `viewer_password` je pořád `viewer`, tento účet ztratí.
- Bez `config.yaml` naslouchá web jen na `127.0.0.1`. `web.host` (a v Alertu `[server] host`, `[honeypot] host`) přijme adresu, jméno stroje nebo název síťového rozhraní (`eth1`); jméno, které nejde přeložit, spadne na loopback.
- Nové nálezy `SENTINEL|insecure_install|…` (kontrola při startu a každou hodinu): používá se počáteční heslo, holé HTTP na síťové adrese, čitelné heslo, konfigurace nebo soubory s tajemstvím čitelné ostatním, otevřený datový adresář, LDAP bez TLS. Každý říká, jak ho opravit.
- Balíček: `sentinel-tls` vytvoří samopodepsaný certifikát a vypíše řádky konfigurace (sám nic nemění); `/usr/share/sentinel/firewall/` obsahuje vzorová pravidla nftables a firewalld, která nic neaktivuje.
- Porovnání hesla v čitelné podobě je v konstantním čase.

## v2026.12.116

Bezpečnostní audit: zpevnění, závislosti, odkaz do Alertu.

- API klíč mobilní aplikace a REST klientů se porovnává v konstantním čase a už neexistuje žádný vestavěný výchozí klíč (chybějící klíč dřív přešel na pevný řetězec, který by se přijal jako superadmin).
- Cookie relace dostává příznak `Secure`, kdykoli požadavek přišel přes HTTPS (přímo nebo přes důvěryhodnou proxy, která nastaví `X-Forwarded-Proto`); instalace na čistém HTTP se nemění. Nové volitelné `hsts_seconds` přidá přes HTTPS hlavičku `Strict-Transport-Security`; ve výchozím stavu je vypnutá, protože HSTS zakazuje i proklik přes varování o certifikátu.
- Závislosti: Flask 3.1.3, requests 2.33.0 a dnspython 2.9.2 (2.8.0 na Pythonu 3.10) opravují zveřejněná upozornění; `paramiko` (mělo vlastní upozornění a nikde se neimportovalo) je odstraněno.
- Jednotka v balíčku má lehký sandbox (ochrana jádra, cgroup a hodin, zákaz SUID a realtime). `NoNewPrivileges` chybí záměrně, protože Sentinel může běžet pod neprivilegovaným účtem a používá `ping` a `sudo systemctl restart`.
- Nové volitelné `alert_url`: tlačítko „V Alertu“ u každé IP adresy v detailu incidentu otevře Sentinel Alert na dané adrese.

## v2026.12.115

Odkaz z Alertu: adresa otevře související nálezy.

- Adresa `/#find/<text>` otevře seznam všech incidentů vyfiltrovaný tím textem (IP adresa, stroj, detektor). Využívá ji Sentinel Alert v položce „Nálezy v Sentinelu“ v nabídce nad adresou. Text jen vyplní filtr, je omezený na 120 znaků a nikam se neposílá.

## v2026.12.114

Aktivní root relace v okně ROOT; čekající aktualizace už nejsou „nízké“.

- Okno ROOT („Audit relací: Aktivní ROOT terminály“) nově nad hlášeními vypisuje všechny aktivní root relace: kdo (vlastník klíče, uživatel VPN nebo „neznámá osoba“), odkud (IP s PTR a typem), na kterém stroji, terminál a klíč s otiskem. Čte stejná data jako audit relací, takže ukáže všechny otevřené relace, ne jen ty, ke kterým existuje hlášení. Tlačítko otevře celý audit.
- Nález údržby se stavem WARNING (čekající bezpečnostní aktualizace s advisory Important, aktualizace jádra) se ukáže se střední závažností místo nízké. INFO zůstává nízké.

## v2026.12.113

Audit relací root: pohled Stroj je přehledný jako pohled Osoba.

- Pod každým strojem jsou jen aktivní relace a poslední 3 ukončené; zbytek je za tlačítkem **Celá historie**, které otevře okno daného stroje (hledání, data, jen aktivní/externí, stránkování, CSV). Je to totéž okno jako u osoby, jen filtrované podle stroje. Pohled Zdroj zůstává úplný.
- Záhlaví skupiny a řádek „a N starších“ ukazují skutečný počet relací stroje (seznam se načítá s omezením na stroj); souhrn v okně ukazuje nejnovější relaci, ne začátek aktivní.
- Oprava: tlačítko v patě okna ukazovalo nevyplněné `({n})`, protože jeden překladový klíč nesl dva texty; pata má vlastní klíč.

## v2026.12.112

Úklid repozitáře.

- **Minifikované statické soubory na jednom místě:** `sentinel/assets.py` (`python -m sentinel.assets`). Start, postinst balíčku a `make build` používaly tři různé seznamy — `make build` (a tedy CI) vyráběl jen čtyři z jedenácti skriptů. Nový skript se teď započítá sám.
- `make test` spouští celou sadu (dřív devět skupin ze 121 souborů testů); CI už neinstaluje terser/uglifycss.
- Unit časovače znalostní báze (`deploy/systemd/sentinel-kb.service`) spouští `build_kb.py --auto` z virtuálního prostředí; bez `--auto` spadl do interaktivního menu.
- Odstraněno, co už neplatí: nástroj pro přímé Hailo a instalátor lokální Ollamy/AI HAT (přímé Hailo a lokální Ollama zrušeny v 085), starý build skript a MANIFEST, ručně psané unity (unit generuje balíček), stará kopie dokumentace v `docs/` (je v sentinel-docs), hotový AI TODO seznam, nepoužívaný config ESLintu a spouštěč testů.
- README a INSTALL popisují instalaci z balíčků; CONTRIBUTING doplněn o dvě historie změn, `_jsArg()` a pravidla rolí.

## v2026.12.111

Bezpečnostní audit, část 2.

- **Surové logy jen pro adminy.** Viewer mohl číst všechny soubory v adresáři logů (prohlížeč logů, živý tail, AI analýza souboru či skupiny, logy v kontextu chatu), včetně dat ROOT, která mu UI jinak skrývá. Totéž platí pro konec logu v analýze incidentu; incident ROOT viewer analyzovat nemůže vůbec (stejně jako jeho detail).
- **Povolené příkazy jen pro superadmina.** Pravidlo v allowlistu dovolí spustit příkaz jako root na hostech, takže si admin mohl povolit cokoli. Čtení zůstává adminům; UI řekne, proč byla změna odmítnuta.
- **HW proxy nikdy neposílá účet Sentinelu na zařízení.** Dosud se na každé zařízení sentinel-hw přihlašovala jménem a heslem superadmina z configu, po nešifrovaném HTTP. Zařízení má nově vlastní přihlášení `hw.web_user` / `hw.web_pass`; bez něj se proxy nepřihlašuje.
- **Ověřování certifikátu RT.** Úpravy a komentáře tiketů posílaly jméno a heslo do RT s vypnutým ověřováním certifikátu. Nově je zapnuté; `rt.ca_bundle` přidá interní CA, `rt.verify_tls: false` ho vypne pro RT s vlastním podpisem.
- **Sdílený registrační token už nevydá uložený token.** U agenta nebo hlásiče overwatch, který byl zaregistrovaný, ale svůj token ještě nepoužil, vracel sdílený token ten uložený — kdo měl sdílený token, dostal ho potichu. Nově se vydá nový token.

## v2026.12.110

Bezpečnostní audit, část 1.

- **Admin se už nemůže povýšit na superadmina.** Stažení, porovnání a obnovení celého configu (s tajemstvími včetně klíče, který dává roli superadmin) a snímky configu smí jen superadmin. Stejně tak změna nastavení, která rozhodují o přihlašování a o tom, kam jdou data a vzdálené příkazy: LDAP, SSH klíč, uživatel a jump host, adresář logů, adresa AI a server a údaje MQTT/SMTP. Uložení formuláře s nezměněnými hodnotami adminovi dál funguje.
- **Odhlášení a odvolání relace platí i po restartu.** Cookie relace je podepsaná na straně klienta; odvolaná relace (odhlášení, odvolání adminem, reset hesla, zakázaný účet) se dosud pamatovala jen v paměti. Relace teď platí, jen dokud je její přihlášení v databázi, takže zkopírovaná cookie přestane fungovat i po restartu.
- **CSRF:** administrátorské akce pod `/api/sentinel-alert/…` a `/api/sentinel-hw/…` (registrace, odvolání tokenu, nastavení URL, smazání) byly z kontroly CSRF vyjmuté podle prefixu cesty; výjimka je pryč (zařízení posílají data vlastním tokenem, na ně se nikdy nevztahovala). Cookie relace má `SameSite=Lax` a `HttpOnly`.
- **Registrace HW** už nepřevezme agenta ani jiné zařízení se stejným jménem (dřív přepsala jeho token i kategorii); jméno a webová adresa (jen http/https) se ověřují, i při nastavení adresy Alertu. Řádky zařízení v UI se escapují.
- Test SSH spojení používá stejný bezpečný příkaz jako skutečné vzdálené příkazy (known hosts, žádné `StrictHostKeyChecking=no`) a ověřuje hostitele.
- Audit API bere adresu klienta z `X-Forwarded-For` jen od důvěryhodné proxy. Hlavní API klíč se porovnává v konstantním čase. Odstraněna zapomenutá kopie přihlašování k HW s výchozími údaji.

## v2026.12.109

- **Root audit: relace se už nezakládá znovu s každým hlášením.** Když agent přidal k adrese poznámku („no PTR“, jméno z DNS), čas přihlášení za ní se ztratil, použil se čas hlášení a každé hlášení relaci zavřelo a otevřelo novou. Historie se tak plnila stovkami minutových „relací“ jednoho terminálu.
- **Nález o přihlášeném rootovi uvádí osobu.** U každého aktivního terminálu je v textu nálezu, kdo za ním je, stejně jako v root auditu: vlastník klíče, uživatel VPN, neznámý klíč nebo přihlášení heslem.
- **Historie relací podle osob.** Okno historie ukazuje osoby; u každé její aktivní relace a poslední tři ukončené. „Celá historie“ otevře okno se všemi relacemi dané osoby, souhrnem (počet, stroje, první a poslední relace), filtry (stroj, IP, období, hledání, jen aktivní, jen externí), stránkováním a exportem CSV. Stejný výřez má i hlavní okno root auditu seskupené podle osob. Nový endpoint `/api/root_audit/people`, `/api/root_audit/history` přijímá `person=` (přesná osoba).

## v2026.12.108

- **Okno Predikce znovu funguje.** Od verze 106 `/api/predictions/overview` končil chybou (parametr přejmenovaný ve funkci nebyl přejmenovaný ve volání), takže okno nic neukázalo. Oba zdroje nově hlídá test endpointu.
- Korelace logu s časovou osou incidentů (`/api/correlate`) vždy padala na parametru `window` (špatné názvy argumentů); opraveno a pokryto testem.

## v2026.12.107

- **AI odpovídá v jazyce rozhraní.** Chat, analýza logů, rozbor incidentu, runbook, postmortem, plán kapacity a další AI funkce odpovídají česky nebo anglicky podle přepínače jazyka v UI (UI ho posílá cookie `sentinel_lang`, přednost má `?lang=` a pole `lang` v požadavku). Dosud chat a analýza logů odpovídaly vždy anglicky a ostatní funkce česky. Úlohy na pozadí (denní přehled, eskalace) beze změny.
- `/api/v1/issues` nese navíc `text` (srozumitelná věta v jazyce podle `?lang=cs|en`, stejný katalog jako karty) a `detector` (název detektoru). `last_line` zůstává beze změny.
- Historie změn ve dvou jazycích: `HISTORY.md` anglicky, `HISTORY.cs.md` česky; okno historie ukazuje tu podle jazyka UI.
- Katalog textů: vlastní VPN a tunely z agenta a poznámky u adres (`bez PTR`, `PTR nesedí`, `neznámý nástroj`) česky.

## v2026.12.106

- **Zařízení → Overwatch jako tabulka agentů.** Hlásiče overwatch mají stejné sloupce jako agenti: stav, verze (proti většině hlásičů, jiná verze oranžově), OS, počet uzlů (s vadnými), incidenty v barvě nejhorší závažnosti a odezva. Řádky se seskupí podle clusteru/infrastruktury, na telefonu jako karty, klik otevře detail stroje, tlačítko u řádku otevře inventář. Vyhledávání a „jen problémy“ v okně fungují i na tuto záložku.
- Kód, komentáře, logy a interní názvy jsou anglicky (rozhraní beze změny: config klíče, API, DB, klíče nálezů a překladů zůstávají). Hláška plugin manageru o nenačteném detektoru je nově „not found in:“.
- Opravy nalezené při převodu: endpoint `/api/issues/<klíč>/changes` vždy padal (špatný import), ochrana proti smyčce opakovaných automatických oprav nikdy nefungovala (chybějící import). Nový test na nedefinovaná jména (pyflakes), běží i v CI.

## v2026.12.105

- **Blokace bez routeru — na mostu sondy Aegis.** V záložce Blokace nová volba „Kde blokovat“: router (přes Sentinel Alert), most sondy Aegis, nebo obojí. Výchozí je router; když router nastavený není, blokuje se sám na sondě, a naopak. Sonda (sentinel-aegis 2026.12.002+) dostane v odpovědi na hlášení celý seznam blokovaných adres, jen když se změnil, a zahodí jejich provoz na mostu (nftables). Záložka ukazuje, kde se teď blokuje a jestli sonda seznam převzala. Odblokování maže všude.
- Texty blokace (karta nálezu, potvrzení, notifikace) už neříkají „na routeru“, protože blokace může být i na mostu.
- **Veřejný dashboard `/status` a `/status.json` zrušen** i s tlačítkem v liště. Stejné údaje ukazuje Přehled.

## v2026.12.104

- **Vše za přihlášením:** `/status` a `/status.json` vyžadují přihlášení (nebo API klíč). Odkaz na veřejný dashboard z přihlašovací stránky odstraněn, tlačítko v liště se jmenuje „Stav služeb“. Bez přihlášení zůstávají jen příjem od agentů a webhooky (s tokenem), `/metrics` (scrape token), přihlášení, PWA manifest a service worker a akce z Home Assistantu (klíč + jednorázový token).
- **Home Assistant (MQTT) dostává stejná čísla jako UI.** Počty nálezů se počítají jednou funkcí pro lištu i MQTT (dřív MQTT třídil podle `channel_type` a čísla se lišila); nově `infra_issues` a `rt_issues`, `active_issues` je celkový počet. Senzory počtů jsou `measurement` (dřív `total_increasing`, přestože počet klesá).
- Nové senzory Aegis podle okna Aegis: alerty za 24 h bez ztlumených, závažné za 24 h, ztlumené za 24 h a počet aktivních blokací na routeru.
- Oprava: panel monitoru systému ukazoval počty Security/Root/Agent trvale 0 (porovnání s `channel_type` malými písmeny).

## v2026.12.103

- **Závažné alerty Aegis se blokují automaticky** (nový vypínač, výchozí zapnuto): vnější útočník (zdroj příchozího provozu) a vnější cíl v kritické kategorii (C2, trojan). Ostatní odchozí závažné alerty, např. nástroje vzdáleného přístupu, se jen nabídnou. Blokace přijde do Home Assistant jako zpráva s tlačítky **Analyzovat** a **Odblokovat**.
- Každý závažný alert Aegis jde do Home Assistant s tlačítkem **Analyzovat** (AI rozbor alertu se pošle zpět jako další notifikace v jazyce uživatele) a u vnější adresy, která ještě není blokovaná, s tlačítkem **Zablokovat**. Zpráva respektuje filtry notifikací uživatele a nahrazuje obecnou notifikaci téhož nálezu (nechodí dvakrát).
- Akce z HA jdou na `POST /api/aegis/ha/<block|unblock|analyze>/<token>` a vyžadují kromě jednorázového tokenu i statický klíč v hlavičce `X-HA-Key` (`aegis_blocking.ha_key`). Bez klíče se nic neprovede. Cesta `/api/aegis/block/offer/<token>` z v2026.12.102 zrušena.
- **Karta nálezu** Aegis ukazuje, co je kvůli němu zablokované na routeru (adresa, do kdy, původ).

## v2026.12.102

- **Aegis — blokace na routeru.** Nová záložka Blokace v okně Aegis: zapnutí, nabídky v Home Assistant, automatická blokace blacklistů, doba blokace (výchozí 30 dní, 0 = trvale), seznam všeho na seznamu `blocked_ips` routeru s původem (blacklist / z Home Assistant / ručně / jiný zdroj), ruční blokace a odblokování. Výchozí stav: vše zapnuto. V detailu alertu tlačítko „Zablokovat … na routeru“ pro vnější adresu.
- Blokuje sentinel-alert (jediný zapisovatel na router, seznam sdílený s honeypotem); Sentinel ho volá servisním tokenem (`aegis_blocking.service_token` = `[mikrotik] service_token` alertu, od alertu 2026.12.020). Blokují se jen veřejné adresy, `aegis_blocking.never_block` přidá sítě, které se nesmí blokovat nikdy.
- **Blacklisty** (signatury ET DROP / CINS / COMPROMISED / DSHIELD / 3CORESEC) se u příchozího provozu z veřejné adresy blokují automaticky, nejvýš 120 adres za hodinu.
- **Závažný alert** (závažnost 1) s veřejnou adresou pošle adminům s Home Assistant notifikaci s tlačítkem „Zablokovat“. Tlačítko volá `/api/aegis/block/offer/<token>`; jednorázový token platí 24 hodin a jen pro tu jednu adresu. Stejná adresa se nabízí nejvýš jednou za 24 hodin, celkem nejvýš 10 nabídek za hodinu. Webhook dostane pole `actions` a `token` navíc k `title` a `message`.

## v2026.12.101

- **Infrastruktura místo „Uzly clusteru“.** Okno overwatch ukazuje celky infrastruktury: cluster se všemi svými hlásiči (server bez kontroly scheduleru se přiřadí ke clusteru své domény) nebo samostatný server. Karta má stav (v pořádku / problémy / nehlásí), hlásiče s tečkou, pruh zdraví uzlů, nálezy po oblastech a verzi; nejdřív se řadí celky, které nehlásí nebo mají nejhorší nálezy. Pod-okno má záložky Nálezy (u více hlásičů se štítkem stroje), Uzly a Servery (každý hlásič zvlášť).
- Odznak v liště: místo „vadné/celkem uzlů“ tečka stavu hlásičů (červená jen když některý nehlásí) a počet aktivních nálezů overwatch v barvě nejhorší závažnosti; podrobnosti v popisku.
- Texty nálezů a názvy grafů v okně overwatch v jazyce rozhraní (katalog nálezů zná i zprávy overwatch).
- Aegis: okno se na telefonu nevejde přes okraj (tabulky se zalamují), desetinná čísla podle jazyka (v češtině čárka), kategorie Suricaty česky.

## v2026.12.100

- **Aegis — síťová sonda v UI.** Nový příjem `/api/aegis/ingest` (token agenta stejného stroje v hlavičce `X-Aegis-Token`) pro démona sentinel-aegis, který čte výstup Suricaty na L2 mostu. Vlastní tabulky: stav sondy, minutové vzorky (7 dní), IDS alerty (30 dní, strop 200 tisíc), zařízení v síti, denní souhrny toků a jmen (DNS/TLS/HTTP), ztlumení a příkazy. Alert se závažností 1 zakládá nález `AEGIS|<sonda>|sid:<SID>` v kanálu security (kritický u kategorií trojan, C2, získání práv), po 6 hodinách ticha se vyřeší sám.
- Okno Aegis (odznak v liště s tečkou stavu a počtem významných alertů za 24 h, také v nabídce Infrastruktura): Přehled a provoz (dlaždice, provoz stahování/odesílání, alerty po hodinách, pakety a zahozené, nejčastější signatury a zdroje), Alerty IDS (filtry, seskupení podle signatury, detail s údaji o IP, AI vysvětlení, ztlumení signatury nebo jen pro zdroj), Zařízení v síti (provoz, protistrany, DNS/TLS jména, nová zařízení), HW a NPU (teploty, paměť, jádra CPU, porty, grafy), Nástroje (vyhledání IP nebo domény, aktualizace pravidel na sondě, správa ztlumení). Čtení alertů, zařízení a nástroje jen pro administrátory.
- **Overwatch — nové okno.** Karta za každý cluster/server (hlásič online/offline, uzly v pořádku/vadné/ignorované, aktivní nálezy po oblastech, verze); pod-okno clusteru se záložkami Nálezy (podle oblastí, klik otevře detail), Uzly (filtr, ignorované šedě dole, klik otevře pod-okno uzlu se souvisejícími nálezy) a Server (stav, verze, OS, karta hostu, Root Audit). Nový endpoint `/api/overwatch/detail`.
- Uzly mimo scheduler (overwatch 004: `ignore_reasons`, `ignore_nodes`) se ukládají jako zdravé s příznakem `ignorovany` a nepočítají se mezi vadné.
- Okno Zařízení: červeně svítí jen hlásič, který nekomunikuje; vadné uzly clusteru jsou neutrální údaj (jsou to nálezy, ne porucha hlásiče).

## v2026.12.099

- Licence změněna z MIT na PolyForm Noncommercial 1.0.0: použití a úpravy pro nekomerční účely, komerční použití jen s písemným svolením autora. Knihovny třetích stran si ponechávají své licence.

## v2026.12.098

- Root relace: celý otisk klíče (bez zkrácení) a tlačítko pro jeho zkopírování, i v hlavičce skupiny.
- Centrum událostí: místo počtu nepřečtených (svítil trvale) jen malá červená tečka, když mezi nepřečtenými je aktivní vysoký nebo kritický nález.
- Nové porty: text nálezu radí i `allowed_port_owners` (povolení podle procesu nebo účtu) a překládá „krátce po startu stroje“ (agent 042).
- Příjem agentů: hlásič postavený nad kódem agenta posílá `kind: overwatch` a zařadí se mezi overwatch, ne mezi agenty; jiné hodnoty se ignorují. Okno Zařízení ukazuje i hlásiče bez inventáře uzlů.

## v2026.12.097

- Stav spojení zase jako štítek v liště („Online“ s ikonou signálu) místo samotné tečky: zelený = živé spojení, oranžový = jen polling, červený pulzující = offline s počítadlem sekund; tooltip s odezvou a verzí zůstává.

## v2026.12.096

- Okno Zařízení: dlaždice jsou zároveň přepínačem (zdvojená řada záložek zmizela); přepnutí hlídání offline neodskočí na začátek seznamu a u spolupracovníků už neotevře detail; texty a data podle jazyka UI (po přepnutí jazyka se okno překreslí); hlavičky tabulek přeložené.
- Obecnější popisy overwatch v UI.

## v2026.12.095

- **Overwatch: automatická registrace.** Příjem `/api/overwatch/ingest` přijme i sdílený `auto_register_token`: nový stroj zaregistruje (kategorie `overwatch`) a vrátí mu vlastní token (`issued_token`), který si overwatch uloží; pro stroj, který se už ohlásil vlastním tokenem, sdílený token neplatí. Stejná pravidla jako u agentů.
- Instance overwatch se nepočítají mezi agenty (seznam agentů, přehled, chat), mají vlastní záložku v okně Zařízení.

## v2026.12.094

- **Lokální účty v UI** (uživatelská nabídka → Lokální účty, jen superadmin): založení účtu s rolí a poznámkou, generátor hesel (délka 16–32, s/bez symbolů, bez zaměnitelných znaků) s ukazatelem síly, nové heslo, zakázání / povolení a smazání. Hesla se ukládají jen jako bcrypt hash a po založení se znovu nezobrazí; ručně zadané heslo musí mít aspoň 12 znaků a 3 druhy znaků (nebo 20+ znaků) a nesmí obsahovat jméno účtu. Reset hesla, zakázání i smazání odhlásí všechny relace účtu. Role lokálních účtů se vedou spolu s ostatními ve správě rolí. Účet z `config.yaml` zůstává povinný superadmin a nouzový přístup — z UI ho nejde změnit a jeho jméno nejde použít pro lokální účet. `bcrypt` je nově v závislostech.
- Při otevírání webu HW zařízení se už nezkouší záložní výchozí přihlašovací údaje.

## v2026.12.093

- **Stav spojení jako tečka u názvu instance** místo štítku „Online“: zelená = živé spojení (WebSocket), oranžová = jen dotazování („jen polling“), červená pulzující = odpojeno s počítadlem sekund. Tooltip: stav, odezva serveru, verze; klik otevře okno stavu serveru.
- **Notifikace a integrace v uživatelské nabídce** místo zvonku v liště (v liště zůstává jediný zvonek — centrum událostí): „Moje notifikace“ a „Integrace“ s tečkou stavu MQTT; při chybě integrace svítí červená tečka i na tlačítku nabídky.

## v2026.12.092

- **Zařízení — jedna ikona a jedno okno.** Místo dvou ikon (agenti, satelity) je v horní liště jedna: online/celkem za agenty, overwatch, uzly Alert a spolupracovníky, s červenou tečkou, když je něco hlídaného offline; tooltip ukáže rozdělení podle druhu. Okno má nahoře souhrnné dlaždice (kliknutím přepnou pohled) a nový pohled **Overwatch** s instancemi hlásiče (poslední hlášení; offline po 15 min bez hlášení). Pro uzly Alert, spolupracovníky a overwatch společné hledání a filtr „jen problémy“. API `/api/overwatch/reporters`.

## v2026.12.091

- **Root audit — nové okno.** U každé relace: kdo to byl (vlastník klíče podle `authorized_keys`, uživatel VPN, nebo „neznámý klíč“ / „heslo“), způsob přihlášení a otisk klíče (od agenta 2026.12.041), údaje o zdrojové adrese (jméno z DNS, uživatel VPN, interní / VPN / externí, u externích země a poskytovatel) a jestli přišel přes skokový stroj (`root_audit_jump_hosts`: IP, CIDR nebo vzor jména). Dlaždice (aktivní, za 24 h, osoby, externí vstupy, neznámé klíče, přihlášení heslem), seskupení podle osoby / stroje / zdroje, filtry a hledání. „Všechny relace“ otevře pod-okno nad celou historií s filtry, stránkováním a exportem CSV (`/api/root_audit/history`).
- Oprava: úprava příkazu u akce po zápisu padala na chybějící import.

## v2026.12.090

- Nové naslouchající porty: text nálezu uvádí, kdo port drží (proces, uživatel, systemd jednotka, „služba z balíčku“), když to agent (2026.12.040+) pošle.

## v2026.12.089

- Oprava: náhled po najetí myší na počty v horní liště třídil nálezy jinak než lišta a okna. RT tikety se ukazovaly u Záznamů z logů a náhled RT hlásil „žádné aktivní incidenty“. `/api/v1/issues` nově nese pole `seznam` (security / root / agent / infra / rt) z jediného třídiče a náhled podle něj třídí.

## v2026.12.088

- Obecnější příklady v komentářích kódu a v `config.yaml.example`.

## v2026.12.087

- Oprava regrese z 085: syntaktická chyba v `script-ui.js` po odstranění starého okna fronty vyřadila celý soubor, takže v UI nefungovala okna, která jsou v něm definovaná (okno AI, nastavení a další). Nový test `test_js_syntax.py` kontroluje syntaxi všech skriptů UI (`node --check`).

## v2026.12.086

- Oprava regrese z 085: dotaz na model bez zadaného `max_tokens` zase dostane strop (velikost kontextu). Bez něj generoval malý model na CPU bez konce a AI analýza skončila po 180 s chybou.

## v2026.12.085

- **AI jen přes OpenAI rozhraní.** Sentinel volá model jedinou cestou: `/v1/chat/completions` na `ollama_url` (s `ai_gateway` na AI bránu) a embeddingy přes `/v1/embeddings`. Odstraněno přímé volání Hailo (větve v chatu, analýzách a frontě, přepínač modelu Hailo, `/api/hailo-ollama/*`), embeddingy na kartě AI HAT+, nativní Ollama formát (`/api/generate`, `/api/chat`) a spouštění lokální binárky `ollama`. Výběr backendu, záložní cesta a zvláštnosti backendů jsou v [sentinel-ai-gateway](https://github.com/foxik0070/sentinel-ai-gateway). Sekce `hailo_ollama` a `ai_hat` se ignorují a `--check-config` je ohlásí jako zastaralé.
- Chat a analýza souboru posílají systémovou a uživatelskou zprávu vždy odděleně. Návrh opravy žádá `response_format: json_object`.
- Okno AI: fronta a znalostní báze jsou trvale v záložkách, stará samostatná okna jsou pryč. Instalátor nabízí AI bránu nebo přímé OpenAI API.
- Oprava: `/api/v1/ingest/bulk` při každém volání padal na chybu 500 (chyběl import).
- Balíček RPM uznává i Python 3.13.

## v2026.12.084

- Okno AI: popisek „Běží“ u backendů brány (klíč překladu kolidoval s existujícím) a mezery v textech chyb a rozsahu oprav.

## v2026.12.083

- **AI brána.** Nová sekce `ai_gateway` (`enabled`, `url`, `api_key`): Sentinel pak posílá všechna volání modelu, tedy chat, analýzy i embeddingy znalostní báze, na [sentinel-ai-gateway](https://github.com/foxik0070/sentinel-ai-gateway). Výběr backendu, přepnutí při výpadku, fronta a zvláštnosti backendů (Hailo) řeší brána. Bez sekce se nic nemění.
- **Okno AI v horní liště** místo odznaků fronty a znalostní báze. Záložky Přehled (režim, stav brány a jejích backendů: dostupnost, běžící a čekající dotazy, průměrná doba, chyby; chování AI), Backend (zapnutí brány, adresa, klíč jen pro zápis, test spojení se seznamem modelů; mění jen superadmin), Fronta a Znalostní báze. Na tlačítku je počet čekajících dotazů.
- API: `GET /api/ai/overview` (admin), `POST /api/ai/gateway` a `POST /api/ai/gateway/test` (superadmin).

## v2026.12.082

- **Víc informací u IP adres.** Za adresou v textu nálezů a upozornění, u připojených klientů, aktivních relací a v auditu uživatelů se ukáže, co je o ní známo: jméno z DNS (PTR, ověřené zpětným dotazem — jinak „PTR nesouhlasí“), uživatel VPN odvozený ze jména (`vpn-<login>.…`), typ adresy a u veřejných adres země a ISP z lokální GeoLite2. Jméno z DNS se ve výchozím stavu hledá jen u interních adres: reverzní dotaz na veřejnou adresu by skončil na DNS serveru útočníka (`ip_info.ptr_public` to zapne). UI na DNS nečeká, dohledává se na pozadí; upozornění si informace dohledají hned. Nastavení `ip_info` (`enabled`, `ptr_public`, `vpn_user_pattern`, `vpn_networks`) a `geoip_asn_db`.
- **Přístupy roota vidí i admini** — počty v liště, seznamy, přehled, upozornění v kategorii Root i nové nálezy přes Socket.IO. Dosud jen superadmin.
- **Moje servery v upozorněních.** Každý si v Moje notifikace nastaví servery, o které se stará (jméno nebo vzor, např. `web-*`), a u každého, co z něj chce dostávat (kategorie, minimální závažnost); mají přednost před výchozím nastavením. Pro ostatní servery lze potlačit vše pod Vysokou (nebo pod Kritickou). Kritická hlášení chodí vždy, pokud nejsou úplně vypnutá.

## v2026.12.081

- AI analýza: číslované oddíly odpovědi („1. Co se stalo“) jako nadpisy se svým číslem; dřív každý oddíl po odstavci začínal znovu od 1.

## v2026.12.080

- **Zavření okna už neodhlásí.** Správce historie oken („Zpět zavře okno“) mohl při zavření okna zavolat návrat o krok víc, než sám přidal, a prohlížeč pak odešel z aplikace na předchozí stránku — přihlašovací formulář. Návrat se volá jen tehdy, když je aktuální záznam historie vlastní a žádný jiný návrat nečeká.
- **Okno AI analýzy je vždy vepředu.** Okna vytvořená za běhu zůstávala pod oknem, ze kterého se otevřela (správce pořadí hlídal jen okna existující při načtení stránky).
- **Nový vzhled AI analýzy incidentu:** štítky s nálezem, zdrojem logu a dobou trvání, průběh čekání, čitelná odpověď (nadpisy, tučné písmo, kód, seznamy místo doslovných hvězdiček), akce Kopírovat / Analyzovat znovu / Zavřít.
- **Událost `new_issue` přes Socket.IO:** nový nález se pošle přihlášeným klientům (kanál ROOT jen superadminům) — aplikace tak může upozorňovat i na pozadí.

## v2026.12.079

- Příjem od agentů rozbalí tělo komprimované gzipem (`sentinel_api.gzip: true` v agentovi dosud končilo chybou 401).
- Odstraněno vzdálené posílání configu agentům (`POST /api/agents/<host>/config`, pole `config_update`). Agent ho nikdy nepřijímal a config agentů spravuje balíček a správa konfigurace; byla to jen další cesta, jak agenta oslepit.
- Pevná verze python-engineio (4.15.1) v závislostech.

## v2026.12.078

- **Alert a HW zařízení si nezavírají vlastní nálezy.** Posílají po jedné události, ne celý stav; Sentinel přesto bral, co v hlášení chybí, jako vyřešené, takže heartbeat mostu zavřel jeho dřívější nálezy po třech hlášeních. Hlášení s `partial: true` nebo od zařízení kategorie alert/hw se tak už nevyhodnocují.

## v2026.12.077

- **Agent, který se přestal hlásit, je nález.** Po vypršení limitu (výchozí 180 s) vznikne nález „Agent se nehlásí“ v kategorii Agenti s vysokou závažností a jde upozornění podle filtrů; po návratu agenta se sám vyřeší. Dosud se jen přepnul stav na OFFLINE. Agenti s „ignorovat offline“ a v údržbě se nehlásí.
- **Ruční zastavení se pozná.** Agent (od 2026.12.036) při ukončení ohlásí „zastavuji“ i s důvodem (zastavení služby / vypínání systému); nález pak rozliší ruční zastavení od zmizení bez rozloučení (pád, síť, vypnutý stroj). Restart při aktualizaci balíčku se vrátí dřív, než limit vyprší, a nic neohlásí.

## v2026.12.076

- **Swagger UI (`/api/docs`) konečně něco ukazuje.** Specifikace `/api/openapi.json` se skládá z registrovaných rout, takže odpovídá skutečnému API i verzi. Dosavadní ručně psaný soubor zastaral a nebyl ani platný JSON.

## v2026.12.075

- **Socket.IO jen po přihlášení.** Spojení nese text alertů a soukromé zprávy; dosud se mohl připojit kdokoli, číst je a přidat se do cizí místnosti. Nově platná relace, API klíč (hlavička `X-API-Key` nebo `auth: {api_key}`) nebo jméno a heslo (Basic); soukromé zprávy posílá jen admin. Povoleny jen požadavky ze stejného původu (`socketio_allowed_origins` pro výjimky).
- **Přehled root přihlášení** (`/api/root_audit`) jen pro admina, superadmina a klíč `read:root` — stejně jako kanál ROOT. Dosud ho četl i čtenář.
- **Autofix nic netvrdí naoko.** Shoda s pravidlem „auto_execute“ se jen zaznamená a akce čeká na schválení (dosud se zapsala simulace jako „provedeno“). Staré takové záznamy se jednorázově přeznačí na „simulated“. Prázdný allowlist už nepustí nic. Ruční zařazení návrhu z chatu se ptá na cílový stroj (dosud mířilo na server Sentinelu).
- **Pattern Editor funguje:** zapnutý vlastní vzor se porovnává s řádky logu svého detektoru a při shodě založí nález ve zvoleném kanálu.
- **Bez služeb třetích stran:** mapa agentů má přibalený podklad (obrys států) místo dlaždic z internetu a poloha se zjišťuje z lokální databáze GeoLite2 (`geoip_db`) místo posílání IP agentů na ip-api.com. Highlight.js, Leaflet a Swagger UI jsou přibalené, CSP bez CDN.
- Opravy: příznak `notify: false` u detektoru konečně platí; „agent má přednost“ funguje i pro vestavěné detektory; souhrnný audit (`/api/admin/audit_trail`) už nekončí chybou; hláška o příchozích webhoocích radí správný parametr.

## v2026.12.074

- Dokumentace na telefonu: čitelné tlačítko Obsah, světlý panel kapitol, diagramy v čitelné velikosti s vodorovným posunem místo zmenšení na šířku displeje.

## v2026.12.073

- Dokumentace má vlastní bezpatkové písmo (dosud dědila neproporcionální písmo rozhraní), světlý panel kapitol a posuvníky, odsazené seznamy.

## v2026.12.072

- **Vestavěná dokumentace ve světlém moderním vzhledu** — světlé pozadí i v tmavém motivu Sentinelu, čitelnější typografie, barevně odlišené poznámky (info / tip / varování / nebezpečí), dlaždice na úvodní stránce.
- **Diagramy v dokumentaci** — bloky `mermaid` se vykreslí jako diagramy (toky dat, životní cyklus nálezu, rozhodování o upozornění). Knihovna je přibalená lokálně a načte se, až když ji stránka potřebuje.

## v2026.12.071

- **Karta nálezu ukazuje závažnost a celý text.** Na začátku karty štítek závažnosti s ikonou a textem (Kritická / Vysoká / Střední / Nízká) v barvě závažnosti a stejně barevný levý proužek; vedle neutrální štítek kategorie (Bezpečnost, Agenti, Údržba, Predikce…). Text nálezu se už nezkracuje na 120 znaků („…“), dlouhé řádky se zalomí. Celý předmět mají i RT tikety a nové položky v přehledu.

## v2026.12.070

- **Predikce i pro senzory infrastruktury** (metriky mimo agenty). Surová telemetrie se drží jen dny, takže na trend chyběla data — nově se ukládají **denní souhrny všech metrik senzorů** (365 dní, jednorázově doplněné z dat, která už jsou). Okno Predikce & Trendy má přepínač **Hardware agentů / Senzory infrastruktury**.
  - Co je která metrika a jak se seskupuje, určují **pravidla v configu** (`metric_kinds`: vzor → `drop_bad` / `rise_bad` / `trend` / `ignore`, volitelně jednotka a práh změny; `metric_groups`: vzor → název skupiny). Bez pravidel se jen sleduje změna.
  - **Co nastane** u metrik `drop_bad` / `rise_bad`: „mimo běžný rozsah“ nebo „klesne/stoupne mimo běžný rozsah za ~N dní“. Běžný rozsah se **odvozuje z historie** (5.–95. percentil denních průměrů, nejdřív ze 14 dní) — bez ručních limitů.
  - **Co se mění** proti minulému týdnu pro všechny metriky (výchozí ±10 %, u pravidla `change_abs` / `change_rel`). Nulové (nezapojené) a **zamrzlé** senzory — stejná hodnota a výrazně méně vzorků než obvykle — se vyřazují.
  - Nové předpovědi jsou nálezy v kategorii **Predikce** (vyhodnocení jednou za hodinu).

## v2026.12.068

- **Přehled má dlaždici RT tikety** — počet kritických (po SLA nebo s vysokou prioritou) z celkového počtu; klik otevře seznam RT. Od v2026.12.066 RT tikety v dlaždici Kritické nejsou (okno incidentů je nezobrazuje), takže v přehledu chyběly úplně.

## v2026.12.067

- Přehled nepočítá mezi agenty satelitní zařízení (alert, hw) — stejně jako seznam agentů („5/13 offline“ proti „5 z 12“).

## v2026.12.066

- **Čísla v liště, přehledu a oknech sedí.** Každé místo třídilo nálezy po svém: přehled počítal RT tikety mezi incidenty (svítilo 123 kritických, okno nic neukázalo), lista počítala údržbu z agentů mezi hlášení agentů (13, v okně 4). Nově rozhoduje jediná funkce (`kanaly.seznam`); údržba a predikce z agentů jsou v seznamu agentů, RT jen v RT.
- **Přehled a chat odděleně:** záložky Přehled / Chat. Přehled má vlastní posuvník a při načtení neodskakuje; nová odpověď v chatu se na záložce Přehled ukáže jako odznak, odeslaná zpráva přepne do chatu. Poslední záložka se pamatuje.
- **Přehled stručně:** „Od poslední návštěvy“ a „Hosty × kategorie“ jako jeden řádek s počty, podrobnosti v okně po kliknutí.
- „Vyřešeno za 24 h“ otevře historii vyřešených za 24 h (dřív prázdné okno aktivních). „Agenti offline“ otevře seznam s filtrem offline.
- Seznam agentů říká „Zobrazeno 8 z 13“, když něco skrývá filtr, hledání nebo sbalená skupina, s tlačítkem Zobrazit vše.

## v2026.12.065

- **Historie odeslaných notifikací.** Odeslané zprávy se dřív nikam neukládaly, takže nešlo zpětně ověřit, co komu přišlo ani proč něco nepřišlo. Okno notifikací má tlačítko **Odeslané notifikace**: čas, komu, kam (e-mail, Home Assistant, Teams), druh (incident, denní souhrn, připomínka ignorovaných, zpráva detektoru), kategorie, titulek, text a výsledek včetně chyby. Zaznamenává se skutečné odeslání (i seskupené zprávy a každý pokus fronty opakování). Admin vidí své zprávy a kanál instance, superadmin všechno. Uchovává se 30 dní ve vlastním souboru vedle hlavní databáze, aby zápis nikdy nebrzdil ukládání nálezů.
- Okno notifikací má popisek kategorie Predikce.

## v2026.12.064

- Duplicity collectoru, které už byly založené, se vyřeší hodinovým úklidem (a minutu po startu). Detektory collectoru nezměněný nález znovu neukládají, takže potlačení z v2026.12.063 na staré záznamy nedosáhlo.

## v2026.12.063

- **Bez duplicit agent × collector — hlavním zdrojem je agent.** Restart, aktualizace, zaplnění disku, selhané služby, teplotu a porty hlásil u téhož stroje agent i collector, takže o jedné věci vznikly dvě karty. Nález detektorů z `agent_primary_detectors` (výchozí audit, capacity, services, temperature, port) se pro stroj s agentem, který hlásil za posledních `agent_primary_minutes` (30), nezaloží a už založený se vyřeší. Když agent zmlkne, collector zase hlásí. Chyby v systémovém logu a dostupnost (ping) zůstávají — ty agent nepokrývá.

## v2026.12.062

- **Notifikace predikcí — nová kategorie „Predikce“** (disky, opotřebení, trendy). Ve výchozím stavu chodí do denního souhrnu jako Údržba; kdo chce hned, přepne kategorii na „Zapnuto“. Nálezy předpovědí vznikají ze stejného výpočtu jako okno Predikce & Trendy (dřív jiný kód s jinými pravidly), mají závažnost podle předpovědi (vysoká do 7 dní nebo přibývající sektory, střední do 30 dní, jinak nízká) a text v jazyce uživatele. V seznamech jsou mezi záznamy z agentů.
- Okno Predikce & Trendy: titulek bez „(posledních 24h)“, lidské názvy metrik SMART a ECC, procenta vždy na ose 0–100 (stabilní disk už nevypadá jako strmý růst), metriky beze změny jen jako řádek místo grafu.
- „Přibylo za týden“ se počítá od poslední hodnoty staré aspoň 7 dní — při mezerách v datech se přírůstek nepřehlédne.

## v2026.12.061

- **Nové okno Predikce & Trendy.** Dřív jen seznam strojů se sbalenými „stabilními metrikami“ za 24 h a žádná předpověď. Teď z denních souhrnů hardwaru (180 dní):
  - **Co nastane** — předpovědi seřazené podle toho, co přijde nejdřív: disk plný za N dní, konec životnosti SSD, přibývající vadné sektory, přibývající opravené chyby paměti. U každé věta, závažnost (ikona + text), minigraf a jistota odhadu podle počtu dní dat.
  - **Co se mění** — výrazný posun proti minulému týdnu (zaplnění disku, teplota, opotřebení SSD).
  - **Stabilní jen jako souhrn** — jeden řádek místo sbalené sekce za každý stroj; filtr strojem a horizontem 7/30/90/365 dní.
  - **Detail stroje** — grafy metrik za 7/30/180 dní s čárkovaným odhadem do budoucna a tooltipem.
  - Dokud je dat málo (méně než týden), okno to řekne a nehádá.
- Nová API `/api/predictions/overview` a `/api/predictions/host`.

## v2026.12.060

- **Selhané jednotky podle závažnosti:** text pro nové hlášení agenta 2026.12.031 — „Selhané jednotky systemd — vysoké: munge.service; nízké: dnf-makecache.service. Příčinu ukáže: systemctl status munge.service“. Závažnost nálezu je nejvyšší z jednotek, takže samotná rutinní úloha (dnf-makecache) přijde jako nízká.

## v2026.12.059

- **Karta ukazuje, jak dlouho nález trvá** („trvá 16 dní“, v bublině čas prvního výskytu) místo „×23967“ — počet rostl každým potvrzením agenta, takže nic neříkal.
- Starší neobvyklé teploty mají jako stroj skutečný stroj, ne „Hardware“ (jednorázová oprava dat).
- Desetinná čárka v českých textech u procent, stupňů a voltů.

## v2026.12.058

- **Opravené „opakující se“ nálezy.** Opakování se počítalo z potvrzení — agent nález potvrzuje každou minutu, takže každý trvající nález dostal po třech minutách štítek #recurring a závažnost high (na větší instanci 180 ze 180 aktivních, skutečně opakovaných 2). Nově je nález opakovaný, když znovu vznikne a za posledních 24 h byl aspoň dvakrát vyřešený; závažnost se tím nemění. Jednorázová migrace smaže falešné štítky a vrátí závažnost nálezům, kterým ji zvedlo jen tohle.
- **Srozumitelné neobvyklé hodnoty:** „Teplota na proxmox02 je 67 °C, obvykle kolem 58,5 °C — výrazně víc než běžně. Jde o neobvyklý průběh, ne o překročení limitu.“ místo „Hardware: Neobvyklá hodnota proxmox02: 67.00 ↑“. U nálezu je uvedený skutečný stroj, ne kategorie metriky.
- **Texty pro všechna častá hlášení** podle revize všech nálezů za 30 dní na obou instancích: výstupy kontrol Icinga/Nagios, změny portů, selhané služby, kapacita disků, dostupnost, restart, staré tvary hlášení agenta; opravené nešikovné věty (příkaz s konkrétní jednotkou, typy sektorů, čeština v počtech, seznam portů).
- **Titulek notifikace říká co a kde** („Teplota — proxmox02“); kategorie a závažnost jsou na konci textu.

## v2026.12.057

- **Doba cyklu agenta:** název („Doba cyklu agenta“) a česká/anglická věta pro nové hlášení agenta 2026.12.030, který měří, jak dlouho trvá jedno kolo kontrol, a hlásí, když je delší než limit, včetně nejpomalejších kontrol. Metriky `agent_cycle_sec` a `agent_check_sec:*` se nevyhodnocují jako neobvyklé hodnoty — kolísají periodicky a zpomalení hlásí agent sám.

## v2026.12.056

- **Detektory bez nových dat se hlásí** (`SENTINEL|stale_input`, infra, medium). Kontrola načtení pozná jen detektor, který se nenačetl — ne ten, kterému přestala chodit data. Po vypnutí sběru logů tak šest detektorů dva dny četlo tytéž soubory a Sentinel hlásil OK. Nově se jednou za hodinu ověří, že se aspoň jeden vstupní log každého načteného detektoru změnil za posledních `input_stale_hours` (výchozí 24). U detektoru jde práh přebít `stale_hours`, hodnota 0 kontrolu vypne (zdroje, které zapisují jen při události). Detektor, který ještě nemá žádný soubor, se přeskočí.

## v2026.12.055

- **Teams: opakované odeslání i u hlášení detektorů.** Zprávy, které detektory posílají přímo (`api.notify_teams`), se při chybě jen zalogovaly a zahodily — při sedmiminutovém výpadku 4. 12. tak zmizelo 32 hlášení. Nově jdou do stejné fronty opakování jako ostatní notifikace (další pokusy po 30 s, 2 min a 5 min).
- **Připojení klienti bez dotazu na třetí stranu:** okno se snažilo zjistit poskytovatele u IP adres klientů dotazem z prohlížeče na ip-api.com. Content Security Policy ho vždy zablokovala (funkce nikdy nefungovala, jen dělala chyby v konzoli) a IP adresy uživatelů by jinak odcházely třetí straně. Odstraněno, zůstává jen označení místní sítě.

## v2026.12.054

- **Log bez opakovaných potvrzení:** agent aktivní nález potvrzuje každou minutu a každé potvrzení dělalo řádek na úrovni INFO (na větší instanci desítky tisíc denně). Na INFO se nově loguje jen nový nález nebo změna stavu či zprávy, potvrzení beze změny jde na DEBUG.

## v2026.12.053

- **Lidské názvy detektorů** na kartách, v detailu incidentu, ve filtru notifikací i v souhrnech (např. „Opotřebení a sektory disku“ místo AGENT_SSD_WEAROUT_MONITOR), česky i anglicky. Detektor z jiného balíčku si název nese sám (`display_name`) a může dodat i vlastní srozumitelné texty (`popis(zprava, jazyk)`).
- **Souhrny v jazyce uživatele:** denní souhrn i souhrn automaticky vyřešených se sestavují v jazyce z nastavení notifikací.
- **Texty i pro detektory logů:** honeypot, fail2ban, výpadek stroje, chyby v systémovém logu, neobvyklé hodnoty metrik, dostupnost služeb, útoky na přihlášení.
- **Ignorované nálezy:** okno Ignorované ukazuje název detektoru, host, jak dlouho je ignorováno, jestli se nález pořád hlásí a jeho poslední text. Jednou měsíčně přijde připomínka nálezů, které jsou ignorované déle než 30 dní a pořád se hlásí.
- **Opraveno:** tlačítko „Zrušit ignorování“ rušilo ignorování jen v paměti, v databázi zůstalo a při další synchronizaci se vrátilo.
- Filtr notifikací: kategorie Údržba nabízí „Denní souhrn“ místo zavádějícího „jen critical“.

## v2026.12.052

- Přeřazení starých záznamů údržby z kategorie SECURITY nefungovalo: kanály jsou v databázi velkými písmeny a migrace hledala malá. Teď na velikosti nezáleží.

## v2026.12.051 — srozumitelné hlášení a kategorie Údržba

- **Texty nálezů v jazyce uživatele.** Anglické zprávy agenta („Attackers plant these after CVE exploitation…“) se převádějí na krátkou větu co · kde · co dělat, česky nebo anglicky. Notifikace jdou v jazyce zvoleném v nastavení notifikací (nová volba), karty a detail incidentu v jazyce rozhraní. Funguje i pro starší agenty; změny souborů od agenta 2026.12.028 nesou podrobnosti (které klíče, účty nebo řádky přibyly a ubyly, kdy a kdo byl přihlášený).
- **Kategorie Údržba.** Čekající aktualizace, potřeba restartu, needrestart, unattended-upgrades, CVE jádra a certifikáty už nejsou bezpečnostní incident. Ve výchozím stavu jdou jen do denního souhrnu, dokud si je uživatel nezapne. Otevřené záznamy se přeřadí při startu.
- Titulek notifikace nese kategorii a závažnost slovy (např. „Agenti · střední“) a ikonu podle závažnosti.

## v2026.12.050

- **Trend opotřebení hardwaru.** Agenti (2026.12.027+) posílají každých 10 minut zaplnění disků, SMART (realokované a čekající sektory, chyby média, opotřebení SSD), opravitelné ECC chyby a teplotu CPU. Sentinel z nich drží denní souhrn po 180 dní (telemetrie jen dny) a hlásí: disk, který se podle trendu za 14 dní zaplní do 14 dní; přírůstek vadných sektorů nebo ECC chyb za 7 dní; SSD, které dosáhne konce životnosti do 180 dní. Hlášení nese odhad a samo se uzavře, když stav pomine. Hodnoty jsou vidět i v grafech karty hostu.
- Tyto metriky jsou vyjmuté z detekce anomálií (sigma): počítadla sektorů a zaplňování disku vyhodnocuje trend.

## v2026.12.049

- **Trvalá úprava configu místo opakovaného potvrzování.** Když se tentýž nález agenta za 30 dní objeví aspoň 3×, detail incidentu navrhne konkrétní změnu `agent_config.yaml` (proměnné role v Ansiblu) jako YAML výřez s tlačítkem Kopírovat: povolené porty, ignorované adresy pro root, služba spouštěná časovačem, ignorované selhané jednotky (včetně výchozích, které volba nahrazuje), výjimky pro služební účty se SSH klíči, testovací doména DNS a prahy teploty. Pravidla jsou pevná podle formátu zpráv agenta, bez AI; nic se samo nemění. Údaje se berou ze všech výskytů v okně, ne jen z posledního.

## v2026.12.048

- **Automatické návrhy oprav jen tam, kde je někdo čte.** Za měsíc vzniklo přes tisíc návrhů u běžných incidentů a žádný nebyl schválen — vypršely. Nová volba `auto_remediation_scope`: `critical` (výchozí) navrhuje jen u kritických a bezpečnostních incidentů, `all` vrací původní chování.
- **Tentýž návrh se neopakuje.** Kontrola duplicit hlídala jen čekající návrh; po jeho vypršení vznikl při dalším výskytu nový (jeden drain uzlu 171× za měsíc). Pro tentýž incident se nový návrh založí nejdřív po `auto_remediation_repeat_hours` (24 h). Platí i pro návrhy, které detektory žádají přímo.

## v2026.12.047

- Dlouhý seznam incidentů se zobrazuje po dávkách 50 karet s tlačítkem „Zobrazit dalších“. Počet zobrazených přežije automatickou obnovu, nový kanál začíná znovu od 50. Filtry závažnosti a kategorie počítají s celým seznamem; při textovém hledání se dávkování vypíná, aby nalezená karta nezůstala skrytá.

## v2026.12.046

- Chat: nahoře zkrácený popis Sentinel Commanderu, pod ním celý Přehled a pak zprávy. Přehled dřív visel nad chatem s pevnou maximální výškou, takže nebyl vidět celý a zakrýval uvítání. Teď se roluje se zprávami a po vymazání chatu se vrátí na své místo.
- Horní lišta: tlačítko s názvem instance vede na repozitář Sentinelu na GitHubu. Dokumentace zůstává jen pod ikonou knihy (dva odkazy na totéž byly matoucí).

## v2026.12.045

- Nová volba `lifecycle.sys_err_ignore_patterns_extra`: vlastní vzory šumu z logů **navíc** k výchozí sadě. Dosud šlo sadu jen celou přepsat, takže kvůli jednomu vzoru se musely do configu opsat všechny výchozí.
- Ignorované vzory se při každém načtení configu počítají znovu od výchozí sady: vzor odebraný z configu dřív zůstal platit až do restartu.

## v2026.12.044

- Tabulka agentů: tlačítka akcí se skládala pod sebe (globální styl tlačítek je blokový), takže řádek měl 90 px a sloupec Akce vypadl z okna. Kratší nadpis „Odezva“.
- Na telefonu byly karty agentů širší než displej (obecné pravidlo min-width pro tabulky v oknech) a akce zůstávaly mimo obrazovku.

## v2026.12.043 — UI etapa 6: agenti, seskupení, PWA

- **Tabulka agentů:** sloupce Stav, Verze, OS, Incidenty a Poslední odezva (relativně, přesný čas na najetí). Verze se porovnává s většinou flotily: odlišná je zvýrazněná. Incidenty ukazují počet s barvou nejzávažnějšího (ROOT jen pro admina). Řazení kliknutím na hlavičku, hledání a rychlé filtry Vše / Online / Offline / S incidenty / Jiná verze. Na telefonu se řádky mění v karty. Nastavení pohledu se pamatuje.
- **Opraveno:** hlavička tabulky měla o sloupec méně než řádky, takže popisky od „Hlášení“ dál seděly nad cizími daty. Miniaturní grafy CPU/RAM byly vždy prázdné (agenti tyto řady neposílají), a přesto se kvůli nim pro každého agenta zvlášť stahovala telemetrie. Grafy jsou pryč a seznam se načítá jedním dotazem.
- **Seskupení podle clusteru** (nebo skupiny agenta), sbalitelné, s počtem online a incidentů. Při jediné skupině se nezobrazuje.
- **Instalace jako aplikace (PWA):** manifest, ikony a service worker. Ten ukládá jen verzované statické soubory; stránky ani API nikdy, takže se stará data nemohou tvářit jako aktuální. Bez spojení se místo prázdné stránky ukáže hláška, že server není dostupný.
- Centrum událostí: položky mimo obrazovku prohlížeč nevykresluje.

## v2026.12.042

- Ctrl+K otevíral současně starší vyhledávání i novou paletu (dvě okna přes sebe). Zkratka nově otevírá jen paletu, `/` funguje dál.
- Esc v otevřeném okně zavíral najednou dvě vrstvy (například kartu hostu i paletu pod ní). Teď zavře jen tu nejvrchnější.

## v2026.12.041 — UI etapa 5: navigace

- **Paleta Ctrl+K** (také `/` nebo lupa v liště, i na telefonu): jedno pole na příkazy, hosty, incidenty a stránky dokumentace, ovládání šipkami a Enterem.
- **Karta hostu** (z palety, heatmapy, detailu incidentu): stav agenta, verze, OS, skupina, AI sezení, aktivní incidenty a **grafy telemetrie za 24 h** pro ten host (`/api/host/<host>`). Agenti zatím posílají průběžně jen část metrik (teploty, AI sezení); CPU/RAM/disk hlásí jen jako překročený práh.
- **Levý panel jako lišta ikon:** tlačítko dole panel sbalí na ikony s popisky na najetí, stav se pamatuje.
- **Centrum událostí:** filtr Vše / Otevřené / Vyřešené, nepřečtené zvýrazněné, počet nepřečtených na ikoně a „Označit vše přečtené“.

## v2026.12.040

- Detail incidentu se na desktopu otevíral pod oknem incidentů — panel se staví nad nejvyšší otevřené okno. V seznamu všech incidentů se neukazuje „Smazat vše v kategorii“.

## v2026.12.039 — UI etapa 4: incidenty

- **Všechny incidenty v jednom seznamu** (levý panel, sheet na telefonu, dlaždice přehledu): filtr podle závažnosti a kategorie, počet zobrazených, prázdný stav s „Zrušit filtr“ a **uložené pohledy**. Dlaždice a buňky heatmapy otevřou seznam rovnou s filtrem. Funguje i v kanálových oknech.
- **Detail v postranním panelu** (ikona na kartě, položky „od poslední návštěvy“): text, kategorie, detektor, první/poslední výskyt, počet a akce; seznam zůstává vidět. Na telefonu přes celou obrazovku.
- **Časová osa incidentu:** vznik, opakování, potvrzení, dřívější výskyty a jejich vyřešení, komentáře, navržené a provedené akce, pokusy o opravu a zásahy autonomie (`/api/issues/<klíč>/detail`).
- **Zpět místo potvrzování:** ignorovat, vyřešit i smazat bez dotazu — karta zmizí hned, na server akce odejde po 8 s a do té doby jde vrátit. Platí i pro gesto přejetí na telefonu.
- Přehled se na telefonu ve výchozím stavu sbalí na dlaždice.

## v2026.12.038 — UI etapa 3: přehled

- **Úvodní přehled** nad chatem (sbalitelný, stav se pamatuje): dlaždice Kritické, Bezpečnost, Agenti offline, Zásahy autonomie / Vyřešeno za 24 h a trend nových hlášení po hodinách. Klik otevře příslušný seznam. Jeden dotaz `/api/overview`; závažnost se odvozuje stejně jako u notifikací, ROOT vidí jen superadmin.
- **Od poslední návštěvy:** kolik přibylo a ubylo a nejzávažnější nové položky.
- **Heatmapa hostů × kategorie** s nejhorší závažností (barva + ikona), nejhorší hosty nahoře.
- **Chytřejší odznaky:** najetí (na telefonu podržení) na odznak kanálu ukáže 5 nejzávažnějších hlášení.
- **Stav spojení:** při výpadku spojení se serverem delším než 5 s pruh nahoře, po obnovení hláška a načtení dat.
- Telefon: dlouhý titulek okna už nevytlačí křížek na další řádek.

## v2026.12.037

- Telefon: sheet začínal pod hlavičkou stránky (titulek a první řádek schované) — modaly jsou na telefonu nad hlavičkou. Zpět zavíralo okno vytvořené za běhu až napodruhé (první Zpět opustilo aplikaci).

## v2026.12.036 — UI etapa 2: telefon

- **Spodní lišta** na telefonu: Chat, Incidenty (s počtem a přehledem kanálů), Agenti, Nástroje — vše na palec; hamburger v hlavičce odpadá. Při otevřené klávesnici se lišta schová.
- **Modaly jako sheety:** na telefonu přes celou obrazovku, přilepená hlavička, větší křížek, obsah se posouvá uvnitř.
- **Zpět zavře okno:** systémové Zpět (Android, gesto, prohlížeč) zavře nejvrchnější okno místo opuštění aplikace.
- **Gesta na kartách issue:** přejetí doprava = vyřešit, doleva = ignorovat; dotykové cíle aspoň 44 px.
- **Chat:** rychlé příkazy v jednom posuvném řádku, kompaktnější vstup.

## v2026.12.035 — UI etapa 1: základy

- **Toasty:** `showToast` vůbec neexistoval — volání tiše mizela nebo končila chybou JavaScriptu (~30 míst). Nově jedna implementace v `script-base.js`: hlášky pod sebou, typ s ikonou, volitelná akce (např. Zpět), ohlášení čtečkám. Všech 114 blokujících `alert()` nahrazeno toasty.
- **Design systém:** tokeny (odsazení, zaoblení, velikosti, barvy závažností, dotykový cíl 44 px) a komponenty `.btn`, `.field`, `.card`, `.chip`, `.sec-title`.
- **Závažnost** barvou, ikonou i textem (`sevBadge`) — nenese ji jen barva.
- **Časy:** relativní („před 5 min“) s přesným časem v titulku, samy se obnovují (`timeHtml`).
- **Modaly z klávesnice:** Esc zavře nejvrchnější okno jeho vlastním tlačítkem (zastaví i obnovování), Tab zůstane v okně, fokus se po zavření vrátí.
- **Přístupnost:** viditelný fokus při ovládání klávesnicí; kontrast všech motivů ověřen proti WCAG AA (opraven tlumený text v tmavém motivu a v sépii).
- **Podle systému:** nová výchozí předvolba motivu pro účty bez vlastní volby — světlý/tmavý podle zařízení, mění se živě. Respektuje „omezit animace“.

## v2026.12.034

- Samostatný web dokumentace byl zrušen — dokumentace je jen vestavěná (balíček `sentinel-docs`). `documentation_url` je ve výchozím stavu prázdné, takže okno dokumentace už neodkazuje na neexistující web.

## v2026.12.033

- **Denní souhrn notifikací.** Detektor v „Co mi chodí“ má čtvrtý stav *Denní souhrn*: běžná hlášení se sbírají a jednou denně (config `notify_digest_hour`, výchozí 8:00) přijde jedna zpráva s počty podle detektoru a posledním příkladem. Critical jde hned i tak. Hodí se na očekávané události (honeypot, fail2ban). Když odeslání selže, položky zůstanou ve frontě na příště.
- **Telemetrie: normální rozsahy.** Hodnota v absolutním normálním rozsahu metriky není anomálie, i když statisticky odskočí od průměru. Výchozí: napětí sítě 207–253 V (230 V ±10 %) — dřív 45 ze 62 anomálií za týden bylo běžné napětí. Config `telemetry_normal_ranges`.

## v2026.12.032

- **Vzhled podle uživatele.** V uživatelské nabídce „Vzhled“: předvolby Tmavý, Světlý, Půlnoc, Terminál, Sépie a Vysoký kontrast a vlastní barvy (akcent, pozadí, panely, text, tlumený text, ohraničení, pole, karty) s živým náhledem. Ukládá se k účtu na serveru, takže platí na každém zařízení; server motiv vkládá přímo do stránky, při načtení neproblikne výchozí. Do CSS projde jen hex zápis a známé proměnné.

## v2026.12.031

- „Co mi chodí“: tlačítko v modalu nastavení rovnou uloží — dřív bylo potřeba ještě „Uložit“ v panelu a bez něj se volba tiše ztratila.

## v2026.12.030

- **„Co mi chodí“ — přehledný modal notifikací.** Každá kategorie i každý detektor (včetně částí agenta) má tři stavy: *Zapnuto* (podle minimální závažnosti), *Jen critical* (výchozí pro nezvolené — critical nezapadne) a *Vypnuto* (nic, ani critical). Úplné vypnutí je vědomá volba u konkrétní položky. Dřív šlo detektor jen ztlumit a critical procházel vždy — proto chodila třeba Icinga z práce, která má vlastní alerting a hlásí CRITICAL často.

## v2026.12.029

- **Telefon:** uživatelská nabídka vyjížděla mimo obrazovku (nástroje se zalomily doleva, nabídka byla ukotvená vpravo). Nově přes celou šířku pod tlačítkem, nástroje zůstávají v prvním řádku vpravo.
- **Dokumentace na telefonu:** tlačítko „Obsah“ s popiskem, menu jako výsuvný panel přes text se ztmavením (při prvním otevření se ukáže samo), menší písmo v blocích kódu.
- **Chyby po vývoji (průchod všech záchytů):** LDAP se po reloadu configu znovu neinicializoval („Working outside of application context“ — vlákno watcheru nemá kontext aplikace); self-check plnil log varováním InsecureRequestWarning každých 30 s (~2 900 řádků denně); `dnspython` chyběl v závislostech, takže DNS kontroly v balíčku neběžely; ignorovaný šum `imklog` v LXC a upozornění systemd na záměrná práva 0640 unitů Sentinelu.

## v2026.12.028

- Horní lišta: stavové odznaky se při přetečení už neořezávají na začátku (středění okraji místo `justify-content: center`). Pod 1300 px jde stav do druhého řádku přes celou šířku, na telefonu prolnutí u okraje napovídá, že řada pokračuje. Ověřeno na šířkách 1920–412 px.

## v2026.12.027

- **Notifikace se seskupují.** Na každý osobní cíl (uživatel × HA/e-mail) odejde první zpráva hned, další během 2 minut se sesbírají a odejdou jako jedna („📦 N hlášení“). Critical jdou okamžitě, ale nejvýš 3 za okno — i chybně označená záplava se seskupí. Reporty se neseskupují.
- **Horní lišta ve třech zónách v jednom řádku:** vlevo identita, uprostřed stavové odznaky, vpravo centrum událostí, dokumentace a uživatelská nabídka (role, nastavení, motiv, jazyk, upozornění v prohlížeči, zvuk, odhlášení). Na telefonu jde stav s hodinami do druhého řádku, který se posouvá do boku místo lámání.

## v2026.12.026

- Dokumentace: panel kapitol vedle textu se zvýrazněním právě čtené kapitoly (na telefonu sbalený nad textem), upozornění, když stránka není přeložená a ukazuje se v jiném jazyce, a odkaz přímo na kapitolu `#docs/<stránka>:<kapitola>` (dá se poslat, přežije obnovení stránky).

## v2026.12.025

- Překlad: uvítání a hodinový souhrn v chatu se po přepnutí jazyka překreslí; doplněny poslední české texty v Info o serveru a „Stabilní“ v predikcích (nalezeno průchodem všech modalů v angličtině).

## v2026.12.024

- **Celé UI v češtině i angličtině.** Zhruba tisíc pevně zapsaných českých textů (šablona, skripty, karty issue skládané serverem) jde přes překlady; přibylo ~1 000 klíčů. HTML ze serveru nese `data-i18n` s českým textem jako zálohou a přeloží se v prohlížeči při vložení. Přepnutí jazyka hned překreslí seznamy. Test `test_i18n_klice` hlídá, že každý použitý klíč existuje v obou jazycích a sedí proměnné.
- **Vestavěná dokumentace.** Ikona knihy v hlavičce (a odznak instance) otevře modal s menu, fulltextovým hledáním, obrázky a tabulkami v jazyce UI. Zdroj je balíček `sentinel-docs` (`/opt/sentinel-docs`), menu z jeho `mkdocs.yml`. Cesta `docs_dir` v config.yaml. Samostatný web s dokumentací už není potřeba.
- **Home Assistant jen přes webhook, bez přístupového tokenu.** Long-lived token nejde v HA omezit a dával serveru Sentinelu plnou vládu nad HA uživatele. Nově se volá `/api/webhook/<id>` — kdo ID získá, umí jen spustit jednu automatizaci. Uložené tokeny se při startu jednorázově smažou a HA se u dotčených účtů vypne, dokud nezadají ID webhooku. Návod s YAML automatizace je v nastavení notifikací. Odesílání nenásleduje přesměrování.
- Výchozí kategorie notifikací jsou `security` a `autonomy` — root relace jsou záznam pro audit, ne důvod budit telefon. Kdo o ně stojí, zapne si je.

## v2026.12.023

- Oprava: RT tabulka neukazovala odkaz do RT. `get_active_issues` vrací `rt_url` přímo v položce, ne v `details`.

## v2026.12.022 — RT tikety jako tabulka

- RT tikety už nejsou plné karty issue, ale kompaktní tabulka (`rt_view.py`):
  - **souhrn:** počet tiketů, nepřiřazené, po SLA, nové a nejstarší;
  - **filtry:** fronta, stav, „jen nepřiřazené“, „jen po SLA“ a hledání v předmětu, vlastníkovi i čísle;
  - **řádek tiketu:** číslo s odkazem do RT, stav, fronta a předmět, vlastník, stáří a SLA (překročení červeně, jinak zbývající čas);
  - **řazení:** nejdřív tikety po SLA, pak podle závažnosti a stáří;
  - plná karta s akcemi se rozbalí po kliknutí na řádek;
  - na telefonu má předmět vlastní řádek.

## v2026.12.021

- Autonomie: interval mezi aktualizacemi jednoho hostu se ověřuje i těsně před spuštěním. Host zařazený dvakrát (dvě hlášení) se dřív aktualizoval dvakrát po sobě.
- Autonomie: hosty nad strop dávky (`max_hosts_per_run`) se vrátí do další dávky. Dřív se jen zalogovaly jako „odložené“ a ztratily se.

## v2026.12.020 — bezpečnost API, forenzika

- **Bezpečnost: sdíleným registračním tokenem se šlo vydávat za libovolný stroj.** U už registrovaného hostname se dosadil jeho uložený token a ověření prošlo. Kdo znal `auto_register_token` (je v configu každého agenta), mohl za kterýkoli stroj posílat data, třeba „OK“, a tím zavírat skutečné bezpečnostní nálezy. Nově sdílený token zaregistruje nový stroj a vydá mu vlastní token (`issued_token` v odpovědi, agent od 2026.12.016 si ho uloží). U registrovaného stroje platí sdílený token jen do chvíle, kdy se poprvé ohlásí vlastním tokenem (nový sloupec `agents.token_issued`). Registrace sdíleným tokenem ověřuje formát hostname.
- **Bezpečnost: odstraněn `/api/patterns/test`.** Spouštěl libovolný regulární výraz od kohokoli přihlášeného, i prohlížeče, bez omezení (ReDoS). Záložka Patterns už v UI není.
- `/metrics`: token Promethea se porovnává v konstantním čase.
- **Forenzika:** vlastní okno od–do (`since`/`until` v API, omezuje všechny zdroje i shora), statistiky okna (stroje, aktéři, varování, histogram událostí v čase) a záložky vedle sebe místo pod sebou.

## v2026.12.019

- Oprava: okno *Detektory* se otevíralo pod oknem notifikací, ze kterého se spouští.

## v2026.12.018

- **Detektory v osobních notifikacích:** u každé kategorie v *Moje notifikace* je tlačítko *Detektory* s přepínačem pro každý detektor, který za posledních 30 dní něco hlásil (např. root login jen pro záznam). Vypnutý detektor neposílá běžná hlášení, záznamy se dál ukládají.
- **Critical přijde vždy:** projde i přes vypnutou kategorii, vypnutý detektor a tiché hodiny. Platí jen viditelnost (ROOT jen superadmin) a omezení na hosty. Volba „critical v tichých hodinách“ zmizela, critical teď v tichých hodinách projde vždy.
- Oprava: souhrn automaticky vyřešených bezpečnostních nálezů se nikdy neodeslal. Kanál se četl z klíče `AGENT|host|plugin` (třetí část je plugin) a řádek v `problems` byl už smazaný. Kanál a doba trvání se teď berou z `issue_history`. Do souhrnu jde jen nález, který trval aspoň 10 minut, ne blikající.

## v2026.12.017 — veřejná stavová stránka

- **`/status` přepsaná** (nový modul `status_page.py`, navíc `/status.json`). Ukazuje jen necitlivé údaje: celkový stav a stav kategorií (infrastruktura, monitorované stroje, bezpečnost) podle nejvyšší závažnosti, počty podle závažnosti, agenty online z celku, nedostupné, čas posledních dat a trend za 24 h (nová a vyřešená, graf po hodinách). CS/EN (`?lang=`, jinak podle prohlížeče), světlý i tmavý režim, telefon, obnova každou minutu.
- Oprava: stránka volala neexistující `state.get_agents_health`, takže ukazovala vždy 0 agentů. Všechna issue sčítala do jednoho čísla (svítila červeně pořád), jako „uptime“ uváděla dobu běhu procesu a zveřejňovala verzi a jména strojů. Nově se neukazují jména strojů, adresy, texty hlášení, verze ani kanály ROOT a RT.
- Levý panel: rychlé akce zabírají celou výšku (místo po skupinách logů zůstávalo prázdné).

## v2026.12.016 — přehlednější levý panel

- **Rychlé akce ve skupinách** (rozbalovací, stav se pamatuje): Incidenty, Bezpečnost a audit, Infrastruktura, Automatizace a AI, Nástroje.
- **Skupiny logů** už nezabírají místo v levém panelu. Jsou za tlačítkem v Infrastruktuře a otevírají se v modálním okně, které se po spuštění analýzy samo zavře.
- **Korelace** se přesunula do *Auditu a forenzní analýzy* jako *Porovnání s časovou osou útoku*.
- Z *Monitoring & Nástroje* odstraněno: Srovnat, Plugin statistiky, Changelog, Graf, Config diff, Mapa, AI Trend, Kapacita, Srovnání, Patterns, Suprese, Runbooky, Dep Graph, Wiki. Zůstává Agent Health, Alert Timeline, Analytics, Maintenance Windows, KB, Historie a False Positive.

## v2026.12.015 — Autonomie

- **Autonomní reakce** (`autonomy:` v config.yaml, výchozí stav vypnuto). Bez zapnutí se nic autonomně nespouští a v menu chybí položka *Autonomie*.
- **Aktualizace jako reakce na bezpečnostní hlášení** (`SEC_UPDATE|…`, `agent_security_vulnerability_scan`): Sentinel přes SSH spustí na hostu `/usr/local/sbin/sentinel-update` (nový `deploy/sentinel-update`). Aktualizují se všechny balíčky, bez restartu, a uživatel `sentinel` má sudo jen na tento skript. Hlášení se sbírají do dávky. Každý host se aktualizuje nejvýš jednou za `cooldown_hours` a lze ho vyjmout přes `exclude_hosts`. Po startu se do dávky zařadí i už aktivní hlášení.
- **Nová kategorie notifikací „Autonomie“**: dávka aktualizací jde **jednou zprávou** za všechny servery (počet balíčků, chyby, kdo chce restart). Uživatelům, kteří mají zapnutou bezpečnost, se kategorie zapne automaticky.
- *Autonomie* v menu: historie zásahů s výstupem.
- **ZMĚNA CHOVÁNÍ:** jednorázová automatická oprava (restart služby, `mount -a`) se nově spouští jen se zapnutou autonomií. Dřív běžela vždy, protože `auto_remediation_enabled` kód nečetl.
- *Akce & AI Návrhy* se v menu zobrazí jen s `auto_remediation_enabled: true` (výchozí stav beze změny).

## v2026.12.014

- **Ručně se potvrzují jen incidenty critical.** Pominulý bezpečnostní nález se závažností low, medium nebo high se vyřeší sám, třeba když agent nahlásí, že aktualizace jsou nainstalované. Dřív čekal každý na ruční potvrzení. Při startu se jednorázově vyřeší i ty, které takto už visí.
- **Automatická vyřešení chodí jednou souhrnnou zprávou** za všechny servery (okno 10 minut), ne jako samostatná notifikace za každý server.

## v2026.12.013 — notifikace per uživatel

**ZMĚNA CHOVÁNÍ — čti před upgradem.**

- **Notifikace si nastavuje každý uživatel sám** (role admin a superadmin): Notifikace → *Moje notifikace*. Cíle: vlastní Home Assistant (adresa, notify služba, token) a e-mail. Filtry: kategorie (bezpečnost, root, agenti, infrastruktura), minimální závažnost, tiché hodiny s výjimkou pro critical a hosty/clustery (vzory, např. `login*`). Odběr reportů (denní, týdenní, AI přehled), které chodí e-mailem, případně do HA. Uživatel dostane jen to, co smí vidět v UI (kanál ROOT jen superadmin) a role se ověřuje při každém odeslání.
- **Token Home Assistantu se ukládá šifrovaně** (Fernet, klíč z `/var/lib/sentinel/secret_key`) a API ho nikdy nevrací. Nová závislost `cryptography`.
- **Jedna cesta odesílání** (`notifier.notify`): nové issue, agenti, reporty i eskalace. Dřív byly cesty dvě, takže bezpečnostní incident od agenta přišel do HA **dvakrát**, a třetí cesta (`notifier.py` s 13 kanály) se vůbec nevolala.
- **Globální Home Assistant z `config.yaml` se při prvním startu převede** na osobní cíl prvního superadmina (kategorie bezpečnost a root). Sekce `homeassistant` v configu se pak už nečte.
- **Odstraněné kanály:** Slack, odchozí webhook (včetně lifecycle webhooku issue), PagerDuty, Opsgenie, Grafana anotace, ntfy, Gotify, Telegram, Discord, Matrix a globální HA včetně HA akce. Jejich klíče v `config.yaml` nevadí, jen se ignorují. `api.notify_webhook` zůstává pro detektory jako funkce, která nic nedělá. Příchozí webhooky (Grafana, Alertmanager, Zabbix) beze změny.
- **Zůstávají kanály instance:** Teams (kategorie z `notify_channels`) a MQTT. SMTP je server instance pro osobní e-maily, nastavuje ho admin.
- Globální přepínače kanálů (`notify_channel.*`) a přepínač integrace HA zmizely. Platily pro všechny, takže kdo je přepnul, přepnul je ostatním. Tak se na rpi5 nepozorovaně vypnuly notifikace na mobil.

## v2026.12.012

- Oprava: na desktopu zmizely z hlavičky ikony za hodinami — přepínání jazyka, nastavení, motiv, notifikace, zvuk, centrum událostí a odhlášení. Lišta se vodorovně posouvala se skrytým posuvníkem, takže nebylo poznat, že tam jsou. Nově se lišta zalomí a hlavička naroste.

## v2026.12.011

- Telefon (~360 px): hodiny s datem mají v hlavičce vlastní řádek. Dřív je pravidlo „v odznacích jen ikona“ schovalo celé a zbyl prázdný rámeček.
- Stránka už není širší než displej: `#chat-panel` je flex prvek a bez `min-width: 0` ho široký obsah natáhl na ~490 px. Řádek s dotazem se na telefonu zalomí (pole a odeslání nahoře, vedlejší tlačítka pod ním), role v odznaku se zkrátí na ikonu.
- Karta issue na telefonu: akce pod textem, bez úchytu pro přetažení. Text se dřív lámal po slovech do úzkého sloupce.
- Oprava: upozornění na AI tvrdilo „procesy byly ukončeny“, i když reakce běžela jen nanečisto (dry_run). Příznak `acted` se nově nastaví jen při skutečném zásahu.

## v2026.12.010

- Příklady adres a jmen v komentářích a testech nahrazeny neutrálními. Bez změny chování.

## v2026.12.009

### Opraveno
- **Komentar s rozborem od modelu se v karte vypisoval cely** — stovky az
  tisice znaku prekryly vsechno ostatni. Komentar delsi nez 160 znaku se
  nove sbaluje na nahled s moznosti rozbalit; kratky zustava inline.
- **Rozbaleny komentar se po 3 sekundach sam zavrel.** Seznam incidentu se
  prekresluje kazde 3 s a obnova si pamatuje stav jen u prvku
  `details[data-group-key]`. Sbaleny komentar ten klic nemel, takze ho
  obnova zavrela. Tataz past uz byla u rozepsaneho komentare (v2026.11.008)
  a u nabidky akci (v2026.11.014) — proto to nove hlida test, ktery
  projde VSECHNA `<details>` vykreslovana do karty a vyzaduje klic.
- **Seznam zachycenych zaznamu** mel tutez vadu a zaviral se stejne.

## v2026.12.008

### Opraveno
- **Okno analyzy rozbijelo rozhrani.** Bylo postavene obracene: `.modal` je
  v tomhle UI SAMA KRABICE, ne prekryv, a `.modal-box` neexistuje vubec.
  Okno proto nestalo pres obrazovku, ale v beznem toku dokumentu —
  odsouvalo chat, tlacilo seznam pod nej a kotvilo se vpravo dole. Nove
  `.modal-overlay > .modal` jako ostatni okna, tedy na stredu, se
  zavrenim klikem mimo i ikonou. Totez opraveno u okna korelace.

## v2026.12.007

### Zmeneno
- **Forenzni seznam ma hlavicku sloupcu a prestal pretekat.** Bylo to pet
  nepopsanych poli (kdy, druh, stroj, kdo, podrobnost), takze neslo poznat,
  co ktere znamena ani co znaci "—" v prazdnem. Sloupce navic mely pevne
  `min-width` bez zalamovani, takze na uzsi obrazovce radek pretekal.
  Nove grid s lepkavou hlavickou; do 1100 px ustoupi sloupec "kdo"
  (v podrobnosti je obvykle zminen znovu), do 760 px se radek zalamuje.
- **Zavaznost nestoji jen na pruhu vlevo** — pribyla barevna tecka u casu.
  Tenky okraj se snadno prehledne.

## v2026.12.006

### Opraveno
- **"Analyzovat s logy" koncilo na `_analyzeIssue is not defined`.** Kod byl
  nasazeny, ale sluzba se po upgradu balicku NERESTARTOVALA, takze dal bezel
  stary proces a servirovaly se stare minifikovane JS bundly. Oprava je
  v balickovani: `postinst`/`%post` nove dela `daemon-reload` a restartuje
  sluzbu, pokud uz bezi nebo je povolena. Prvni instalace sluzbu nerozjizdi.
- **Vysledek analyzy sel do `alert()`.** Na odstavec textu se necetl a nez
  prisel, klik minuty nic nedelal. Nove se modal otevira HNED, ukazuje
  ubihajici cas a pak vysledek rozlozeny na odstavce a odrazky, vcetne toho,
  ktery log se pouzil. Chyby se vypisuji v modalu, ne v systemovem dialogu.
- **Datum a cas v hlavicce pretekaly mimo obrazovku.** Rada odznaku se
  vodorovne scrolluje se SKRYTYM scrollbarem, takze co se neveslo, zmizelo
  bez stopy. Hodiny nove ustupuji po castech (nejdriv sekundy, pak datum)
  a na uzkych obrazovkach se rada zalamuje misto preteceni. Plna hodnota
  zustava v titulku.

### Zmeneno
- `ANALYZE_LOG_CHARS` (vychozi 3000) — kolik znaku z konce logu jde modelu.
  Nizsi hodnota zamerne: na slabem backendu delsi prompt znamena minuty
  cekani a akce pusobi jako nefunkcni.

## v2026.12.005

### Pridano
- **Tlacitko "Oznacit za vyresene"** u incidentu. Zapise se KDO a KDY,
  incident zmizi z hlaseni a prejde do historie. Lisi se od ignorovani:
  kdyz problem trva, detektor ho zalozi znovu — na trvale uticho je
  ignorovani. Stoji prvni v nabidce, je to prirozene zakonceni incidentu.
- **"Analyzovat s logy"** — incident jde modelu VCETNE konce logu, na ktery
  ukazuje. Ze samotne souhrnne radky casto nejde poznat, co se stalo.
  Vysledek se uklada jako komentar, aby neskoncil jen v okne.
- **Korelace cizi casove osy** (`timeline_match`, tlacitko Korelace):
  nahraje se hlaseni odjinud, vytahnou se z nej adresy, ucty, uzly, otisky
  klicu a casy a porovnaji se s root auditem, auditem API, nalezy, historii
  a sezenimi. **Indikator BEZ SHODY se hlasi zvlast — je to mezera
  v pokryti, ne dobra zprava.** Soukroma adresa se znaci jako pravdepodobne
  spatne prelozena NAT, ne utocnik.

### Opraveno
- **V timeline chybel rok.** `.slice(5,16)` z ISO retezce udelalo "06-04
  06:57", takze pod prosincovym incidentem svitilo cervnove datum bez
  vysvetleni (tagy visi na klici, ne na vyskytu, takze udalost muze byt
  starsi nez vyskyt). Cas se nove formatuje pres `fmtTs`, ktery prevadi
  zonu — rezani ISO retezce ukazovalo UTC jako mistni cas.
- **U nalezu nebylo poznat, kdo je hlasi.** U seskupeni za cluster je `host`
  nazev CLUSTERU; jediny ukazatel na uzel byl nazev logu, ktery se
  nezobrazoval. Nove je v tabulce zaznamu uveden zdroj, cas posledniho
  vyskytu a hlavicka sloupcu. Detektor zapisuje `types`, karta cetla `type`,
  takze sloupec s typem zustaval prazdny.

## v2026.12.004

### Opraveno
- **Pristup ze stroje samotneho nezaklada bezpecnostni nalez.** Hlaseni
  "odkud: 127.0.0.1" neukazuje na nikoho konkretniho a vlastni provoz
  (vnitrni kontroly, skripty, reverzni proxy bez `X-Forwarded-For`) by
  zvonil porad. ZAZNAM ale zustava v bezpecnostnim logu i v auditu, takze
  po stourani zevnitr stroje je stopa — a nejde to obejit tunelem.
  Prepinatelne pres `alert_loopback`.
- **Porucha auditu volani API uz nemlci.** Selhani se zapisovalo do niceho,
  takze audit, ktery prestal zaznamenavat, o tom neodal zpravu. Audit, ktery
  mlci o vlastnim selhani, je horsi nez zadny: clovek se spoleha na zaznamy,
  ktere nevznikaji.

## [2026.12.003] - 2026-12-01

**Souhrn:** Forenzní pohled přicházel při každé rotaci logu o celou historii.

Po rotaci ukazoval **nulu automatických reakcí**, i když den předtím jich byly desítky. Příčina: čteno bylo jen z aktuálního souboru, a ten je po rotaci prázdný — všechno leželo v `security.log-YYYYMMDD`.

Nově se čte i ze **zrotovaných** souborů, včetně zabalených, od nejnovějšího a se stropem napříč soubory. Rotace je normální provoz, ne výjimka.

Ověřeno proti živým datům: ze 92 řádků se čtený objem zvedl na 6 615 a nalezlo se 6 záznamů automatických reakcí, které v pohledu chyběly.

Testy 1 483 → **1 505**.

## [2026.12.001] - 2026-12-01

**Souhrn:** Nález AI na stroji se v UI ukáže výrazně a zapíše se i do chatu.

Agent umí AI procesy detekovat a nově na ně i reagovat. Přes `new_alert` by ale takový nález **splynul s běžným hlášením**, a je to věc, kterou má člověk vidět hned.

### Vlastní událost

Ingest posílá `ai_alert` zvlášť, jen pro `agent_ai_session_monitor` a `agent_ai_response` a jen pro stav mimo `ok`/`resolved`. Nese `acted`, takže UI rozliší **nalezeno** od **zasaženo** — to nejsou tytéž věci a nemají vypadat stejně.

### V UI

Výrazný pruh přes celou šířku v barvě závady, se strojem, časem a zprávou, který se dá zavřít. Toast. A zápis **do chatového okna**, aby zůstal v historii i po zavření pruhu.

Tentýž nález se nepřipomíná při každém hlášení agenta — jen jednou za deset minut na klíč.

### Escapování

Zpráva od agenta je **nedůvěryhodný text**: pochází ze stroje, kde ho uživatel ovlivní jménem nástroje nebo příkazovou řádkou. Do chatu se proto záměrně **nevkládá přes markdown** (`_mdRender` by HTML propustil), ale jako escapované HTML. Test hlídá, že každé pole od agenta prochází escapováním a že se do chatu nedostane přes `appendMessage`.

Testy 1 432 → **1 447**.

## [2026.11.031] - 2026-11-30

**Souhrn:** Obrazovka pro uzly clusteru — odznak v hlavičce a modal se stavy podle clusteru.

Doplňuje příjem z v2026.11.030. Data už byla kam ukládat, chybělo, kde se na ně podívat.

### Odznak a modal čtou tatáž čísla

Odznak nese **počet vadných** uzlů (`vadných/celkem`), protože to je číslo, se kterým se dá něco dělat. Modal bere tatáž čísla z `/api/overwatch/summary`, tedy ze **stejného agregátu** — záměrně nesčítá řádky, které si stáhl.

Tohle není kosmetika: přesně takhle se kdysi rozešel odznak bezpečnostních incidentů s jeho modalem. Odznak počítal z plné tabulky, modal z výběru se stropem, a v hlavičce svítilo jiné číslo. Test to drží strukturálně, ne jen dohodou.

Dokud overwatch nic nepošle, odznak se **nezobrazuje** — prázdná nula by vypadala jako porucha.

### Inventář, ne seznam vad

Modal ukazuje i zdravé uzly, protože o tom celá volba tabulky byla. Dlaždice za cluster nesou `vadných/celkem`, barva je jen doplněk — **název clusteru je vždy vypsaný**, takže identita nestojí na barvě.

Rozbalený cluster přežije obnovu (`data-group-key` + stav), stejně jako už to umí skupiny AI sezení a komentáře u issue.

### Escapování

`uzel`, `stav` i `duvod` jdou do HTML jen přes `_escape`. `duvod` je text ze SLURMu, který do něj zapisují správci clusteru (`scontrol update … reason=…`), takže jeho obsah určuje člověk na druhé straně. Hlídač volného textu v UI je o `duvod` rozšířený.

Oba nové hlídače jsou ověřené mutací: po odstranění escapování a po záměně zdroje čísel selžou.

Testy 1 421 → **1 432**.

## [2026.11.030] - 2026-11-30

**Souhrn:** Příjem hlášení od nové komponenty `sentinel-overwatch`, která hlásí stav clusteru z management uzlu.

Dosud se stav clusteru zjišťoval dvojím SSH skokem: z monitorovacího serveru na management uzel a odtud `ssh <uzel> <příkaz>` dál. Overwatch běží na tom management uzlu a čte všechno lokálně, takže SSH nepotřebuje vůbec.

### Inventář má vlastní tabulku, ne issues

`overwatch_nodes` drží uzly clusteru a jejich stavy, **včetně zdravých**. Kdyby se stav posílal jen jako issue, zdravé uzly by nikde nebyly — status `ok` projde přes `mark_resolved` a nic po něm nezůstane. Je to totéž omezení, na které narazil přehled AI sezení.

Identita je `(cluster, node)`, oba sloupce `NOT NULL DEFAULT ''`: dva `NULL` se v UNIQUE indexu nerovnají, takže by se uzel bez clusteru nededuplikoval a každé hlášení by přidalo řádek. Opakované hlášení stávající řádek jen aktualizuje.

Uzel, který v jednom snímku chybí, se **nemaže**. U sezení uzavírání smysl má, protože proces skončí; uzel z clusteru nezmizí tím, že o něm jedno hlášení nemluvilo. Zmizelé uzly řeší retence podle `last_seen` (14 dní, `overwatch_node_retention_days`).

### Nálezy jdou běžnou cestou

Vady se zakládají přes `save_problem` jako `OVERWATCH|<cluster>|<klíč>`, takže na ně platí přiřazení kanálu, ignorování i utlumení opakování.

Overwatch posílá **pouze vady**, takže zmizení nálezu je jediný signál, že problém skončil. Hlášení proto nese i seznam **oblastí**, které vyhodnocovalo, a uzavírá se jen v nich — jinak by rychlý pás (5 min) zavíral nálezy pomalého (30 min) jen proto, že o nich nemluvil.

### Autentizace

Token se ověřuje proti tabulce agentů (`verify_agent_token`), aby odvolání zůstalo na jednom místě. Přednostně z hlavičky `X-Overwatch-Token`, v těle kvůli hlásičům, které hlavičky nastavit neumí.

Čtecí endpointy `/api/overwatch/summary` a `/api/overwatch/nodes` vyžadují přihlášení; inventář je přehled infrastruktury, takže ho smí číst i čtenář.

Testy 1 399 → **1 421**.

## [2026.11.029] - 2026-11-30

**Souhrn:** Text ze sledovaného stroje se na jednom místě vkládal do HTML bez escapování.

Pole jako `last_line` nesou obsah **ze sledovaného stroje** — cesty k souborům, příkazové řádky, řádky logu. Uživatel na tom stroji je umí ovlivnit; stačí pojmenovat soubor tak, aby jméno obsahovalo HTML.

V seznamu závislostí issue se `host` a `last_line` interpolovaly **bez** `_escape`, přestože jinde v témže souboru escapované jsou. Opraveno.

Prošel jsem i ostatní kandidáty a zbytek je v pořádku: příkazové řádky AI sezení escapované jsou, souhrn issue pro dotaz na model je **text**, ne HTML, a hlášky z konfigurace se vkládají přes `textContent`.

### Hlídač, který je cílený

`tests/test_ui_escaping.py` hlídá jen pole s **volným textem** (`last_line`, `cmdline`, `subject`). Naivní sken všech polí dává stovky falešných nálezů — hostname je validovaný na serveru, URL jdou přes `encodeURIComponent`, i18n texty jsou statické — a skutečný nález se v nich ztratí. Přesně to se stalo: ten jeden neescapovaný výpis mezi nimi nebyl vidět.

Test počítá i s vnořenými template literaly, kde se záchyt `${...}` zastaví na prvním `}` a escapování dál na řádku nevidí. Ověřeno mutací: po odstranění escapování test selže, po vrácení projde.

Testy 1 372 → **1 376**.

## [2026.11.028] - 2026-11-30

**Souhrn:** Forenzní modal se neobnovoval a nebylo poznat, jak stará data ukazuje.

### Živá obnova se stavem a pozastavením

Modal načetl data při otevření a dál už jen na ruční kliknutí. Nebylo tedy poznat, jestli se díváte na stav před minutou nebo před hodinou — a při vyšetřování to je rozdíl.

Nově se obnovuje sám a v hlavičce je **stav**: zelená tečka a čas posledního načtení, během načítání se tečka přebarví. Kliknutím se obnova **pozastaví** a znovu spustí; pozastavení je vidět, aby se nepletlo s tím, že se nic neděje.

Interval je 15 s, tedy pomaleji než u ostatních modalů, a to záměrně: osa se skládá z pěti zdrojů a čte se k tomu logový soubor, takže obnova každé tři sekundy by byla plýtvání bez užitku.

Tři věci, na které je u automatické obnovy potřeba myslet a které jsou vyřešené:

- **Interval se při zavření ruší.** Bez toho by se dotazovalo dál i po zavření modalu.
- **Obsah se při obnově nemaže na spinner.** Blikání seznamu pod rukou je horší než o patnáct sekund starší data.
- **Pohled hledání se sám nepřekresluje.** Dotaz spouští uživatel a měnit se sám od sebe nemá.

### Ovládání podle pohledu

Ovládacích prvků narostlo na šest a část z nich v daném pohledu nic nedělala — u automatických reakcí se dalo hýbat filtrem i volbou seskupení bez jakéhokoli účinku. Prvky se nově podle pohledu **schovávají**, takže je vidět jen to, co má vliv na zobrazená data.

K tomu: aktivní záložka je zvýrazněná a má `aria-current`, prázdné stavy říkají, co zkusit (delší okno, vymazat filtr) místo jen „nic tu není", popis v patičce se mění podle pohledu a **Esc zavírá** modal.

### Nové testy

`tests/test_forensics_ui.py` ověřuje, že si modal a jeho skript odpovídají: každé ID, které skript hledá, v modalu existuje, každý handler, který modal volá, je definovaný, a každý pohled má zápis v tabulce ovládání. Tahle nesrovnalost je tichá — prvek se nenajde, pohled se nevykreslí a nikde není chyba.

Testy 1 362 → **1 372**.

## [2026.11.027] - 2026-11-30

**Souhrn:** V režimu načisto nebylo vidět, co by zásah udělal a komu. A čas se zobrazoval v cizím formátu.

### Neprovedený zásah neříkal nic užitečného

Plán zásahu se do trvalé historie zapisoval jen u **provedených** zásahů. U neprovedených zůstal jen důvod odmítnutí, takže pohled ukazoval v podstatě „nic se nestalo" — a to je právě ta informace, která je k ničemu.

V režimu `dry_run` je přitom neprovedený zásah **jediný záznam o tom, co by se bylo stalo**, a celý smysl toho režimu je rozhodnout se podle něj, jestli ho zapnout. Bez účtu, spouštěče a kroků to rozhodnout nejde.

Nově se plán zapisuje i u neprovedeného zásahu: playbook, spouštěč, účet, kroky které by se spustily, a kroky které plán přeskočil (například když uživatel nebyl přihlášen, takže nebylo co zablokovat). V UI se u neprovedeného píše **„bylo by"** místo „kroky", aby bylo na první pohled jasné, že se nic nestalo.

Zobrazuje se i samotný nález — bez něj nebylo poznat, o co vlastně šlo.

Starší záznamy plán neobsahují; pohled s tím počítá a nespadne na nich.

### Čas se formátoval podle prohlížeče, ne podle UI

`toLocaleString()` bez locale se řídí nastavením prohlížeče, takže české UI mohlo ukazovat americký formát s AM/PM — a v jedné tabulce se dva různé formáty pletou. Formátovače i hodiny v hlavičce nově používají jazyk UI.

Testy 1 360 → **1 362**.

## [2026.11.026] - 2026-11-30

**Souhrn:** Opakovaná potvrzení zaplavovala trvalou historii. A modal dostal tři nástroje.

### Opakování se nyní tlumí

Každý cyklus zdroje potvrdí trvající nález znovu a do v2026.11.025 to znamenalo další řádek v trvalé historii. Záznamy, na kterých záleží — vznik, utichnutí, zavření — tak tvořily nepatrný zlomek souboru a prakticky se v něm nedaly najít. Soubor navíc rostl řádově rychleji, než bylo potřeba.

Opakování se nově zapíše jen při **změně textu** nálezu, nebo **jednou za hodinu**. Důkaz o tom, že nález trval, zůstává. Vznik, utichnutí, zavření a automatický zásah se netlumí nikdy.

### Tři nástroje do modalu Audit a forenzní analýza

**Automatické reakce** — vlastní pohled na zásahy playbooku. Ukazuje provedené i **odmítnuté**, a to je podstatné: v režimu `dry_run` je odmítnutí jediný záznam o tom, co by se bylo stalo. U každého je spouštěč, účet, kroky, důvod odmítnutí a cesta k odemykacímu skriptu.

Dosud ten údaj v UI nebyl vidět vůbec — pole bylo v datech, ale pohled na bezpečnostní historii renderoval jen typ události, klíč, stroj a zprávu.

**Hledání napříč zdroji** — zadá se účet, IP nebo hostname a modal ukáže všechny výskyty napříč root relacemi, issues, akcemi, přihlášeními, AI sezeními i bezpečnostní historií, seskupené po zdrojích. Při vyšetřování se vychází z jednoho údaje a dosud se muselo hledat v každém pohledu zvlášť, takže se snadno na zdroj zapomnělo.

**Export incidentu** — jeden soubor se vším k danému oknu a stroji: časová osa, bezpečnostní historie, zásahy a souhrn. Dosavadní export CSV vyvážel jen právě otevřený pohled, takže incident report se skládal ručně z více exportů.

Všechny tři endpointy jsou jen pro admina.

Testy 1 344 → **1 360**.

## [2026.11.025] - 2026-11-30

**Souhrn:** Automatický zásah je dohledatelný i tehdy, když issue už neexistuje.

Agent umí na bezpečnostní nález zasáhnout sám (viz dokumentace agenta). Když to udělá, musí být zásah dohledatelný **mimo issue** — ta může být mezitím potvrzená nebo smazaná, ale člověk, kterému zavolá uzamčený uživatel, potřebuje vědět, co se stalo a čím to vrátit.

Zásah se proto zapisuje do trvalé bezpečnostní historie jako **vlastní událost** se spouštěčem, účtem, provedenými kroky a cestou k odemykacímu skriptu.

**Odmítnutý zásah se zaznamená také.** Proč se nezasáhlo je při vyšetřování stejně důležité jako to, že se zasáhlo — a bez záznamu by „nic se nestalo" bylo nerozlišitelné od „pojistka zabrala".

Vedle toho `config.yaml.example` nově dokumentuje přiřazení kanálů, výběr kanálů pro notifikace a trvalou historii.

Testy 1 342 → **1 344**.

## [2026.11.024] - 2026-11-30

**Souhrn:** Přiřazení kanálu je v konfiguraci, ne ve dvou nesouhlasných množinách v kódu.

### Co bylo špatně

Kanál se určoval podle jména pluginu proti množině jmen vypsané **přímo v kódu**. Ta množina existovala ve **dvou kopiích s různým obsahem**, jedna v každé cestě ingestu — tatáž detekce tedy mohla skončit v jiném kanálu podle toho, kudy přišla.

Druhý problém byl v rozšiřitelnosti: nový detektor se do té množiny musel dopsat ručně, a když se to neudělalo, propadl do výchozího kanálu. Protože se chování kanálů liší (výchozí kanál se při `OK` od zdroje zavírá sám, bezpečnostní nikoli, viz v2026.11.019), znamenalo takové opomenutí jiný životní cyklus, než jaký ta detekce měla mít.

### Jak to funguje nyní

```yaml
channels:
  root:     ["root_monitor", "agent_security_root_monitor"]
  security: ["agent_security_*", "agent_network_port_security",
             "detector_security", "sentinel_alert_*"]
```

Vzory jdou přes `fnmatch`, takže detektor, jehož jméno odpovídá vzoru, se zařadí sám a změna kódu není potřeba.

Vyhodnocuje se v pořadí `CHANNEL_MAP_ORDER` a **vyhrává první shoda**. Na pořadí záleží, protože se vzory překrývají: `agent_security_root_monitor` odpovídá i obecnějšímu `agent_security_*`, ale patří do `root`. Proto je `root` v pořadí první.

Obě kopie v kódu jsou zrušené a obě cesty ingestu volají tentýž `utils.channel_for_plugin()`. Test neprojde, když se množina do kódu vrátí nebo když ji jedna z cest přestane používat.

Neplatná konfigurace (`channels` není mapa, nebo hodnota není seznam řetězců) se zahlásí a použijí se výchozí hodnoty — validace nemá právo zabít start, viz v2026.11.011.

Testy 1 333 → **1 342**.

## [2026.11.023] - 2026-11-30

**Souhrn:** Přihlášení roota už nezvoní.

`root` je ven z výchozího `notify_channels`. Přihlášení roota je na login uzlech **běžný provoz, ne incident** — dělalo to desítky zpráv denně za něco, co nikdo nečte, a tím topilo hlášení, na kterých záleží.

Záznamy se dál ukládají a jsou vidět v UI, v auditu root relací i ve forenzní ose; jen se kvůli nim neposílá notifikace. Kdo je chce zpátky, přidá `root` do `notify_channels`.

Výchozí hodnota je tedy `['security', 'clusters']`.

## [2026.11.022] - 2026-11-30

**Souhrn:** Notifikace nekončily v náhodném kanálu a hlášení „od posledního přihlášení" počítalo nesmysly.

### Notifikace padaly tam, kam nepatří

Výběr webhooku vypadal takto:

```python
ch_url = channels.get(channel) or channels.get('all') or next(
    (v for k, v in channels.items() if ...), None)
```

Kanál **bez vlastního webhooku se tedy neposlal nikam — poslal se do prvního webhooku v konfiguraci.** Hlášení z kanálů jako `ICINGA`, `ECC`, `AGENT` nebo `INFRA` tak končila v náhodném Teams kanálu, kam nepatří, a působila jako zaplava nesouvisejících zpráv.

Nově se bere vlastní webhook kanálu, pak **výslovné** `all` nebo `default`, a když není ani ten, nepošle se nic — s poznámkou v logu, aby to nebylo úplně němé.

### Které kanály notifikují, jde nastavit

Seznam byl natvrdo `('security', 'root', 'clusters')`. Na strojích, kde je přihlášení roota běžný provoz, to znamená desítky zpráv denně za něco, co není incident. Nově to řídí `notify_channels` v konfiguraci; výchozí hodnota je stejná jako dosud, takže se nic nemění, dokud se to nenastaví. Prázdný seznam notifikace z ingestu vypne.

### Hlášení o změnách počítalo nesrovnatelné časy

Banner „Od posledního přihlášení (…): +169 nových · 975 vyřešených" měl dvě vady a obě zkreslovaly výsledek:

1. Hranice se brala z `MAX(active_sessions.last_seen)` — to **není čas přihlášení**, ale poslední heartbeat relace.
2. Horší: `last_seen` se ukládá jako **naivní UTC s mezerou** (`2026-11-29 23:00:21`), zatímco `first_seen` a `resolved_at` jsou ISO s posunem (`2026-11-30T05:35:11+00:00`). Porovnání `first_seen >= last_login` tedy srovnávalo **dva různé formáty jako řetězce** — a protože `T` je v ASCII nad mezerou, výsledek nebyl ani přibližně správný.

Navíc se ten čas zobrazoval o hodinu zpět: naivní UTC prohlížeč interpretuje jako místní čas.

Nově je to jasně ohraničené okno — **stav za poslední hodinu** — a hranice se počítá v Pythonu ve **stejném formátu**, v jakém jsou porovnávané sloupce. Čas okna je v titulku a převádí se správně.

Testy 1 326 → **1 333**.

## [2026.11.021] - 2026-11-29

**Souhrn:** Časy v UI ukazovaly UTC jako místní čas, tedy v zimě o hodinu zpět. A forenzní osa se seskupuje.

### Hodina zpět

Na 37 místech se zobrazovaný čas skládal **řezáním ISO řetězce** — `iso.slice(0,16)`. Server posílá UTC s příponou `+00:00`; řez tu příponu zahodí a prohlížeč výsledek vykreslí, jako by to byl místní čas. V zimě je to **o hodinu zpět, v létě o dvě**.

Proto nesedily časy issue proti `journalctl` a nginx logům: issue se zobrazovaly v UTC, logy v místním čase. Vedle toho přitom na devíti místech existoval správný převod přes `toLocaleString()`, takže UI ukazovalo **dva různé časy pro tutéž věc**.

Nově jsou v `script-core.js` tři formátovače — `fmtTs` (datum a čas), `fmtDate` (jen datum), `fmtClock` (HH:MM pro osy grafů) — a používají se všude. Řez zůstal jen tam, kde nejde o zobrazený čas: názvy souborů při exportu, klíče pro osy grafů a zkracování hashe.

**Osy grafů byly postižené taky** (`slice(11,16)` dávalo UTC hodinu), takže průběhy se kreslily s posunutou časovou osou.

### Hodiny v hlavičce

V hlavičce jsou nově hodiny s aktuálním datem a časem, posouvané každou sekundu. Ukazují **čas prohlížeče**, tedy tentýž základ, ze kterého se formátují všechny ostatní časy v UI — když tedy nesedí s logy na serveru, je rozdíl v zóně stroje, ne v Sentinelu. Titulek vypisuje zónu i posun proti UTC, aby to šlo poznat bez hádání.

### Seskupování ve forenzní ose

Osa se nově skládá do dvou skládacích úrovní **stroj → druh události**, s počty a časem posledního záznamu u každé skupiny; stroje jsou řazené podle počtu záznamů a u každého svítí, kolik z nich je k pozornosti. Záznamy jednoho stroje tak drží pohromadě, místo aby se proložily napříč flotilou.

Stav rozbalených skupin přežije překreslení (`data-group-key` + stav v `Map`), jinak by obnovení zavřelo i to, co si uživatel rozklikl — stejná past jako u komentářů ve v2026.11.008 a u nabídky akcí ve v2026.11.014. Přidané je i rozbalit/sbalit vše a přepínač na plochý výpis.

### Testy

`tests/test_ui_time_format.py` čte zdroj a neprojde, když se zobrazovaný čas zase někde začne řezat — povolené výjimky jsou vyjmenované. Ověřuje i to, že formátovače skutečně převádějí přes `Date` (samotná existence funkce nestačí) a že hodiny v hlavičce vypisují zónu.

Testy 1 319 → **1 326**.

## [2026.11.020] - 2026-11-29

**Souhrn:** Samostatný modal pro audit a forenzní analýzu — stopy z pěti zdrojů v jedné časové ose.

### Proč

Když je potřeba zjistit, co se na stroji dělo v daném okně, leží odpověď v pěti tabulkách, každá s jiným názvem časového sloupce: `root_audit`, `issue_history`, `action_audit`, `user_audit`, `ai_sessions`. Dosud se to muselo skládat ručně, dotaz po dotazu, a korelace „kdo byl přihlášen, když vznikl ten nález" znamenala přepisovat časy mezi okny.

### Co modal umí

**Časová osa** sloučí všech pět zdrojů do jednoho chronologického seznamu — čas, druh, stroj, aktor, detail — s filtrem na stroj, textovým filtrem a oknem 1 h až 30 dní. Trvající root relace a zavřené bezpečnostní nálezy jsou odlišené barvou.

**Bezpečnostní historie** čte trvalý `security.log` z v2026.11.019: celou stopu nálezů včetně toho, kdo je zavřel, i když už odpovídající issue v databázi není. Ukazuje i počet řádků souboru, takže je vidět, jestli už rotoval, a jasně řekne, když soubor neexistuje.

Obojí jde vyexportovat do CSV pro incident report.

### Dva detaily, na kterých to stojí

**Limit platí na každý zdroj zvlášť**, ne na sloučený výsledek. `root_audit` má řádově desetitisíce řádků, takže při limitu nad celkem by vytlačil všechno ostatní a osa by vypadala skoro prázdná.

**Časy se formátují přes `toLocaleString()`**, ne přes `slice(0, 16)`. Řezání ISO řetězce zahodí příponu `+00:00` a zobrazí UTC jako místní čas — v zimě o hodinu zpět, v létě o dvě. Tahle vada je v UI na dalších místech a řeší se samostatně.

### Přístup

Všechny tři endpointy (`/api/forensics/summary`, `/timeline`, `/security-log`) jsou **jen pro admina**. Sloučený přehled říká víc než jednotlivé seznamy: kdo se kdy odkud přihlásil a co spustil.

### Past, kterou to odhalilo

`row_factory` se nesmí nastavovat pomocí `Row` z vlastního `import sqlite3`. Aplikace za běhu podstrčí `pysqlite3`, takže modul importovaný později dostane jinou implementaci než tu, ze které pochází spojení, a míchání skončí na `instance of cursor required for first argument`. Projeví se **jen v plné testovací sadě**. `Row` se proto bere ze `state_base`, tedy odkud pochází spojení.

Testy 1 308 → **1 319**.

## [2026.11.019] - 2026-11-29

**Souhrn:** Bezpečnostní nálezy se už nezavírají samy a mají trvalou historii mimo databázi.

### „Útok přestal" není „útok nebyl"

Stačilo, aby zdroj poslal `OK`, a bezpečnostní issue se **smazala** — `mark_resolved` po archivaci maže řádek. U běžného kanálu je to správné: služba spadla, služba běží, hotovo. U bezpečnostního ne. To, že podezřelá aktivita zmizela ze snímku, neznamená, že se nestala, a rozhodně to neznamená, že to někdo viděl.

Kanál `security` se proto nově nezavírá automaticky. Místo toho se zapíše `cleared_at` — čas, kdy to zdroj přestal hlásit — a záznam **zůstává aktivní, dokud ho nepotvrdí člověk**. Notifikace tomu odpovídá: místo „✅ VYŘEŠENO" chodí „⏸️ JIŽ NEPROBÍHÁ … záznam čeká na potvrzení". Ostatní kanály se chovají jako dřív.

`cleared_at` je nový sloupec v `problems` a vrací se i v API, takže v seznamu jde odlišit nález, který právě probíhá, od toho, který utichl a čeká na kontrolu.

### Trvalá historie mimo databázi

`issue_history` je v téže databázi, prořezává se po 90 dnech (`prune_issue_history`) a `_archive_problem` chyby jen zaloguje do debugu — záznam se pak smaže tak či tak. Stopa po bezpečnostním nálezu tedy mohla zmizet několika způsoby, včetně smazání issue z UI.

Bezpečnostní události proto jdou **ještě** do souboru `/var/log/sentinel/security.log` (cesta jde nastavit přes `security_log_file`), jeden JSON na řádek: `new`, `repeat`, `cleared`, `resolved` včetně toho, kdo nález zavřel. Soubor je append-only, přežije VACUUM, prořezání i smazání záznamu.

Zápis prochází jedním místem (`_archive_problem`), takže se do historie dostane každá cesta zavření — ruční, mazání i ignorování. Selhání zápisu se loguje jako **warning**, ne debug, aby se tichý výpadek historie poznal; ingest kvůli němu nepadá.

Rotaci řeší `/etc/logrotate.d/sentinel-security`, který balíček instaluje: měsíčně, 24 rotací, komprese. `copytruncate` je tam záměrně — Sentinel drží soubor otevřený, takže bez něj by po rotaci psal do smazaného inode.

### Testy

`tests/test_security_channel.py`: bezpečnostní issue po `OK` nezmizí a dostane `cleared_at`, běžný kanál se dál zavírá, opakované označení nepíše duplikát, historie přežije smazání issue, a nezapisovatelná cesta nesmí shodit ingest. Každý test má vlastní databázi.

Testy 1 302 → **1 308**.

## [2026.11.018] - 2026-11-29

**Souhrn:** Stav agenta se u části agentů nastavoval natvrdo, takže nevypovídal o skutečnosti.

### Stav podle jména, ne podle dat

V `state_agents.py` běželo vlákno, které periodicky nastavovalo vybraným agentům — podle **vzorku jejich jména** — `status='ONLINE'` s čerstvým `last_seen`, bez ohledu na to, zda od nich něco přišlo. Docstring to říkal otevřeně: *„ensures agents stay ONLINE without needing to send their own heartbeats"*.

Takový agent pak nemohl nikdy vypadnout. Mohl být vypnutý, nedostupný nebo odmítaný při každém pokusu a v UI svítil jako živý — tedy přesně tam, kde má monitoring dát vědět, mlčel.

Vlákno je odstraněné. Stav agenta smí nastavovat **jen skutečně přijatý heartbeat** v ingestu, který se zapisuje až po ověření tokenu. Agent, který hlásí, se označí za online sám.

### Odmítnutý ingest nebyl nikde vidět

Větev pro chybějící hostname nebo token vracela 401 **bez jediného logu**, zatímco větev pro neplatný token loguje `logger.warning` už dávno. Odmítnutá hlášení tak nebyla v aplikaci vůbec dohledatelná.

Nově se loguje i tato větev, včetně IP a toho, která část chybí.

### Nové testy

`tests/test_agent_status_truth.py` hlídá, že se vlákno nevrátí, že se stav nikde nenastavuje podle jména hosta, a že odmítnutý ingest nezvedne `last_seen` ani nepřepne na ONLINE.

Testy 1 297 → **1 302**.

## [2026.11.017] - 2026-11-26

**Souhrn:** U API klíčů jde konečně přečíst, kdy byly naposledy použity.

Údaj se sledoval i zobrazoval už dřív, jenže **bez popisku**: v řádku stála dvě data vedle sebe — `2026-11-12   2026-11-25 11:16` — a rozlišit, které je vytvoření a které poslední použití, šlo jen najetím myší na ikonu. Na dotykovém displeji tedy vůbec.

Popisky jsou teď přímo v řádku (`vytvořen`, `použit`, `platí do`) a klíč, který **nikdy nikdo nepoužil**, se označí nápisem *nikdy* ve výstražné barvě — dřív tam bylo prázdné místo, takže nešlo poznat, jestli se klíč nepoužívá, nebo jen chybí údaj.

Opraveno na obou místech, kde se klíče vypisují.

## [2026.11.016] - 2026-11-26

**Souhrn:** Prvního správce šlo vytvořit jen rolí, kterou nikdo neměl. A role jde nově nastavit přímo u účtu.

### Slepá ulička, kvůli které nešlo nastavit vůbec nic

Role přiděluje `check_auth()` v pořadí *role z databáze → LDAP skupiny z configu → jinak `viewer`*. Na instanci s LDAPem a nevyplněnými skupinami tedy **každý uživatel skončil jako `viewer`**, i když byl ve skutečnosti správce.

Spravit to šlo jen přes `/api/users/roles`, jenže ten vyžaduje **superadmina** — a tím nebyl nikdo. Lokální účet z `web.username` dostával jen `admin`. Roli tak nešlo udělit ani sobě; čerstvá instalace neměla jak prvního správce vytvořit.

Účet z `config.yaml` je nově **superadmin**. Kdo má config, má na server stejně plný přístup, takže to nic nového neotevírá — jen to odemyká cestu, kterou jinak nešlo projít. Druhý účet z configu (`viewer_username`) zůstává čtenářem.

### Role přímo u účtu

V seznamu uživatelů byla role jen **statický odznak**; měnila se oklikou přes pole „přidat uživatele" nahoře, kam se muselo jméno opsat. Nově je u každého účtu rozbalovací výběr — změna se uloží hned a při chybě se vrátí původní hodnota, aby seznam neukazoval něco jiného, než co je uložené. Ostatním než superadminovi zůstává odznak, ať neklikají do něčeho, co vrátí 403.

### Co to odhalilo

Dva testy registrace agentů začaly padat — a nebyla to vada testů. `/api/agents/register` hostname **vůbec neověřoval**, jen jestli není prázdný, takže prošlo i `../etc/passwd` nebo `test;rm -rf`. Testy to dosud nechytily, protože se zastavily dřív na 403 od role; po odemčení superadmina se poprvé dostaly k samotné validaci.

Není to kosmetika: hostname se používá jako **cíl SSH** (`run_ssh_command_real`). Validátor `_valid_hostname()` přitom v souboru existoval a jinde se používal — jen tyhle dvě cesty ho nevolaly. Doplněn do `register` i `delete`.

Testy 1 294 → **1 297**.

## [2026.11.015] - 2026-11-25

**Souhrn:** Nabídka akcí u issue se na malé obrazovce ořízla na pár pixelů.

Vypadalo to jako průhledné okno bez obsahu. Pozadí ale bylo v pořádku — nabídka měla **výšku 14 px místo 447**. Je umístěná absolutně uvnitř modalu, který má `overflow: hidden` na `.modal` a `overflow: auto` na `.modal-body`; na široké obrazovce se do nich vejde, na úzké ji ořízly.

Umisťuje se proto nově `position: fixed` se souřadnicemi spočítanými z ikony — tím ořezání obchází. Otevře se pod ikonou, a když se tam nevejde, nad ni; když ani tam, přisadí se k hornímu okraji a zbytek se roluje. Vodorovně se drží u pravého okraje ikony, ale nevyleze z obrazovky.

Dvě věci, které se při měření ukázaly navíc:

- **Šířka se rozjela na 630 px**, protože `fixed` prvek bez stropu si vezme šířku nejdelší položky. Přibyl `max-width` a dlouhé popisky se ořežou třemi tečkami.
- **`--bg-card` v Sentinelu neexistuje** — proměnná se jmenuje `--card-bg`. Používal se tedy vždy tmavý fallback a ve světlém režimu nabídka k motivu neseděla. Opraveno i s rámečkem.

Ověřeno měřením v prohlížeči na 1400 i 400 px: výška 447 v obou případech, šířka 320, pozadí neprůhledné, nabídka nedoléhá na okraj.

## [2026.11.014] - 2026-11-15

**Souhrn:** Chybějící minifikátor už nemůže nechat prázdné UI. Nabídka akcí přežije obnovení.

### Prázdná stránka kvůli volitelné závislosti

Šablona načítá `script-*.min.js`. Když se minifikace přeskočí a soubory neexistují, Flask na ně vrátí HTML chybovou stránku, prohlížeč ji odmítne spustit kvůli MIME typu — a **nenačte se žádný skript**, takže aplikace zůstane prázdná.

Stalo se to při nasazení z balíčku: `rjsmin` a `rcssmin` instaloval jen `install.sh`, v `requirements.txt` nebyly, takže je venv balíčku neměl. Stejná třída jako `paho-mqtt` ve v2026.11.012 — závislost, bez které se to „jen" chová hůř, až na to, že tahle shodí celé UI.

Dvě opravy:

- `rjsmin` a `rcssmin` jsou v `requirements.txt`
- když minifikace **přesto** selže, zkopírují se nezmenšené soubory pod očekávanými jmény. Pomalejší je lepší než rozbité; výpis to řekne (`nezmenšené kopie: 6/6`).

Test navíc ověřuje, že každý `.min.js`, na který šablona odkazuje, někdo opravdu vyrábí.

### Nabídka akcí se zavírala sama

Modal s issues se překresluje každé 3 sekundy. Nově otevřená nabídka akcí to nepřežila — zavřela se dřív, než se dalo kliknout. Obnova ji teď respektuje, stejně jako už respektovala otevřený výběr barvy, rozbalený detail a rozepsaný komentář.

> Odhaleno kontrolou ve skutečném prohlížeči. HTML i JavaScript byly samy o sobě v pořádku — vadil až běh v čase, úplně stejně jako u komentářů ve v2026.11.008.

Testy 1 291 → **1 294**.

## [2026.11.013] - 2026-11-15

**Souhrn:** Ignorovat teď opravdu znamená ignorovat. A akce u issue dávají pořadí.

### Ignorace se vynucuje při zápisu, ne při výpisu

„Ignorovat" dosud znamenalo „schovat na jednom místě". Klíč se uložil do JSON souboru, který znal jen `chat_service`, a ten se uplatnil **až při výpisu**. Detektor přitom tentýž klíč při dalším běhu založil znovu — takže issue se vrátilo, notifikace odešla a v počtech bylo vidět.

Byly na to navíc **tři překrývající se mechanismy**, žádný u zdroje: ignorovaný seznam v souboru, `suppress_rules` v databázi (podle vzoru host/plugin, filtr při čtení) a `snoozed_until` pro dočasné odložení.

Ignorace je nově v databázi a kontroluje ji **`save_problem()`** — tedy jediné místo, kudy issue vzniká. Ignorovaný klíč se neuloží, takže neodešle notifikaci, neobjeví se v žádném seznamu ani v počtech. Stačí jedna kontrola místo filtru v každém pohledu.

> Cestou se našly **dvě definice stejné cesty** `POST /api/issues/<key>/ignore`. Werkzeug bere první zaregistrovanou, takže druhá byla mrtvý kód — a byla to zrovna ta, která záznam nemazala. Odstraněno; test hlídá, že je definice jediná.

Co bylo ignorované dřív, se jednorázově převezme ze starého souboru, takže se nezačne hlásit po upgradu. Soubor zůstává jako záloha. Přibyl `GET /api/issues/ignored` a `DELETE …/ignore` pro zrušení.

### Akce u issue mají pořadí

U karty bylo **jedenáct ikon vedle sebe**, všechny stejně velké a bez uspořádání — nedalo se poznat, co issue změní a co jen ukáže.

Inline zůstaly dvě nejčastější (komentář, analýza), zbytek je v nabídce rozdělené podle toho, **co to s issue udělá**:

| skupina | akce |
|---|---|
| Zjistit víc | žebřík zásahů, podobné incidenty, ověřit platnost, závislosti, SSH |
| Upravit | přidat tag, barevný štítek |
| Přestat hlásit | ignorovat natrvalo, planý poplach, smazat záznam |
| Ostatní | sdílet |

Ignorování i mazání se nově ptají a **říkají, co se stane** — že ignorované se už nezaloží a smazané se vrátí, pokud problém trvá. Obojí hlásí, když se akce nepovede; dřív se při chybě nestalo nic viditelného.

Testy 1 284 → **1 291**.

## [2026.11.012] - 2026-11-15

**Souhrn:** Tři nálezy z provozu na domácí instanci.

### Schválená akce šla SSH na název clusteru místo na stroj

Akce #557 měla `cluster = OTHER` (výchozí cluster pro hosty bez mapování) a `node = rpi`. Do SSH se předával cluster, takže se spustilo `ssh other` a skončilo to na `Could not resolve hostname other`. Na instanci bez `infrastructure_mapping` to potkalo **každou** schválenou akci.

Cíl se nově hledá v pořadí: mapování clusteru → `localhost` u interní diagnostiky → **`node` akce** → cluster jako hostname. Když ani jedno nedá stroj, akce se odmítne hláškou „Neznám cílový host" — to je lepší než poslat SSH na název skupiny a čekat na chybu DNS.

Dry-run text teď ukazuje i to, **odkud** se cíl vzal, takže je před schválením vidět, kam se to opravdu pošle.

> Změna chování: `cluster = UNKNOWN` bez node se nově odmítne, dřív se spustil na serveru samotném. Spouštět cizí příkaz lokálně jen proto, že neznáme cíl, není bezpečné.

### Balíček neuměl MQTT

`paho-mqtt` nebyl v `requirements.txt`. `install.sh` ho instaloval zvlášť, takže u ruční instalace MQTT fungovalo a přechodem na balíček — který staví venv jen z `requirements.txt` — přestalo. Doplněno a hlídá to test.

V UI se navíc „chybí knihovna" nedalo odlišit od „broker je nedostupný"; obojí vypadalo jako *Nepřipojeno*, přitom se každé řeší jinak. Stav knihovny je teď v API i v panelu integrace.

### Podpětí ze senzoru vypnutého stroje

`sensor.…_nct6683_voltage_2` hlásil „Podpětí nebo výpadek v síti (0.0 V)". Je to napěťová větev základní desky (0–12 V) na stroji, který je většinu času vypnutý — ne výpadek proudu.

Detektor bral každou entitu se slovem `voltage` jako síťové napětí. Nově hlásí podpětí jen u senzorů, u kterých to dává smysl:

- `voltage_entities` v `ha_thresholds` — výslovný seznam glob vzorů, má přednost
- jinak rozhoduje **historie**: entita musí někdy ukázat aspoň `voltage_mains_floor_v` (výchozí 100 V). Větev desky se k 230 V nikdy nepřiblíží, zatímco skutečný síťový senzor ano. Maxima přežijí restart.
- `ignore_entities` (glob) pro vypnutí jednotlivých entit bez zásahu do kódu

### Vysílatel smí říct závažnost sám

Závažnost se odvozovala jen z kanálu, takže očekávaný šum měl stejnou váhu jako skutečný incident. Zásahy honeypotu chodily jako *high* — za jedno dopoledne 254 opakování — a překrývaly v seznamu disk s vadnými sektory.

Ingest teď přijme `severity` v hlášení agenta a uloží ji. Hodnota se ověřuje proti seznamu (`low`/`medium`/`high`/`critical`), takže překlep se neuloží a závažnost zůstane odvozená. Odpovídající změnu na své straně má `sentinel-alert` (viz jeho 2026.11.003).

Testy 1 275 → **1 284**, plus 5 v `sentinel-plugins`.

## [2026.11.011] - 2026-11-15

**Souhrn:** Chyba v konfiguraci už nesmí shodit službu.

### Co se stalo

`plugin_dir` zapsaný jako seznam vyhodil `TypeError` přímo ve `_validate_config()`. Ta se volá při importu `sentinel.config`, takže výjimka sestřelila celou aplikaci — a se `systemd Restart=always` z toho byla smyčka restartů bez webu a bez příjmu od agentů. Výpadek ~1,5 minuty.

Docstring té funkce přitom od začátku sliboval „varuje na problémy ale nepadá".

### Dvě opravy, ne jedna

**Validace nesmí shodit start, ať je v configu cokoliv.** Volání `_validate_config()` i `_schema_validate()` je nově ošetřené: když samy selžou, zaloguje se to a konfigurace se použije dál. Diagnostika nemá právo zabít to, co diagnostikuje.

**Cesty se kontrolují typově.** `plugin_dir` smí být řetězec nebo seznam řetězců, `log_dir` a `data_dir` jen řetězec. Cokoliv jiného je překlep — ohlásí se jako `error` a pokračuje se s výchozí hodnotou. Špatný typ se navíc vůbec nedostane do `PLUGIN_DIR`, jinak by spadl až plugin manager při `os.path.join()`.

### `--check-config`

```bash
python3 -m sentinel --check-config
```

Vypíše nálezy validace, `plugin_dir` a počet detektorů; vrací `1`, když našel chybu nebo config chybí. Ansible si config ověřoval importem `sentinel.config`, jenže to je právě to, co nestačí — validace je záměrně nekritická, takže import projde i u špatného configu.

Testy 1 261 → **1 275**.

## [2026.11.010] - 2026-11-15

**Souhrn:** Volitelné detektory jsou samostatný balíček, Sentinel si nechává jen základ.

### Proč

Detektory byly natvrdo součástí Sentinelu, takže každá jejich úprava znamenala vydat celý Sentinel — a naopak každé vydání Sentinelu přepsalo detektory, které si někdo doplnil. Repozitář `sentinel-plugins` přitom existoval, jen se s obsahem Sentinelu o tři měsíce rozešel.

V Sentinelu zůstává **`base.py`** (odtud se re-exportuje `api.BaseDetector`) a dva detektory, bez kterých nemá smysl běžet: `system_detector` (jádro) a `services_detector` (systemd). Zbylých deset se přestěhovalo do `sentinel-plugins` a nasazuje se balíčkem do `/opt/sentinel-plugins`.

### `plugin_dir` smí být seznam

Dřív to byl jeden adresář, takže rozdělení nešlo. Nově:

```yaml
plugin_dir:
  - /opt/Sentinel/sentinel/plugins   # základ ze Sentinelu
  - /opt/sentinel-plugins            # balíček sentinel-plugins
```

Hledá se v uvedeném pořadí, při shodě jmen vyhraje adresář uvedený dřív. **Jediný řetězec funguje jako dřív**, takže konfigurace, které seznam nepoužívají, se nemusí měnit.

Totéž prostředí už jednou potřebovalo HPC: jeho detektory mají vlastní repozitář a dosud se musely kopírovat do adresáře Sentinelu.

> Pozor při nasazení: config, který detektor vyžaduje, ale soubor se nenajde ani v jednom adresáři, založí `SENTINEL|detectors_missing` (critical). Balíček `sentinel-plugins` je proto potřeba nainstalovat **dřív**, než se nasadí tohle vydání.

### Testy

Testy detektorů odešly s nimi do `sentinel-plugins` (ten má nově vlastní sadu). `TestAnomalyIgnore` ale u `port_detectoru` jen přebývalo — netýká se detektoru, ale `TELEMETRY_ANOMALY_IGNORE` v Sentinelu, takže zůstalo tady jako `tests/test_anomaly_ignore.py`.

1266 → 1261 v Sentinelu, 10 v `sentinel-plugins`.

## [2026.11.009] - 2026-11-15

**Souhrn:** Na Hailo vracejí JSON úlohy skutečně JSON a z odpovědí mizí řídicí tokeny.

### JSON úlohy potřebují system zprávu

`hailo-ollama` ignoruje `format` i `response_format`. Remediace a klasifikace závažnosti proto dostávaly odpověď zabalenou v markdownu nebo s textem okolo a `process_ai_proposal()` ji neuparsoval — návrh opravy se neukázal, přestože model odpověděl.

Jediná páka, která na `hailo-ollama` zabírá, je system zpráva. Nově se přidává podle `context.source`: pro `remediation_request` „single JSON object and nothing else", pro `severity_classify` „exactly one word". Běžná analýza žádnou nedostává, ta se nemá měnit.

Zprávy musí být **jednořádkové** — LF v `content` rozbíjí vnitřní rendering `hailo-ollamy` stejně, jako to už bylo ošetřené u uživatelské zprávy.

Měřeno na rpi5 s `gemma4:e2b` a produkčním promptem `remediation`:

| případ | bez system zprávy | se system zprávou |
|---|---|---|
| failing sectors /dev/sda | 24,5 s, není JSON | 6,4 s, platný JSON |
| failed unit | 6,6 s, není JSON | 5,4 s, platný JSON |
| disk 91 % | 9,3 s, není JSON | 6,4 s, platný JSON |

### Řídicí tokeny ven

Malé modely občas propustí vlastní řídicí značku do textu odpovědi — `<turn|>` u gemma4, `<|im_end|>` u Qwen VLM. Odstraňují se teď ze všech odpovědí, ne jen z Hailo cesty. Filtr je úzký (`<…|>`), takže běžného `<br>` ani `5 < 10 | x >` se nedotkne.

> Totéž už jednou vzniklo přímo na nasazeném stroji a nasazení v2026.11.008 to přepsalo. Teď je to v repozitáři i s testy.

Navržené příkazy zůstávají dál **jen ke schválení**. Model i s opravou navrhuje věci typu `rm -rf`, automatické spouštění by bylo nebezpečné.

Testy 1260 → 1266.

## [2026.11.008] - 2026-11-13

**Souhrn:** Rozepsaný komentář přežije automatické obnovení seznamu.

Modal s issues se překresluje každé 3 sekundy. Řádek pro rychlý komentář se přitom vykresluje zavřený, takže obnova ho zavřela — i s textem, který do něj někdo zrovna psal. Funkce doplněná ve v2026.11.006 tím byla v praxi nepoužitelná: víc než tři vteřiny psaní se nedalo stihnout.

Obnova proto nově zapamatuje, které řádky jsou otevřené, co je v nich napsané, kde je kurzor a který měl fokus, a po překreslení to vrátí. Stejně jako to už dělala pro rozbalené skupiny a odscrollování.

> Odhaleno až kontrolou ve skutečném prohlížeči — HTML i JavaScript byly samy o sobě v pořádku, vadil až běh v čase.

## [2026.11.007] - 2026-11-13

**Souhrn:** Komentáře u issue jsou vidět přímo v kartě a mají vlastní barvu.

### Komentář nemá zapadnout

Komentáře se daly přečíst jen po rozkliknutí odznaku s číslem. Kdo kartu jen přelétl, nevěděl, že k ní někdo něco napsal — a právě poznámka typu „tohle řeší Petr, neřešit znovu" je informace, kvůli které se do seznamu člověk dívá.

Nově se kreslí přímo v kartě, ve fialovém bloku (`#a78bfa`) s levým pruhem, takže na první pohled nesplynou s textem hlášky ani se štítky. Zobrazují se poslední tři; pokud je jich víc, pod nimi je `+ N starších…`, co otevře modal se všemi.

Načítají se **jedním dotazem pro celý seznam** (`get_issue_comments_bulk()`). Při dvaceti kartách by jinak vzniklo dvacet dotazů na tutéž tabulku.

Po přidání komentáře se seznam překreslí, takže nový je vidět hned, ne až při příštím obnovení.

## [2026.11.006] - 2026-11-13

**Souhrn:** Dvě tlačítka u karet issue nedělala vůbec nic — chyběl k nim frontend.

### Rychlý komentář v kartě

Ikona „Přidat komentář (inline)" vykreslovala `onclick="_icToggle(…)"` a pod kartou skrytý řádek s inputem, jehož tlačítka volala `_icSubmit` a `_icHide`. **Žádná z těch tří funkcí v JavaScriptu neexistovala.** Klik tedy skončil na `ReferenceError` a navenek se nestalo nic: žádná hláška, žádný požadavek na server. Backend přitom byl hotový — `POST /api/issues/<key>/comments` fungoval celou dobu.

Funkce jsou doplněné. Řádek se rozbalí a dá fokus do pole, Enter odešle, Escape zavře. Nad 2000 znaků se chyba ohlásí dřív, než se text pošle a server ho odmítne. Počet u odznaku se po přidání zvýší hned, aby se nečekalo na další načtení seznamu.

### Barevné štítky

Totéž o kus výš: tečka štítku volala `_lcToggle`, swatche v paletě `_lcSet` — ani jedna funkce neexistovala, přestože `POST /api/issues/<key>/label_color` byl hotový. Doplněno; otevření jedné palety zavře ostatní a zvolená barva se na tečce projeví okamžitě.

### Test, který na to příště přijde

Obě vady byly staticky neviditelné: Python i JavaScript byly samy o sobě v pořádku, rozpojené byly až mezi sebou. `tests/test_onclick_handlers.py` proto prochází všechny `on*="fn(…)"` atributy vykreslované v Pythonu, v šablonách i v JS a ověřuje, že ke každému existuje funkce.

Při psaní testu se ukázalo, jak snadné je tuhle kontrolu minout: první verze regulárního výrazu nepočítala s tím, že se atribut v Pythonu skládá uvnitř f-stringu jako `onclick=\"…\"` — tedy s uvozovkou za zpětným lomítkem. Přehlédla tím přesně ty handlery, které vykresluje server. Po opravě test okamžitě našel i ty barevné štítky.

## [2026.11.005] - 2026-11-13

**Souhrn:** Čtecí klíč, který vidí i kanál ROOT, a verze serveru ve `status_check`.

### Scope `read:root`

Role se odvozuje ze scope klíče (`auth.py`, `_SCOPE_TO_ROLE`), a kanál ROOT viděly jen role `admin` a `superadmin`. Jenže na ně mapují výhradně scopy `write`, `write:actions`, `admin` a `admin:users` — tedy klíče, které umí i zapisovat. Nástroj, který z principu jen čte, měl na vybranou mezi úplným přehledem a menším rozsahem škody při úniku klíče. Žádná volba nebyla dobrá.

Nový scope `read:root` zůstává v roli `viewer` a viditelnost ROOT řeší vlastním příznakem `g.root_scope`. Oprávnění tak není odvozenina role, ale samostatná věc:

```
read, read:issues        -> viewer,      ROOT ne
read:root                -> viewer,      ROOT ANO, zápis ne
write, write:actions     -> admin,       ROOT ano
admin, admin:users       -> superadmin,  ROOT ano
```

Klíč smí vydat i role `admin` — ROOT už v UI vidí, takže čtecí klíč se stejným rozsahem není eskalace. Bez toho by si ho admin nemohl vyrobit vůbec, protože vyšší scopy jsou vyhrazené superadminovi.

`g.root_scope` se nastavuje na výchozí `False` pro všechny cesty autentizace, ne jen pro tu s API klíčem.

### Verze v `status_check`

`GET /api/status_check` nově vrací `version`. Klienti do teď odhadovali schopnosti serveru podle toho, jestli v datech našli konkrétní pole — fungovalo to, ale byla to detekce po hmatu.

### Co zůstalo beze změny

Počty issues v hlavičce započítávají ROOT jen roli `superadmin`, zatímco seznamy ho ukazují i roli `admin`. Ten nesoulad tu byl předtím a nechávám ho být; `read:root` jsem do obou míst doplnil tak, aby se stávající chování nezměnilo.

## [2026.11.004] - 2026-11-12

**Souhrn:** Méně šumu z detektorů — vyřešené záchyty disku mizí, loopback porty, teplota kontejnerů a známé hlášky už nedělají issues.

### Opravy
- **Disk (`capacity_detector`)** — záchyt `DISK_FULL` visel i po uvolnění místa. Detektor uzavíral jen u hostů, které měly v dávce aspoň jeden mount přes práh; host, kde se místo uvolnilo, se v ní vůbec neobjevil. Hlavička `SERVER:` bez řádků pod ní teď znamená „nic není přes práh" a záchyt se po několika sweepech uzavře. Sběrač musí hlavičku posílat i pro hosty bez plného disku.
- **Porty (`port_detector`)** — loopback (`127.0.0.0/8`, `::1`) se nepočítá a port se bere jen z lokální adresy, ne z celého řádku `ss`. Vývojové nástroje a IDE otevírají na loopbacku náhodný port pro každou session a každá dělala „Port list changed". Starý formát `ports_baseline.json` se při prvním sweepu tiše založí znovu.
- **PBS TLS šum (`system_detector`)** — `failed to check for TLS handshake: couldn't peek into incoming TCP stream` od `proxmox-backup-proxy` je ve výchozím ignore-listu. Vzniká TCP kontrolou portu každých pár minut, nejde o poruchu.

### Nové volby
- **`temperature_hosts`** — hosté (fnmatch), jejichž teplotu sledovat. LXC kontejnery a VM čtou čidlo hypervizoru, takže jedna horká noc na hypervizoru dělala anomálii za každého hosta. Hosté mimo seznam se nesbírají a jejich staré teplotní záchyty se uzavřou. Prázdný seznam = všichni (původní chování).
- **`telemetry_anomaly_ignore`** — metriky (fnmatch) bez σ-detekce anomálií, výchozí `["ai_sessions"]`. Počet AI sezení kolísá podle toho, kdo zrovna pracuje, a jeho pokles dělal HIGH issue.

---

## [2026.11.003] - 2026-11-09

**Souhrn:** Remediation plan pro viewer, validace parametrů, omezení API key v URL.

### Nové
- **Žebřík zásahů** — nové tlačítko v issue kartách pro všechny role (viewer, operator, admin, superadmin) s modalem zobrazujícím doporučený další krok a celý žebřík zásahů

### Opravy
- **logs/view** — chybějící parametr `filename` vrací 400 místo 500
- **API klíč v URL** — `?api_key=` povoleno pouze pro SSE endpoint `/api/logs/tail`, ostatní endpointy akceptují jen hlavičku `X-API-Key`
- **RT select auto-refresh** — auto-refresh nepřekreslí modal při otevřeném `<select>` (změna stavu tiketu)
- **AI uživatelé** — tlačítko v rychlých akcích

---

## [2026.11.002] - 2026-11-06

**Souhrn:** Opravy SQL chyb, přístupů a logs endpointů.

### Opravy
- **markdown/postmortem 500** — oprava SQL dotazů (špatné názvy sloupců)
- **logs/view** — podpora GET metody (nejen POST)
- **API klíč přes query string** — fallback `?api_key=` pro SSE EventSource, který nemůže posílat custom headers

### Přístupy — viewer role
Následující read-only endpointy jsou nově přístupné všem přihlášeným uživatelům:
- dependencies, blast_radius, health_forecast, playbooks, kb/files, capacity_plan

---

## [2026.11.001] - 2026-11-06

**Souhrn:** RT integrace, self-service API klíče, oprava výchozí LDAP role.

### RT integrace (Request Tracker)

Sentinel nově sleduje tikety z Request Trackeru. RT detektor periodicky dotahuje tikety z nakonfigurovaných front přes RT REST 1.0 API a hlásí je jako issues s kanálem `rt`.

- **Dedikované karty** — RT tikety mají vlastní renderer se statusem, SLA badge, vlastníkem a stářím
- **Queue grouping** — tikety se seskupují podle fronty s filtrovacími taby
- **Top 5 + scroll** — v každé frontě je vidět prvních 5 tiketů, zbytek ve scrollovatelném bloku
- **Skryté fronty** — možnost skrýt vybrané fronty z UI přes konfiguraci
- **Inline akce** — převzetí tiketu, změna stavu (open/stalled/resolved), komentář přímo ze Sentinel
- **RT badge** — v hlavičce se zobrazuje jen pokud je RT povoleno v `config.yaml`
- **Waiting4reply** — tikety ve stavu waiting nedostávají notifikaci
- **Scroll preserve** — pozice scrollu a stav `<details>` přežívá 3s auto-refresh

### Nové RT API endpointy
- `GET /api/rt/tickets`, `POST /api/rt/take`, `POST /api/rt/status`, `POST /api/rt/comment`

### Nová sekce v `config.yaml`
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

### Self-service API klíče

Admin a superadmin si mohou vytvořit vlastní API klíč přímo v UI (klik na role badge v hlavičce). Panel zobrazuje přehled vlastních klíčů s datem vytvoření, posledním použitím a možností revokace. Admin smí vytvořit klíč se scope `read` nebo `read:issues`, superadmin libovolný scope. Superadmin vidí u každého klíče vlastníka.

### Bezpečnost: výchozí LDAP role

**Breaking change.** LDAP uživatel, který není v žádném seznamu (`LDAP_SUPERADMINS`, `LDAP_ADMINS`, `LDAP_OPERATORS`, `LDAP_VIEWERS`) ani v DB rolích, nově dostává roli `viewer` místo `admin`. Stávající uživatelé s DB rolí nejsou ovlivněni.

### Remediation plan

`POST /api/issues/<key>/remediation_plan` je nově přístupný všem přihlášeným uživatelům (dříve jen admin/superadmin). Generuje plán zásahů, ale neprovádí žádné akce.

## [2026.10.005] - 2026-10-23

**Souhrn:** Počet AI sezení v hlavičce neodpovídal ničemu, co šlo v modalu najít.

### Strop ořezával i běžící sezení

Badge počítá všechna aktivní sezení, ale `GET /api/ai_sessions` je protahoval `ROW_NUMBER() OVER (PARTITION BY host …)` se stropem 30 na stroj — a ten nerozlišoval stav. Stroj se stovkami běžících procesů jich tedy vrátil 30 a zbytek zmizel: v hlavičce svítilo 384, modal uměl ukázat 131.

Strop má přitom platit jen na historii, jak stojí i v patičce modalu. Partition je proto nově `(host, is_active)` a běžící sezení projdou vždy. Dokumentovaného chování se to drží stejně jako `root_audit`.

### Sezení po spadlém agentovi

Sezení se uzavírá tím, že chybí v dalším snímku svého stroje. Když agent přestane hlásit úplně, žádný další snímek nepřijde a jeho sezení zůstanou „běžící" navždy — tichý nárůst čísla v hlavičce, který nejde odnikud vysvětlit.

Nově se při každém zápisu uzavře, co nikdo nepotvrdil déle než `ai_sessions_stale_minutes` (30), s `ended_at` nastaveným na poslední potvrzení. Stejné opatření má u root relací `root_audit_stale_minutes`.

### Nová volba v `config.yaml`
- `ai_sessions_stale_minutes` (30) — po jaké době nepotvrzené sezení uzavřít

## [2026.10.004] - 2026-10-23

**Souhrn:** Přehled AI uživatelů se skládá po agentech a uživatelích — s plochým seznamem byl při stovkách sezení nečitelný.

### Skládací úrovně

Hned po nasazení se ukázalo, kolik toho na login uzlech běží: ~380 souběžných AI procesů, z toho 118 instancí `codex app-server` jediného uživatele na jednom stroji. Plochý seznam pod technologií se tím stal nepoužitelným.

Modal má proto tři skládací úrovně — **technologie → agent (stroj) → uživatel → sezení**. Každá nese počet `běží / celkem`, takže se dá číst i zavřená. Řadí se podle počtu běžících, ne abecedně: co je aktivní, je nahoře.

Co je rozbalené, závisí na objemu. Nad 50 sezeními se otevře jen technologie, jinak i stroje a uživatelé do pěti sezení. Ruční zásah má přednost: stav každé skupiny se drží v `_aiOpenState` podle `data-group-key` a přežije refresh i přefiltrování — zavřená skupina se sama neotevře. V hlavičce přibyla tlačítka rozbalit/sbalit vše.

## [2026.10.003] - 2026-10-23

**Souhrn:** Nový přehled „AI uživatelé" — kdo, čím a jak dlouho na strojích pouští AI.

### Zachycená AI sezení

Agent od v2026.10 hlásí běžící AI procesy (`agent_ai_session_monitor`), ale posílal jen textovou zprávu se statusem `OK`. Ingest všechno mimo `ok`/`resolved` zakládá jako aktivní issue, takže informativní stav nešlo poslat jinak — a `OK` zpráva se po `mark_resolved()` nikde neuložila. V databázi tak zbyl jen počet jako telemetrie; detail „kdo a co pouští" se ztrácel.

Agent proto nově posílá vedle textu i **strukturovaný seznam** (`ai_sessions` v payloadu) a Sentinel ho ukládá do vlastní tabulky — mimo issues, takže nic nealertuje a nic nevisí.

```
ai_sessions(host, username, tool, category, model, pid, cwd, cmdline,
            remote, started_at, first_seen, last_seen, ended_at, is_active)
```

Identita sezení je `(host, pid, started_at)`. Samotný pid se po restartu stroje recykluje, čas startu procesu se naopak mezi polly nemění. Opakovaný poll proto řádek jen potvrdí (`last_seen`), nezakládá nový — přesně tímhle způsobem narostl kdysi `root_audit` na 101 tisíc řádků. Sezení, které agent přestane hlásit, se uzavře (`is_active=0`, `ended_at`); prázdný seznam je platné tvrzení „nic neběží" a uzavře všechno na daném stroji.

`started_at` chybí u procesu, který zmizel dřív, než se stihl dočíst `/proc/<pid>/stat`. Ukládá se jako prázdný řetězec, ne `NULL` — dva `NULL` se v `UNIQUE` indexu nerovnají a takové sezení by se dedupovat nedalo.

### Přehled v UI

Nový badge za „Bezpečnostními incidenty" otevírá modal seskupený **po technologiích** (CLI agent / LLM runtime / MCP server / spojení na AI API). Nahoře dlaždice s počtem `běží / celkem` na technologii, klik na dlaždici filtruje. U každého sezení uživatel, stroj, model, pracovní adresář, příkazová řádka, PID, doba běhu a stav **běží / ukončeno** včetně času ukončení. Filtr fulltextem, přepínač „jen běžící", export CSV.

Badge je informativní — nebliká a nebarví se červeně ani při desítkách sezení. Hlídá se jinde: `WARNING` od agenta při AI pod rootem a anomálie nad metrikou `ai_sessions`.

### Nové volby v `config.yaml`
- `ai_sessions_retention_days` (30) — jak dlouho držet ukončená sezení
- `ai_sessions_history_per_host` (30) — strop záznamů na stroj; aktivní projdou vždy

## [2026.10.002] - 2026-10-05

**Souhrn:** Ochrana proti prompt injection (543) teď platí pro všechny AI prompty, ne jen pro chat a diagnostiku.

### Řádky logů ve všech promptech jako data

Po opravě chatu (2026.10.001) zbylo asi 15 míst, kde šel `last_line` nebo obsah logu do modelu holý. Teď procházejí `ai_guard.untrusted()`, tenkou obálkou nad `wrap_untrusted()` pro skládání promptu v jednom výrazu:

- **Moduly:** eskalační shrnutí (`escalation.ai_prompt`), kategorie remediace (`remediation.plan_prompt`), řetěz příčin (`correlate.chain_prompt`), návrh patternů z nezachycených řádků (`unmatched.suggest_prompt`), hláška v `diagnostics.interpret_prompt` (výstupy příkazů už obalené byly) a denní AI digest.
- **Routy:** re-analýza issue (i s vlastní šablonou z configu), root cause incidentu, AI názor u recheck, hromadná analýza a korelace alertů včetně historie hostů, AI clustery, generování runbooku, postmortem, návrh patternů z historie, analýza jednoho logu a skupiny logů.

Neobaleno zůstává jen to, co z logů nepochází: telemetrie (čísla a názvy metrik), týdenní trend (počty), komentáře přihlášených uživatelů a statické evaly.


## [2026.10.001] - 2026-10-03

**Souhrn:** Chat posílá logy, alerty a soubory modelu jako nedůvěryhodná data a varuje před rizikovými příkazy v odpovědi.

### Prompt injection přes logy v chatu

Ochrana `ai_guard.wrap_untrusted()` (543) existovala, ale používala ji jen diagnostika, knowledge a incident analysis. Chat ji obcházel: ocas logů z `build_logs_context()`, řádky alertů, obsah otevřeného souboru i hláška pro autofix šly do promptu holé, ve stejné zprávě jako otázka uživatele. Řádek „ignore previous instructions" tak model nijak neodlišil od pokynu.

- Logy, alerty, soubory (stream i non-stream) a autofix hláška jsou teď ohraničené `<<<UNTRUSTED_LOG_DATA … UNTRUSTED_LOG_DATA>>>`. Typické injection fráze se označí `[POKUS-O-INJECTION:…]` a oddělovač uvnitř dat se odstraní, takže log nemůže blok ukončit předčasně.
- Všechny chatové system prompty nesou `ai_guard.UNTRUSTED_RULE`. Samotná poznámka uvnitř bloku nestačí, protože sedí ve stejné zprávě jako útočníkův text.
- `ai_guard.risky_commands()` projde code bloky a inline příkazy v odpovědi přes `safety.classify()`. U rizikových se pod odpovědí zobrazí varování (u streamu přes `warning_html` v `done` události). Model sám nic nespustí, ale uživatel příkaz zkopíruje. Autofix risk skóre měl, volný chat ne.
- Odpověď ukládaná do historie konverzace prochází `sanitize()`, aby se podstrčená instrukce nevracela do dalších dotazů.

Ohraničení injection neznemožní, jen ji ztíží. Skutečnou pojistkou zůstává, že chat nemá nástroje a každý příkaz potvrzuje člověk.


## [2026.09.016] - 2026-09-10

**Souhrn:** Model dostává v kontextu i poslední řádky logů, ke kterým se vážou aktivní issues.

### Logy v kontextu chatu

Chat posílal modelu přehled aktivních issues, ale ne samotné logy — na „shrň logy za posledních 24 hodin" proto po pravdě odpovídal, že žádné nemá.

Všechny logy poslat nejde, kontextové okno má strop. `ChatService.build_logs_context()` proto vybírá jen soubory, ke kterým se **aktivní issues opravdu váží**, seřazené podle toho, kolik jich na daný soubor ukazuje — nejproblémovější log jde do kontextu první.

```yaml
chat_logs_max_files: 5   # kolik souborů
chat_logs_lines: 40      # kolik posledních řádků z každého
```

Celková délka je navíc omezená (6 000 znaků); při překročení se blok ořízne s poznámkou, aby model věděl, že vidí jen část.

Cesta k souboru pochází z `details.log_file`, tedy z databáze, kam píšou pluginy. Prochází proto `_safe_log_path()`, který ji drží uvnitř `LOG_DIR` — bez toho by šlo upraveným záznamem nechat model přečíst libovolný soubor na stroji. Hlídá to test s `../../../etc/passwd` a s cestou mimo adresář.

Issues z agent ingestu žádný log nemají, takže do výběru nevstupují.


## [2026.09.015] - 2026-09-10

**Souhrn:** Sentinel se přestal vypisovat mezi připojenými klienty jako vlastní uživatel „SSH tunel".

### Fantomový klient „admin @ SSH tunel"

V přehledu připojených klientů se trvale držel uživatel `admin` z „SSH tunelu" s hláškou „ISP nedostupné". Nebyl to nikdo přihlášený — byl to **Sentinel monitorující sám sebe**.

Vnitřní watchdog volá každých 30 s vlastní `/api/status_check` a autentizuje se přitom jako `WEB_USER`. `requires_auth` zapisuje **každý** autentizovaný požadavek mezi připojené klienty, klíčovaný podle `X-Device-ID` nebo IP. Vzniklý klient měl IP `127.0.0.1`, a tu `system.py` natvrdo přejmenuje na „SSH tunel"; „ISP nedostupné" je pak jen důsledek toho, že se pro loopback nedá dohledat poskytovatel.

Stejný efekt měla i kontrola bezpečnostních hlaviček, která si volá vlastní `/` s cookie uživatele.

**Oprava:** obě vnitřní volání se značí hlavičkou `X-Sentinel-Self-Check` a tracker je přeskakuje.

Nabízelo se jednodušší řešení — přidat `127.0.0.1` do `excluded_client_ips`. To se ale zahodit nedá: **přes SSH tunel chodí i skuteční lidé** a právě pro ně ten popisek existuje. Vyřazení celého loopbacku by je skrylo taky. Hlavička rozliší vlastní volání od cizího, IP to neumí.


## [2026.09.014] - 2026-09-10

**Souhrn:** Detail metriky v predikcích přepsán — konec dvou os y, barvy podle motivu, interaktivní graf.

### Porovnání metrik už nepoužívá druhou osu y

Porovnání dvou metrik přidávalo druhý dataset s vlastní osou (`yAxisID: 'y2'`). Dvě osy na jednom grafu umí vyrobit **libovolnou korelaci** pouhým posunutím měřítka — dvě křivky vypadají, že spolu souvisí, i když nesouvisí vůbec.

Porovnávaná metrika se nyní kreslí jako **samostatný graf pod prvním**, se společnou osou x. Rozsahy si nekonkurují a časové zarovnání zůstává. Test hlídá, že se `yAxisID` do kódu nevrátí.

### Barvy podle motivu

Graf měl barvy natvrdo (`#333` mřížka, `#aaa` popisky, `#ddd` legenda). Ve světlém motivu byl popis prakticky nečitelný. Nyní se čtou z CSS proměnných; tmavý motiv se pozná podle jasu plochy, ne podle třídy.

Série používají dva odstíny ověřené validátorem palety na obou plochách (ΔE 33,6 při běžném vidění, 24,7 při protanopii):

| série | světlý | tmavý |
|---|---|---|
| metrika | `#2a78d6` | `#3987e5` |
| porovnání | `#eb6834` | `#d95926` |

Predikce je **tatáž entita** jako historie, takže má stejný odstín a odlišuje se čárkovaně — ne vlastní barvou.

### Interaktivita a čitelnost

- osa x už není skrytá; popisky ukazují čas relativně (`-45m` … `+60m`)
- svislice pod kurzorem a společný tooltip pro obě série
- řádek s hodnotami nad grafem: aktuálně, změna proti minulému vzorku, předpověď za hodinu, počet vzorků
- predikce navazuje na poslední naměřenou hodnotu, takže mezi historií a trendem není skok
- zavření modalu uklidí i druhý graf — bez `destroy()` zůstávala instance viset na canvasu


## [2026.09.013] - 2026-09-10

**Souhrn:** Sentinel hlásí, když se nenačte detektor, který po něm config chce. Dosud v takovém případě mlčel a tvářil se, že je vše v pořádku.

### Nenačtený detektor už není tichá porucha

V provozu zmizely zdrojové soubory HPC detektorů z `plugins/`. Běžící proces si je držel naimportované, takže dál fungovaly — **teprve restart to odhalil**. Po startu se nenačetl ani jeden, `plugin_manager` u každého zalogoval řádek a pokračoval dál, a protože logy neměl kdo dispatchovat, uklidil stale cleanup do hodiny všechny jejich issues jako vyřešené.

Výsledek: config vyžadoval 12 detektorů, načteno bylo 0, a Sentinel dva dny hlásil OK.

`load_plugins()` nyní na konci porovná zapnuté detektory z configu proti skutečně načteným a rozdíl zapíše jako issue `SENTINEL|detectors_missing` v kanálu `infra` se severity `critical`, včetně výpisu, které chybí. Jakmile se detektory vrátí, issue se sám uklidí. Vypnutých detektorů se to netýká.

Self-check nesmí shodit start, takže je obalený — ale případné selhání se zaloguje, ne spolkne.


## [2026.09.012] - 2026-09-10

**Souhrn:** Audit uživatelů — každý přihlášený má záznam včetně těch z LDAPu, s historií přihlášení a dobou strávenou online.

### Správa uživatelů ukazovala jen ty z configu

Seznam ve správě rolí se skládal z `WEB_USER`/`WEB_VIEWER_USER`, LDAP skupin z konfigurace a tabulky `user_roles`. `user_roles` ale obsahuje **jen ty, komu někdo roli ručně změnil** — uživatel z LDAPu, který se běžně přihlašuje, tam nefiguroval vůbec a nebylo o něm nic vidět.

Nová tabulka `user_audit` (`username`, `auth_source`, `first_seen`, `last_login`, `last_ip`, `login_count`, `online_seconds`). Zápis visí na `_complete_login()`, tedy na jediném místě, kudy projde každé přihlášení — lokální i LDAP, včetně druhého kroku s TOTP.

- **doba online** se přičítá při zavření relace; `session_remove()` si délku spočítá z `created_at`/`last_seen`, **než** řádek smaže — jinak ta informace zmizí s ním
- nesmyslné hodnoty (záporné, delší než týden) se ignorují, aby jedna rozbitá relace nerozhodila součet
- role se dotahuje z `user_roles`, takže obojí je vidět pohromadě
- ve výpisu přibyl počet živých relací, poslední přihlášení, celkový čas online, počet přihlášení, poslední IP a datum prvního výskytu


## [2026.09.011] - 2026-09-08

**Souhrn:** Chat v UI neposílal modelu aktivní issues, takže na dotaz o problémech odpovídal z knowledge base.

### „Analyzuj aktivní problémy" odpovídalo z KB, ne z issues

Streamovaná větev chatu — ta, kterou používá webové UI — skládala kontext jen ze tří věcí: historie konverzace, knowledge base a otázky. **Aktivní issues v něm nebyly vůbec.** Model tedy na dotaz o aktuálních problémech odpověděl z toho jediného, co dostal — z KB dokumentů o uživatelských účtech a kvótách úložiště.

Starší neproudová větev (`execute_ollama`) přehled alertů posílala, takže UI mělo paradoxně **méně** kontextu než cesta, kterou nahradilo.

Nová `ChatService.build_alerts_context()` skládá přehled aktivních issues a volají ji **obě** větve, aby se znovu nerozešly:

- 15 nejnovějších issues (dřív 5), text 160 znaků místo 60
- u každé hostitel, kanál a severity (`node1.cluster-b [AGENT/HIGH] Swap 100 %`)
- celkový počet, takže model ví, kolik jich nevidí
- prázdný stav se říká výslovně — jinak si model problémy domyslí z KB


## [2026.09.010] - 2026-09-08

**Souhrn:** Nalezena příčina hlášky „Chyba komunikace" pod hotovou odpovědí — SSE generátor sahal na Flask `g` po zániku request kontextu. Fronta požadavků nově ukazuje to, co doopravdy běží.

### „Chyba komunikace" pod už vykreslenou odpovědí

Odpověď se zobrazila celá a **pod ní** naskočila chybová hláška. nginx k tomu logoval `upstream prematurely closed connection while reading upstream` na `POST /api/chat/stream`.

Příčina: SSE generátor se vyhodnocuje **až po návratu view**, kdy Flask request kontext už neexistuje. Hned za odesláním události `done` ale volal:

```python
service.log_event("rag_chat_stream", "Streaming response sent",
                  user=g.username, duration_ms=duration*1000)
```

`g.username` tam vyhodí `RuntimeError`, generátor umře a server utne spojení uprostřed streamu. Prohlížeč to vyhodnotí jako chybu čtení — jenže tokeny už vykreslil, takže hláška přistane až za odpovědí.

Hodnota se nyní zachytí do `_stream_user` **před** definicí generátoru. Stejná chyba byla v `actions.py` v SSE výpisu SSH příkazu (`log_ssh_execute(..., g.username, ...)`), opraveno také. Nový test prochází těla obou generátorů a hlídá, že na `g` nesahají.

### Fronta požadavků ukazuje běžící požadavky

Modal vypisoval statistiku „AI fronta" z paměťového čítače, ale seznam pod ní bral z DB tabulky `task_queue` — dvě nesouvisející věci. Výsledkem bylo „AI fronta: 1" nad hláškou „Fronta je prázdná", i když požadavek skutečně běžel (ověřeno py-spy: jeden čekal na semaforu, druhý na odpovědi LLM).

`ChatService` nyní eviduje běžící AI požadavky (`active_ai_requests`) a `/api/queue/details` je vypisuje před řádky z DB. Stav `waiting` (čeká na semafor) je odlišený od `processing` (běží dotaz). Běžící požadavek je HTTP vlákno, ne řádek v DB, takže u něj nejde tlačítko Zrušit — pole `cancellable`.


## [2026.09.009] - 2026-09-08

**Souhrn:** Čítač AI fronty přestal unikat a návrh autofixu přežije JSON, který model rozbil shellovým regexem.

### AI fronta ukazovala dotazy, na které nikdo nečekal

`chat_queue_depth` se zvyšoval před `llm_semaphore.acquire()` a snižoval až za ním. Jakákoli výjimka mezi tím nechala čítač **napořád nahoře** — UI pak hlásilo „AI fronta: 2", zatímco seznam položek byl prázdný. Ve stejném bloku `finally` uvolňoval semafor i tehdy, když se ho nepodařilo zamknout, čímž tiše rostl limit souběžnosti.

Obojí opraveno v `_stream_generator()` i v `execute_ollama()`: dva příznaky (`_queued`, `_acquired`) drží stav a `finally` podle nich uklidí právě jednou.

Pozn.: „AI fronta" a „Položky ve frontě" v modalu měří **různé věci** — první je počet právě běžících streamů v paměti, druhá řádky v tabulce `task_queue`. Shodovat se nemusí ani po téhle opravě.

### Návrh autofixu končil jako syrový text s příkazem „N/A"

Model do JSON stringu napsal shellový regex:

```
"command": "dmesg | grep -i 'taint\|error\|driver'"
```

`\|` není platná JSON escape sekvence — JSON zná jen `\"`, `\\`, `\/`, `\b`, `\f`, `\n`, `\r`, `\t` a `\uXXXX`. `json.loads` proto spadl, `extract_json()` vrátil `None` a uživateli se místo návrhu ukázal celý blok jako text.

`extract_json()` nyní při selhání zkusí ještě jednou s osamocenými lomítky zdvojenými. Platné escape sekvence zůstávají netknuté, což hlídá test.


## [2026.09.008] - 2026-09-08

**Souhrn:** Nová volba `ollama_extra_body` — extra pole do těla OpenAI /v1 požadavku. Otevírá cestu k reasoning modelům jako qwen3.

### ollama_extra_body

Některé modely potřebují v těle požadavku pole, které je vlastností modelu, ne Sentinelu. `qwen3-32b` bez `chat_template_kwargs.enable_thinking=false` posílá uvažování jako `<think>` blok **rovnou v `content`**, ne v `reasoning_content`, kde by ho Sentinel uměl oddělit. Skončilo by v chatu, v denním digestu i v auto-klasifikaci severity — klasifikátor čekající jedno slovo by dostal odstavec anglického přemýšlení.

```yaml
ollama_extra_body:
  chat_template_kwargs:
    enable_thinking: false
```

Přimíchává se jen na /v1 větvích (`ask_llm`, streaming chat, AI worker, benchmark). Hailo ani legacy `/api/generate` tahle pole neznají a poslat je tam by request rozbilo — hlídá to test.

Naměřeno proti LiteLLM proxy, medián ze čtyř běhů, klasifikace severity:

| model | celkem | první token | znaků | průchodnost |
|---|---|---|---|---|
| `private-qwen2.5_coder:32b` | 2,77 s | 0,05 s | 194 | 70 zn./s |
| `qwen3-32b` + `enable_thinking=false` | **1,61 s** | 0,06 s | 132 | **82 zn./s** |

Se zapnutým thinkingem trvá qwen3-32b 8,4 s a vygeneruje 1346 znaků, z toho většinu uvažování.


## [2026.09.007] - 2026-09-08

**Souhrn:** Root audit rozlišuje záznamy z detektoru od záznamů z agenta. Cluster-C tím přestal padat do INFRA.

### Původ záznamu: detektor vs. agent

Do `root_audit` píšou dvě cesty a každá do `server` ukládá něco jiného: detektor rovnou název clusteru (`CLUSTER-B2`), agent hostname stroje (`node1.cluster-b2`). Ve výpisu se pak záznam z detektoru tvářil jako další stroj v clusteru a nešel od agentových odlišit.

Nový sloupec `root_audit.origin` (`detector` / `agent`). Migrace ho doplní i zpětně — detektor psal názvy clusterů velkými písmeny, agent hostname malými.

- u záznamu z detektoru je cluster **rovnou hodnota `server`**, nic se neodvozuje
- ve výpisu je taková skupina označená jako `detektor „CLUSTER-B2"` s vlastní ikonou

Tím se opravilo i zařazení jednoho clusteru: pravidlo `host_cluster_rules` mělo vzor s doménou, který na holé jméno clusteru nesedí, takže cluster spadl na `default_cluster` a schoval se do INFRA. Odvozování se u detektoru už nepoužívá, takže cluster stojí samostatně.


## [2026.09.006] - 2026-09-08

**Souhrn:** Historie root relací se limituje na cluster, ne globálně — tiché clustery už nevytlačí ten rušný.

### Root Audit: 30 posledních relací na cluster

Modal bral `LIMIT 100` přes celou tabulku. Stovka nejnovějších řádků patřila jedinému clusteru, takže Cluster-A, Cluster-C ani infrastrukturní servery ve výpisu vůbec nebyly — i když relace měly.

Nově se bere posledních `root_audit_history_per_cluster` (výchozí 30) **na cluster**. Aktivní relace projdou vždy, bez ohledu na strop — kvůli nim se do modalu člověk dívá. Dotaz zůstává omezený i nad stovkami tisíc řádků, protože okno `ROW_NUMBER() OVER (PARTITION BY server)` ořízne kandidáty už v SQL.

```yaml
root_audit_history_per_cluster: 30   # výchozí
```

Ve výpisu navíc přibylo `tty` (`root@pts/0`) — bez něj nešly odlišit dvě souběžné relace téhož roota ze stejné IP.


## [2026.09.005] - 2026-09-08

**Souhrn:** Agent cesta root auditu už relace nemaže a nevkládá znovu — potvrzuje je. Tím přestala růst tabulka a délka relace konečně měří délku relace.

### Root audit: konec znovuvkládání při každém hlášení

Agent cesta při **každém** hlášení root monitoru zavřela všechny aktivní záznamy hostitele a vložila je znovu. Jeden stroj tak vyrobil 126 řádků za 36 minut, tabulka narostla na 105 tisíc řádků a rostla o 300–400 za hodinu.

Dva důsledky:

- „Historie relací" nebyla historie relací, ale historie pollů. Modal má `LIMIT 100` a těch sto nejnovějších řádků zabral jediný cluster — Cluster-A, Cluster-C ani infrastrukturní servery se do okna nevešly.
- `connected_at` se resetoval při každém pollu, takže „Délka relace" ukazovala dobu od posledního hlášení, ne od přihlášení.

Hlášení přitom nese plnou identitu relace:

```
🟢 [ACTIVE] pts/0 from 10.0.0.14 (since 2026-08-20 11:47)
```

Nově se relace sesouhlasí podle `(server, tty, čas přihlášení)`:

- trvající relace se jen potvrdí (`last_seen`)
- nová se vloží s `connected_at` = **skutečný čas přihlášení** z hlášení
- relace, kterou agent přestal hlásit, se uzavře
- dvě souběžné relace z téže IP (`pts/0` i `pts/3` z 10.0.0.14) zůstávají oddělené — proto nový sloupec `root_audit.tty`
- opětovné přihlášení na stejné pts je nová relace, protože má jiný čas přihlášení

Čas přihlášení hlásí agent bez zóny, takže se ukládá tak, jak přišel — dosazovat mu UTC by posunulo délku relace o offset stroje.


## [2026.09.004] - 2026-09-08

**Souhrn:** Doimplementován File Integrity Monitoring, který dosud existoval jen v configu a dokumentaci. Detekce vymyšlených strojů v AI odpovědích chytá i názvy bez uvozujícího slova.

### File Integrity Monitoring — implementace (176)

FIM měl config (`fim.enabled`, `fim.paths`), dokumentaci i testy, ale **žádnou implementaci**. Volal ho jen `sentinel/scheduler.py`, který nikdo neimportoval a který byl v 2026.08.x smazán jako mrtvý kód — `watcher.fim_check` v něm byl jeden ze tří odkazů na neexistující symboly.

Nově `watcher.fim_check()` počítá SHA-256 sledovaných souborů a porovnává je s baseline v `kv_settings['fim_state']`. Volá se z hlavní smyčky každou minutu.

- první běh baseline jen založí — jinak by po zapnutí vyskočil každý sledovaný soubor najednou
- změna zakládá issue `FIM_CHANGE|<cesta>` v kanálu `security`, plugin `file_integrity_monitor`, severity `high`
- baseline se posouvá i u nahlášené změny, takže se táž změna nehlásí dokola
- rozlišuje smazání, znovuobjevení a změnu obsahu
- **nečitelný soubor baseline nepřepíše** — chybějící oprávnění není integritní událost a nesmí zahodit původní otisk
- prázdný `fim.paths` spadne na `DEFAULT_FIM_PATHS` (passwd, shadow, group, sudoers, sshd_config, hosts, crontab)

### Detekce vymyšlených strojů — názvy bez uvozujícího slova

`ai_verify` označil halucinovaný stroj jen tam, kde ho model uvedl slovem („na stroji web-server-03"). Holé „Zkontroluj db-master-01" prošlo, protože filtr zahazoval každý token s pomlčkou a bez tečky jako příkaz.

- token s pomlčkou projde, když má **číselný segment** (`db-master-01`, `cache-node-7`) — tak se jmenují stroje, ne příkazy; `read-only`, `dry-run`, `self-signed` zůstávají odfiltrované
- hostname regex pracuje unicodově — s `[a-z]` se `vymyslený-stroj-9` rozpadl na kusy a neprošel vůbec


## [2026.09.003] - 2026-09-08

**Souhrn:** Oprava migrace root_audit — sweep uzavíral i relace, které stále běží.

### Migrace root_audit nesmí uzavřít živé relace

`add_root_audit()` je idempotentní: trvající relaci jen mlčky potvrdí a nový řádek nevytvoří. Dokud neexistoval sloupec `last_seen`, nebylo to potvrzení kam zapsat — a sweep z 2026.09.001 proto spadl na `connected_at` a uzavřel i relace, které běžely (typicky root přihlášený přes SSH už několik dní).

Migrace nyní běžícím relacím (`is_active=1`) nastaví `last_seen` na čas migrace. Dostanou tím jedno plné okno `root_audit_stale_minutes` navíc, ve kterém je detektor stihne potvrdit. Neaktivních řádků se to netýká.

Projevilo se to na instanci s velkou historií: po prvním běhu sweepu zmizely z aktivních relací celé clustery, které ve skutečnosti běžely dál.


## [2026.09.002] - 2026-09-08

**Souhrn:** Root Audit — historie relací seskupená podle clusteru a serveru.

### Root Audit — přehlednější historie relací

Modal vypisoval až 100 relací plochým seznamem, ve kterém nešlo nic najít. Nově jsou relace seskupené do sbalitelných sekcí **cluster → server**, u každé skupiny počet relací a kolik z nich je aktivních. Skupiny s aktivní relací jsou nahoře, zbytek abecedně.

- `/api/root_audit` vrací navíc `cluster` (odvozeno přes `api.get_cluster_from_host()`, tedy dle `host_cluster_rules`)
- sloupec Server ve výpisu nahrazen časem připojení — server je teď v hlavičce skupiny
- kliknutím na server se skupina sbalí/rozbalí


## [2026.09.001] - 2026-09-08

**Souhrn:** Oprava zamrzávání celého procesu při zavírání DB spojení (skutečná příčina watchdog ABRT pádů i nedostupného UI), expirace root relací, které detektor přestal hlásit.

### Zamrzání procesu při close() DB spojení (kritické)

Instance s velkou databází padala na `Failed with result 'watchdog'` několikrát denně a mezitím bylo UI nedostupné. Oprava `settimeout(1.0)` z 2026.08.006 řešila jiný, souběžný problém — pings se sice přestaly ztrácet, ale pády pokračovaly.

**Příčina:** `sqlite3.Connection.close()` neuvolňuje GIL. Sentinel nedržel žádné trvalé DB spojení — otevíral a zavíral ho na každý požadavek, takže každé `close()` bylo *poslední* spojení k databázi a SQLite při něm provedl plný WAL checkpoint. Po celou dobu checkpointu je zmrazený celý proces.

Naměřeno na produkční DB (111 MB), vlákno tikající po 1 ms:

```
INSERT čekající 6,5 s na zámek   ticks=5992 / oček. 6536  -> GIL se uvolňuje
close()                          ticks=   1 / oček.  233  -> GIL držen
```

Projevy jednoho a téhož zamrznutí:

| projev | co se dělo |
|---|---|
| UI nedostupné | web vlákno nedostalo GIL, nedošlo k `accept()` → accept fronta rostla ke 128, pak `Connection refused` |
| SIGABRT | watchdog vlákno nedostalo GIL → žádný ping → systemd po 300 s zabil proces |
| SIGKILL | signal handler potřebuje GIL → SIGTERM ignorován 91 s → `stop-sigterm timed out` |

**Oprava:** `state_base._ensure_keeper()` otevírá při startu jedno trvalé spojení a drží ho po celý běh procesu. Žádné per-request `close()` pak není poslední, takže checkpoint zůstává jen v `execute()`, kde se GIL řádně uvolňuje.

```
bez keeper spojení   WAL 52,5 MB | close 0,233 s  -> proces zmrzlý
s keeper spojením    WAL 52,5 MB | close 0,000 s  -> bez zamrznutí
```

WAL díky `wal_autocheckpoint` neroste donekonečna — po 120 tisících řádcích zůstal na 8,8 MB.

### Root audit — expirace relací, které detektor přestal hlásit

V `root_audit` zůstávaly relace s `is_active=1` i 67 dní poté, co dávno skončily. Agent cesta se čistí sama (při každém hlášení uzavře staré záznamy hosta a vloží aktuální), ale plugin cesta přes `api.add_root_audit()` záznam jen vloží a spoléhá na `close_root_audit()`, kterou nikdo nevolal. Denní pruning je nemazal, protože maže výhradně `is_active=0`.

**Oprava:**

- nový sloupec `root_audit.last_seen` (idempotentní migrace) — kdy detektor relaci naposled potvrdil
- `add_root_audit()` u již existující aktivní relace osvěží `last_seen` místo tichého ignorování
- `agent_watchdog_loop` každou minutu uzavře relace bez potvrzení déle než `root_audit_stale_minutes` (výchozí 30); `COALESCE(last_seen, connected_at)` pokrývá i záznamy z doby před migrací

```yaml
root_audit_stale_minutes: 30   # výchozí
```

## [2026.08.006] - 2026-08-19

**Souhrn:** Oprava kritického watchdog pádu (ABRT), stale ROOT relací, false positives Slurmctld a slurmd na login nodech, univerzální cluster detekce v pluginech.

### Oprava watchdog ABRT pádu (kritické)

Sentinel padal s `Failed with result 'watchdog'` každých 5–38 minut. **Příčina:** socket pro systemd notify byl nastaven jako neblokující (`setblocking(False)`). Při přetížení (mnoho WebSocket vláken) kernel vracel `EAGAIN` → `BlockingIOError` byl tiše ignorován → všechny pings se ztratily → systemd po 120 s poslal SIGABRT.

**Oprava:** `sock.settimeout(1.0)` — send čeká max 1 s, pak přehodí exception a obnoví socket. Pings se nikdy nezahodí.

### api.get_cluster_from_host() — sdílená funkce pro pluginy

Nová funkce v `sentinel/api.py` odvozuje cluster z hostname dle `host_cluster_rules` z `config.yaml`. Pluginy ji volají místo svých hardcoded `_cluster_from_host()` metod. Přechod provedli `detector_icinga` a `detector_who`.

### _KNOWN_KEYS — oprava varování Neznámý klíč

Klíče `host_cluster_rules` a `default_cluster` přidány do `_KNOWN_KEYS` → varování v logu eliminována.

### detector_icinga — potlačení false positives (ignored_host_services)

Nový parametr `ignored_host_services` v konfiguraci detektoru potlačuje specifické služby na specifických hostech. Formát: `service_pattern@host_pattern` (case-insensitive substring).

```yaml
- plugin: detector_icinga
  params:
    ignored_host_services:
      - slurmd.service@login   # slurmd nepodporuje login nody
```

### detector_who — stale ROOT relace po restartu

Po restartu Sentinelu byl `_scan_prev` prázdný → stale relace z DB se nikdy neuzavřely. Opraveno seedováním z `api.get_active_keys()` na začátku prvního scanu — relace zaniklé před restartem se automaticky uzavřou.

### detector_cluster — debounce Slurmctld false positive

`Slurmctld ping: DOWN` se reportuje jako issue až po `slurmctld_threshold` (výchozí 2) po sobě jdoucích DOWN skanech. Transientní výpadky pingu (sinfo odpovídá normálně) nevytvářejí zbytečné issues.

```yaml
- plugin: detector_cluster
  params:
    slurmctld_threshold: 2   # výchozí
```

## [2026.08.005] - 2026-08-19

**Souhrn:** Cluster detekce z konfigurace (host_cluster_rules), parsování `[CLUSTERNAME]` z last_line, oprava tlačítek v modal oknech issues (přímé REST API namísto chat příkazů).

### Cluster detekce — konfigurovatelná pravidla (host_cluster_rules)

Funkce `_issue_cluster()` v modal oknech nově řídí přiřazení issue do složky clusteru plně z konfigurace. Priorita:
1. Explicitní pole `cluster` v payloadu issue (nejspolehlivější — posílají detektory).
2. `[CLUSTERNAME]` prefix na začátku `last_line` — regex `^\[([A-Z0-9_]+)\]`.
3. Konfigurační pravidla `host_cluster_rules` — seznam `{pattern, cluster}`, testuje substring v hostname.
4. `default_cluster` (výchozí: `INFRA`).

Kód je plně univerzální — žádné hardkódované názvy clusterů. Pravidla se definují v `config.yaml`:

```yaml
host_cluster_rules:
  - pattern: node1
    cluster: COMPUTE
  - pattern: storage
    cluster: STORAGE
default_cluster: INFRA
```

### Oprava tlačítek delete/ignore v modal oknech issues

Tlačítka koše (smazat issue) a oka (ignorovat) dříve volala `triggerAction()` — příkaz šel přes chat endpoint a závisel na dostupnosti chatu. Nově volají přímé REST endpointy:

- `POST /api/issues/<key_b64>/delete` — smaže issue z DB.
- `POST /api/issues/<key_b64>/ignore` — přidá do ignore listu + smaže z DB.

Tlačítko „smazat vše" v obsahu infra modalu opraveno — volá `deleteAllInChannel()` přímo místo chat příkazu.

## [2026.08.004] - 2026-08-19

**Souhrn:** Oprava zobrazení selhávajících systemd jednotek v agentu, 2-úrovňové seskupení issues v modálech (CLUSTER → DETEKTOR), oprava zachování stavu složek při auto-refresh, nasazení chybějících pluginů, odstranění nefunkčních Teams notifikací.

### agent_systemd_global_monitor — unit names místo ● symbolů

`systemctl list-units --state=failed` předřazuje každý řádek symbolem `●` (U+25CF). Původní kód bral `line.split()[0]`, tedy vždy `●` místo jména jednotky — alert hlásil `●, ●, ●, ●, ●` bez jakékoli informace o tom, co selhalo. Přidán flag `--plain`, parsování přeskočí bullet a bere název z pozice `[1]`, validuje přítomností `.` (jde o unit jméno). Výsledek: `munge-cluster-b2.service, openibd.service, ...`.

### 2-úrovňové seskupení issues v modálech (CLUSTER → DETEKTOR)

Incident Matrix i ostatní modály (agent, security, root) nově seskupují issues do dvouúrovňového stromu. Úroveň 1: cluster — odvozen z pole `cluster`, nebo z hostname pomocí konfigurovatelných pravidel. Úroveň 2: detektor (ECC, ICINGA, KERNEL_TAINT_MONITOR, ...) — prefix DETECTOR_/AGENT_ oříznut. Cluster složky jsou vždy otevřené, detektor složky se sbalí pokud mají ≥5 issues.

### Zachování stavu složek při auto-refresh

Modal se obnovuje každé 3 s. Původní kód si pamatoval pouze otevřené `<details>` elementy — po re-renderu dostávaly zavřené složky zpátky `open` atribut z backendu. Přidán tracking `closedGroups`: explicitně zavřená složka zůstane zavřená přes obnovení.

### Nasazení chybějících pluginů

Na serveru bylo deploynutých jen 4 z 15 pluginů. Zbývajících 11 chybělo — proto bylo málo zachytů. Opraveno: `deploy-auto.sh` nyní synchronizuje všechny `detector_*.py` z repozitáře pluginů a chrání je před smazáním při sync Sentinelu (`--filter="protect plugins/detector_*.py"`).

### Odstraněny Teams notifikace pro kanál `tests`

`__main__.py` posílal při startu, stopu, pádu threadu a kritické chybě Teams zprávy na kanál `tests`, který na produkčním serveru neexistuje (400 Bad Request). Všechna volání `send_to_teams(..., "tests")` odstraněna. Kanály icinga, ecc, infra nedotčeny.

## [2026.08.003] - 2026-08-17

**Souhrn:** Podpora reasoning modelů v chatu, dvě opravy responzivity na mobilu, čtyři mechanismy pro zavírání issues, které už neplatí (aktivních 47 → 21), a smazání mrtvého modulu, který tiše spolkl dvě opravy. 1087 testů OK (bylo 1069).

### Reasoning modely v chatu
Detekce v1 rozhraní nově reaguje i na nastavený API klíč, ne jen na `/v1/` v URL. Průběžné uvažování modelu (`reasoning_content`) se streamuje s příznakem `reasoning` a vykresluje se do odděleného ztlumeného bloku nad odpovědí; spinner zůstává viditelný po celou dobu uvažování.

### Opravy — issues na mobilu nebyly čitelné

- **Karty na hlavním panelu skládaly layout inline styly.** `_render_issue_card` v `chat_service.py` psala flex přímo do `style=`, takže na ni nesedla žádná media query. Blok akcí měl `flex-shrink:0` bez zalomení a až jedenáct ikon po ~30 px roztáhlo kartu přes viewport; `.status-wrapper` má `overflow:hidden`, takže se přetečení uřízlo. Karta teď používá stejné třídy jako modal (`.issue-row-inner`, `.issue-content-area`, `.issue-actions`) a méně důležité akce se pod 480 px skrývají.
- **Text issue v modalu byl oříznutý na 200 px.** Pravidlo `[data-issue-card] span[title]` mělo pod 480 px zkracovat *badge*, jenže hlavní text zprávy nese `title=` (tooltip „kliknutím rozbalit detail"), takže ho selektor trefil taky — `white-space:nowrap` plus `max-width:200px` z celé issue udělalo jeden useknutý řádek. Z textu byla vidět asi tři slova.

> **První diagnóza byla nekompletní a oprava nezabrala.** Teprve měření headless Chromem to našlo: `CLIPPED span scrollW=940 clientW=200` — text chtěl 940 px, dostal 200. Chromium klampuje okno na minimum 500 px, takže se stránka měřila ve 390px iframu, kde se media queries vyhodnocují proti jeho viewportu. Po opravě `doc.scrollWidth=390`, nic oříznutého. **Kdyby se měřilo hned, ušetřilo by to jedno kolo.**

### Issues, které už neplatí, se konečně zavřou samy

Výchozí stav: 47 aktivních issues, **všechny s čerstvým `last_seen`**, takže na ně `resolve_stale_problems()` z principu nesáhla. 42 z nich pocházelo z interních detektorů, které — na rozdíl od agentních přes `reconcile_agent_issues()` — neměly žádnou rekonciliaci.

- **Strop stáří pro event-typy** (`resolve_aged_event_issues`). `SYS_ERR|host` je agregát za dvojici typ+host: jeden řádek, který si drží původní `first_seen` a jehož `last_seen` osvěžuje každá další událost na tom hostu. TTL podle `last_seen` na něj nedosáhne nikdy. Po `EVENT_ISSUE_MAX_AGE_HOURS` (48) se archivuje; pokud anomálie pokračují, vznikne čerstvý issue se správným `first_seen`.
- **Zúžené matchování v `system_detector`.** Substring match nad `["crit","error","fail","timeout",…]` bral i „failover" a hlavně veškerý běžný šum — skenery na SSH (`kex_exchange_identification`), `pam_systemd` z kontejnerů, boot-time `networkd-wait-online`. Nově regexy s hranicemi slov plus ignore-list, obojí konfigurovatelné. Na 14 reálných řádcích z produkce: **nové pravidlo 14/14 podle očekávání, staré 5/14.**
- **Rekonciliace pro interní detektory** (`reconcile_detector_issues`, opt-in přes `api.reconcile_issues`). Napojená jen na detektory, které v jednom běhu vidí celý stav — `ha_detector` (kompletní seznam entit) a `capacity_detector` (plný sweep na server).
- **Periodický auto-recheck.** Recheck pravidla žila uvnitř view funkce v `routes/issues.py`, takže šla spustit jen kliknutím na stetoskop. Vytažena do `issue_lifecycle.py` a spouštěná i z údržbové smyčky.

> **Rekonciliace záměrně NENÍ plošná.** U log-událostního detektoru znamená „klíč nebyl hlášen" jen „nepřišel nový řádek", ne „problém pominul" — plošné nasazení by zavíralo živé issues.

> **Auto-recheck usuzuje z ticha:** „zdroj se neozval 45+ min → problém pominul". Rozbitý collector proto vypadá jako vyřešený problém. Není to nové pravidlo, jen dosud běželo pouze ručně.

Výsledek za první hodiny provozu: aktivních **47 → 21**, uzavřeno `recheck_auto` 18, `event_max_age` 3, `detector_state_ok` 1, plus 4 ručně archivované vyřazené stroje. Mezi uzavřenými `REBOOT_REQ|proxmox01` a `proxmox02` z 26. 7. — `audit_detector` je umí zavřít, ale jen když dorazí řádek `REBOOT: NOT REQUIRED`; ten nikdy nepřišel, tak visely 22 dní.

> **Korekce průběžného odhadu:** v půlce analýzy padlo, že „27 SYS_ERR hnije od 68 dní". To bylo špatně — stáří nejstaršího issue se zaměnilo za celou skupinu. Starší než 48 h byly tři. Strukturní díra ale reálná byla: `SYS_ERR|proxmox02` visel 68 dní s `occurrence_count` 512.

### Mrtvý kód: `scheduler.py`

Modul nikdo neimportoval. Nebyl to ale nezapojený refaktor — odkazoval na **tři symboly, které vůbec neexistují** (`_save_sentinel_self_metrics`, `_run_sentinel_health_checks`, `watcher.fim_check`), takže by po zapojení padal každou minutu na `AttributeError`.

> **Hlavně to byla past.** Uvízla v něm oprava retence (`auto_resolve_old_problems` dostávala v živé smyčce `DB_RETENTION_DAYS` = 2 dny místo `PROBLEM_RETENTION_DAYS` = 30) *a* první napojení auto-rechecku — obojí bez jakéhokoli příznaku, že se to nikdy nespustí. Že auto-recheck neběží, se poznalo až podle produkčních dat: `HA_ALERT` mlčící 9,4 h zůstal otevřený, ačkoli `evaluate()` na něm vracela `resolved`.

Před smazáním přeneseno do skutečně běžící smyčky to, co fungovalo a nikde jinde nebylo: hodinové prořezání `_GEO_CACHE` a GC in-memory `user_sessions` (obojí **reálné memory leaky** — jediná místa v kódu, kde se ty struktury čistily) a `prune_revoked_sessions(30)` v noční údržbě.

### Tři úlohy, které byly naplánované jen tam
Existovaly a šly spustit ručně, ale plán měly výhradně v mrtvém scheduleru:
- **Hodinový vtip** — `infra_jokes` mělo 8 záznamů, všech 8 `source='manual'` (dvojklik na logo). Přímý důkaz, že úloha nikdy neproběhla.
- **Kontrola DNS** — `DNS_CHECKS` má nakonfigurované 2 domény a **neexistoval pro ně žádný baseline**. První běh ho založil.
- **Denní AI digest** — `AI_DIGEST_HOUR` stojí na 7:00 a config slibuje „-1 = vypnuto", takže to vypadalo jako zapnutá funkce, která se nikdy neodeslala. Nově se datum posledního běhu načítá z `kv_settings`, aby restart v digest hodině neposlal přehled podruhé. Podmínka `minute == 0` vypuštěna — smyčka spí 30 s a při zátěži se dala ta jediná minuta minout.

### Nálezy z ostrého provozu
- **4 stroje vyřazené v červnu** (`rpizero2`, `jellyfin-zatisi`, `navidrome-zatisi`, `server-zatisi`) 65–69 dní neodpovídaly na ICMP a alert jen šuměl. Archivovány a doplněny do seznamu „normálně vypnuto", který je nově přepsatelný přes `lifecycle.default_down_servers`.
- **Většina `SYS_ERR` byl známý benigní šum**, ve kterém se ztrácely skutečné poruchy (`unciv@server.service: Failed`, `corosync-qdevice: Connect timeout` 49×).
- **Lokální a vzdálená historie neměly společného předka** (merge-base prázdný, 93 vs 94 commitů se stejnými zprávami). Obsahově byl lokální strom podmnožinou vzdáleného, takže se historie srovnala resetem; původní stav zůstal ve větvi `backup/main-pre-addbf44`.
- **Aplikace si minifikuje statiku sama při startu** přes `rjsmin`/`rcssmin` (`__main__.py`), takže `make build` s terserem není pro nasazení potřeba a případný terser build se přepíše.
- Smazáno mrtvé CSS `.issue-table` — tu třídu nic negeneruje.

### Poznámka k testům
Nová sada `tests/test_issue_lifecycle.py` (21 testů) zapojená do `run_tests.sh`. **Při psaní odhalila chybu v čerstvě napsaném kódu:** `max_age_hours=0` mělo znamenat „vypnuto", ale `0 or default` spadlo zpátky na 48. Stejná past byla i v `auto_recheck_pass`.

## [2026.08.002] - 2026-08-07

**Souhrn:** Hot-reload knowledge base nikdy nefungoval — watcher sledoval jiný adresář, než ve kterém KB leží. Přestavba KB si nově vyžádá re-index sama, watcher opraven jako záchranná síť. 1069 testů OK (bylo 1050).

### Opravy

- **Re-index KB se nikdy nespustil — watcher sledoval jiný adresář.** `observer.schedule(cfg_handler, dirname(CONFIG_PATH))` hlídá `/etc/sentinel`, jenže KB leží v `/opt/Sentinel/knowledge_base.txt`. Větev pro KB v `ConfigHandler` byla od začátku mrtvý kód: po přestavbě KB zůstala Chroma se starým obsahem až do restartu služby, bez jakéhokoli hlášení. Přibyl samostatný `observer.schedule` pro adresář KB.
- **`ConfigHandler` reagoval jen na `on_modified`.** Atomický zápis (`os.replace`) generuje `IN_MOVED_TO`, ne `IN_MODIFY` — událost tedy nikdo neobsloužil. Netýkalo se to jen KB: `config.yaml` přes `sed -i`, ansible `template` nebo vim s `backupcopy=no` se zapisuje taky přes rename, takže i hot-reload konfigurace tiše míjel. Doplněno `on_moved` (bere `dest_path`) a `on_created`.
- **`POST /api/kb/reindex` nedělal vůbec nic a hlásil úspěch.** Endpoint spouštěl `build_kb.py` bez `--auto`; bez TTY skript spadl do interaktivního menu a na `EOFError` skončil s rc=0, aniž by cokoli sestavil.
- **Sdílený debounce umlčoval reindex.** Jeden časovač pro konfiguraci i KB znamenal, že uložení `config.yaml` spolklo KB událost přicházející do 10 s. Nově debounce per cíl; okno zároveň srazí bouři `created`+`moved`+`modified` z jednoho atomického zápisu na jeden reindex.

### Re-index bez restartu (`build_kb.py`)

- `request_reindex()` — po zápisu KB se POSTne na `/api/rag/reindex` běžícího Sentinelu (klíč z `/var/lib/sentinel/client_api_key`, port z `web.port`). Jen stdlib `urllib`, žádná nová závislost.
- **Nečeká se na událost ze souborového systému.** Ta cesta selže vždy, když se KB staví jinde, kopíruje přes mount nebo zapisuje atomicky — a selže tiše. Vyžádání re-indexu je deterministické a je vidět v logu.
- Selhání není fatální: chybějící klíč, neběžící Sentinel i HTTP 403 skončí varováním a návratovým kódem 0. KB je na disku a naindexuje se při startu.

### Rozhodování

- Ve `ConfigHandler` rozhoduje **celá cesta**, ne jen jméno souboru. Sledují se dva adresáře a ve vývojovém stromu vedle KB leží vlastní `config.yaml`, který by jinak spouštěl reload ostré konfigurace. Ze stejného důvodu se KB porovnává na přesnou cestu — mezisoubor `knowledge_base.txt.tmp` reindex nespustí.

### Testy

- `tests/test_kb_hotreload.py` — `os.replace`/zápis/vytvoření KB spustí reindex, `.tmp` ne, cizí `config.yaml` nereloaduje, debounce je per cíl i protibouřkový. Součástí je end-to-end test s reálným inotify observerem.
- `tests/test_build_kb_reindex.py` — cílové URL, metoda a hlavička `X-API-Key`, fallback portu, a že chybějící klíč ani spadlý server build neshodí.

## [2026.08.001] - 2026-08-03

**Souhrn:** Tři opravy chyb odhalené ostrým provozem (jedna z nich dva dny blokovala veškeré SSH), tři dávky AI funkcí a dokumentace přípravy monitorovaného stroje. 1050 testů OK (bylo 938). Z roadmapy `todo-ai.md` hotovo 80 ze 100.

### Opravy — všechny odhalilo ověřování na produkci, ne testy

- **Lokální import zastínil modulový a rozbil VEŠKERÉ spouštění SSH příkazů.** Ve `run_ssh_command_real` přibylo `from . import safety, policy` uvnitř funkce, jenže `safety` je importované už na úrovni modulu. Python tím udělal ze `safety` lokální proměnnou pro celé tělo a `safety.is_blocked()` o třicet řádků výš spadlo na `UnboundLocalError`. **Nefungovala auto-remediace, ruční akce ani diagnostika, od 30. 7. do 1. 8.** 938 testů to nezachytilo — žádný nevolal tu funkci až k tomu místu. Přidán `tests/test_actions_ssh.py`, který volá skutečnou funkci s podvrženým subprocess a prochází všemi větvemi; navíc kontroluje zdroják na stínění modulových jmen.
- **Zahazoval se STDOUT při nenulovém návratovém kódu.** Vracelo se jen STDERR — jenže `systemctl status` vrací 3 u neběžící jednotky, `grep` 1 bez shody, `journalctl` nenulu u prázdna, a užitečný text je přitom ve STDOUT. **Diagnostika tak vracela prázdno právě tehdy, když problém existoval.** Na reálné poruše: před opravou prázdno, po opravě 1043 znaků.
- **Zásah, který proběhl a selhal, se nezaznamenal.** Pokus se ukládal jen při návratovém kódu 0 s odůvodněním „nic se nestalo". To platí pro příkaz, který se nespustil — ne pro ten, co proběhl a vrátil chybu. Nově: nespustil se → nezapisuje; rc 0 → `pending` k ověření; rc != 0 → rovnou `failed`. Bez toho by detekce zacyklení nikdy nepoznala opakovaný nefunkční restart.

### AI — vytěžit z incidentu něco trvalého (`knowledge.py`)
- **463** Iterativní vyšetřování: smyčka se zastaví při potvrzené hypotéze, po třech kolech, nebo když se **jistota mezi koly nezvýší** — model pak jen opisuje totéž jinými slovy.
- **494** Runbook z incidentu: příznak, ověřené řešení a — stejně důležité — co NEfungovalo. Markdown do wiki.
- **496** Prevence: u jednorázového problému se nenavrhuje. U opakovaného podle typu (disk → journald limit, služba → `Restart=on-failure`, paměť → `MemoryMax`).
- **520** Verzování promptů + porovnání skóre mezi verzemi.
- **534** Trénovací dvojice jen z ověřených oprav.
- **542** Přenos KB mezi instancemi s kontrolním součtem; import je superadmin-only.

> Napříč modulem platí: **bez ověřeného řešení se nic negeneruje.** Runbook opsaný ze špatné opravy je horší než žádný, protože ho někdo příště poslechne.

### AI — audit infrastruktury (`infra_audit.py`)
- **472** Konfigurační drift. Většina není totéž co správnost, proto se hlásí „liší se", ne „je špatně". Když se „většina" skládá z poloviny, hlásí se rozpad, ne výjimka.
- **477** Zombie zdroje — bez důkazu (aktivita ani spojení) se nehádá.
- **479** Certifikáty s dopadem: priorita podle toho, jestli na portu někdo poslouchá.
- **482** Kontrola po restartu — co nenaběhlo.
- **485** Dokumentace vs. realita: zastaralý runbook je nebezpečnější než žádný.

> **Opraveno během vývoje:** u certifikátů se „nemáme data o portech" hlásilo jako „nikdo neposlouchá" se severity `low`. Chybějící sběr nesmí vypadat jako důkaz — rozlišuje se `None` (nevíme) od `False` (ověřeně nikdo).

### AI — odvozené závislosti (`dependencies.py`)
CDP/LLDP sousednost v této instalaci **není** (topologie prázdná, agenti bez skupin, `depends_on` nenastaven). Místo psaní kódu proti neexistujícím datům se závislosti odvozují z toho, co skutečně existuje, a u každé je vidět zdroj i jistota:
- **451** Sdílené jádro (LXC kontejnery sdílejí jádro hypervizoru) + souběžné výpadky. Podíl se počítá vůči méně častému z dvojice, aby hlučný host nevypadal jako závislý na všem.
- **458** Blast radius nad prahem jistoty.
- **504** Simulace vypnutí rozlišuje, co spadne **určitě** (kontejnery na hostiteli) a co je nejisté. Opačný směr neplatí — vypnutí kontejneru hypervizor neshodí.

> Odvozená závislost **není fakt** — všude se vrací `confidence` a formulace „pravděpodobně". Souběh se výslovně označuje jako sdílená příčina, ne jako závislost.

### Dokumentace
- **`docs/host-setup.md`** — příprava monitorovaného stroje pro AI funkce. Vysvětluje CO nastavit a PROČ: dedikovaný účet místo roota, skupina `systemd-journal` (nejčastěji opomenutý krok — `journalctl` místo chyby vrátí zdvořilou hlášku a AI usoudí, že v logu nic není), sudoers jako podmnožina aplikačního whitelistu, potřebné balíčky, logy aplikací mimo journal, ověřovací postup. Tabulka „co vyžaduje sudo" odvozena z `ssh_utils._SUDO_PREFIXES`. Všechny uvedené příkazy ověřeny proti hostu `docs`.
- Provázáno z README, sekce 8.14 hlavní dokumentace a troubleshootingu.

### Nálezy z ostrého provozu
- **`rpi-backup.service` na `proxmox-backup-server` selhává** — skript končí exit 1 po ~12 s. Padá 31. 7. i 1. 8., takže záloha RPi do PBS neběží. Příčinu nelze přečíst: `/var/log/rpi-backup/` má práva `drwxr-x--- root` a `sentinel` tam nemá přístup ani přes sudo (správné chování least-privilege).
- **`SERVICE_FAILED|minecraft|minecraft-backup.service` je falešný poplach** — oneshot spouštěný timerem, poslední běh `status=0/SUCCESS`, timer aktivní.
- **Auto-remediace se spouští jen při VZNIKU nového issue**, ne u existujících. Proto zůstává `fix_attempts` prázdná — není to porucha.
- **`proxmox02` je hypervizor** `docs`/`gitea`/`server` (odvozeno ze sdíleného jádra, jistota 85). Jeho vypnutím spadnou všechny tři.
- Nejsilnější odvozená vazba ze souběhu: `rpi5` + `rpi5_wifi` (77 %) — tentýž stroj se dvěma rozhraními, což metodu potvrzuje.

### Poznámka k bezpečnosti
Bezpečnostní kontrola zablokovala pokus zavolat `approve_action_mode()` programově, tedy obejít schvalovací bránu v kódu. Blok byl oprávněný a odblokoval se až výslovným pojmenováním stroje a služby uživatelem. Princip „co mění stav, schvaluje člověk" musí platit i pro nástroj, který ten systém staví.

### Zbývá
20 položek `todo-ai.md`. Deset z nich (528, 530–540, měření kvality AI) čeká na provozní data, která se teprve sbírají — dnes by měřily prázdno. Zbytek potřebuje cizí rozhraní (PBS API, SMART z agentů, Ansible) nebo práci ve frontendu.

## [2026.07.001] - 2026-07-31

> ⚠️ **Tuto verzi nepoužívat.** Obsahuje chybu, která blokuje veškeré spouštění SSH příkazů (auto-remediace, ruční akce i diagnostika) — opraveno v 2026.08.001.

**Souhrn:** Kompletní AI vrstva — 66 ze 100 položek roadmapy `todo-ai.md` včetně **všech 19 prioritních**, 21 nových modulů, +5331 řádků. 938 testů OK (bylo 317). Těžiště: AI si sama dojde pro data, ověřuje si výsledek a učí se z něj — a nikde negeneruje shell.

### Princip, který drží celou vrstvu
Model **nikdy nerozhoduje o oprávnění a negeneruje příkazy** — vybírá ID z pevných katalogů (462, 488) a statistiku počítá SQL. Vše, co mění stav nebo rozšiřuje oprávnění, je návrh pro člověka, ne automatika.

### Bezpečnost AI
- **543** — Ochrana proti prompt injection z logů (`ai_guard.py`). Obsah logu je nedůvěryhodný vstup: kdokoli, kdo umí zapsat řádek do sledovaného logu, může zkusit podstrčit instrukci. Tři vrstvy: oddělení (cizí text jako DATA s výslovnou poznámkou), zneškodnění (injection fráze se **označí**, nemažou — mazáním bychom zahodili obsah chyby a zakryli pokus), nedůvěra k výstupu. Ověřeno útokem proti llama3.2 — neprošel.
- **544** — Strop zásahů AI za hodinu (klouzavé okno, ne kalendářní).
- **541** — Detekce zacyklení: počítají se jen selhání **od posledního úspěchu**.
- **516** — Detekce halucinací (`ai_verify.py`): ověří, že stroje/služby v odpovědi existují. Záměrně opatrné — hlásí „tohle neznám", ne „lež".
- **545** — Audit stopa AI rozhodnutí (tabulka `ai_audit`), i u nevykonaných návrhů.
- **487/490/505** — Vysvětlení bloku s **povolenou** alternativou (z allowlistu, ne od modelu); návrh pravidla do allowlistu; povýšení na `auto_execute` podle track recordu. **Skóre klasifikátoru samo NIKDY nestačí** — `rm -rf /var` má 25, `systemctl restart nginx` 0; nutná druhá podmínka (read-only / denylist nástrojů).

### Diagnostika a remediace
- **462** — Diagnostický plán (`diagnostics.py`): pevný katalog 16 read-only příkazů, AI vybírá jen ID. Spustí a vyhodnotí reálné výstupy.
- **486** — Ověření, že oprava fungovala (`fix_verify.py`): verdikt **deterministický** (porovnání časů), ne AI. Výsledek se propisuje do 527 → systém se učí z reálných výsledků.
- **488** — Postupná remediace (`remediation.py`): pozorování → reload → restart → reboot. Vyšší stupeň až po **ověřeném** neúspěchu; nedostupný stupeň žebřík zastaví (jinak by chybějící parametr propadl na `reboot`).
- **489/491/492/495/497/498/500/502/503** — (`remediation_plan.py`) rollback plán, riziko podle **významu cíle**, dry-run náhled, odhad doby, batch remediace, maintenance okno, rozpoznání fyzického zásahu, fronta podle dopadu × jistoty, protichůdné akce.
- **499** — Eskalace s kontextem: hlavně **co už se zkusilo a nezabralo**.

### Detekce
- **467/468** (`trend_detect.py`) — tichá degradace (regrese + r²; směrnice sama nestačí) a chybějící signál (očekávaný odstup z historie **každé metriky zvlášť**).
- **469/470/473/475/476/481** (`baseline.py`) — profil normálního dne per host, sezónnost, audit auth logu (rozprostřený brute force, user spray, úspěch po sérii selhání), příčina flappingu, rozpojené metriky, nesledované stroje.
- **480** (`alert_quality.py`) — falešné poplachy z historie. Nikdy se nenavrhne to, co řešil člověk. Návrh je **zdržení, ne vypnutí**.
- **466** (`unmatched.py`) — vzorkování řádků, které nikdo nezachytil; běží nad každým řádkem logu, tedy jen test podřetězcem a ohraničená paměť.

### Korelace a analýza
- **446/447/450** — seskupení incidentů, kauzální řetěz jako **strom** místo odstavce, korelace se změnami (časová souvislost ≠ důkaz příčiny).
- **453/454/455/456/459/461/465** (`incident_analysis.py`) — společný jmenovatel, časová osa ze všech zdrojů, diff proti minulému výskytu, cross-host vzorec, kaskády (jedna notifikace místo dvaceti), hypotézy s pravděpodobností, zpětná korelace při vyřešení.
- **449** — telemetrický kontext incidentu.

### AI runtime a RAG
- **506/507** — brace-balanced JSON parser + `AIResult` s příznakem chyby.
- **508/509/510/511/512/513/514/515** — profily kontextu podle úlohy, komprese opakujících se řádků (**98 % úspora**), relevance filtr (i ve fallbacku), hybridní hledání, citace zdroje, deduplikace a expirace KB, chunking podle sekcí, reranking.
- **517/518/519/521/522/523/525** (`ai_runtime.py`) — odmítnutí bez dat, detekce nekonzistence, jednotný jazyk, few-shot z ověřených incidentů, routing podle složitosti, rozpočet tokenů, cache odpovědí.
- **526/527** — zpětná vazba (👍/👎) a paměť odmítnutých návrhů (shoda přes **normalizovaný** otisk).
- **493/529** — postupy z ručních zásahů; evaly z incidentů s ověřenou opravou.
- **471/474** (`foresight.py`) — kapacita s kontextem, týdenní výhled.

### Opravené chyby
- **Kruhový import okrádal fasádu `state` o ~60 funkcí** (119 jmen místo 180). `config.load_config()` běží při importu a tahal si fasádu `state`; při importu `state_agents` jako prvního se `from .state_agents import *` provedlo nad polovičním modulem. Selhávalo až za běhu a jen při některém pořadí. Regrese hlídána v 6 pořadích importu.
- Chybějící parametr propadal žebříkem remediace až na `reboot`.
- `Current_Pending_Sector` (název SMART atributu) neprošel regexem — `\b` neplatí za podtržítkem. Týkalo se detekce umírajícího disku.
- `systemctl restart mariadb` vycházel jako „medium" — restart DB je výpadek všeho, co na ní stojí.
- Přeludná sezónnost: dimenzi lze posuzovat jen tehdy, když ji data pokrývají; a počítat se musí z historie, ne z aktivních issue.
- Důkazy pro postupy (493) se počítaly jako dvojice incident×příkaz → kvadratický růst.
- Kolize endpointu `/api/issues/<k>/timeline` (Flask spadl při startu; zachytily testy).

### Nálezy v produkci
- `audit_detector` hlásí „Pending security updates" na **25 z 30 hostů** — jeden systémový problém, ne 25 lokálních (celkem 6 skupin k hromadnému řešení).
- `agent_services_monitor`/docs vygeneroval **1032 alertů, medián trvání 1,2 min**, vždy vyřešeno samo — z 2799 záznamů historie je 1895 alertů utišitelných.
- 6 problémů vyžaduje fyzický zásah (3 stroje nedostupné přes ICMP).
- Uživatel `sentinel` **není** ve skupině `systemd-journal` → 2 z 16 diagnostických příkazů vracejí prázdno (řeší se v Ansible).

### Chování malých modelů (ověřeno laděním)
- Vracejí ID ve formátu z promptu — `id="host_unreachable"` nebo pořadové číslo místo ID. Vždy normalizovat.
- Verbose pole usekne JSON na `max_tokens`.
- **Hailo NPU shodí JAKÝKOLI `\n` v promptu** (HTTP 500, všechny endpointy). `execute_ollama` to už ošetřuje; při ladění přes curl je nutné zalomení odstranit, jinak se honíš za přeludem.
- `qwen2.5-coder:1.5b` píše špatně česky — na českou prózu je vhodnější CPU `llama3.2`.

### Zbývá
34 položek `todo-ai.md`, převážně 🟡/🟢. Většina potřebuje zdroje mimo tenhle repo (systemd závislosti přes SSH, SMART z agentů, PBS API, Ansible, topologie CDP/LLDP) nebo provozní data, která se teprve sbírají (měření kvality 528–540).

## [2026.06.031] - 2026-07-25

**Souhrn:** Velký červencový milestone — least-privilege SSH remediace, dokončení AI sekce (426–435), monitoring (DNS/SLO/webhook log), CLI klient, řada UI/UX vylepšení a issue lifecycle. 192 testů OK.

### Bezpečnost — least-privilege remediace
- **352b** — Sentinel už NESSHuje jako root. `ssh_utils._needs_sudo()`/`_apply_sudo()`: root-vyžadující příkazy (systemctl restart/start/stop/mask, mount, apt-get, journalctl --rotate/--vacuum, reboot, proxmox GC) dostanou `sudo -n` per-segment (compound `a && b`, pipeline `du | sort | head`), diagnostika (df, systemctl status) bez sudo. Aktivní jen při `ssh_execution.user != root`. Dedikovaný klíč `sentinel` + `/etc/sudoers.d/sentinel` whitelist (podmnožina `allowed_commands`) nasazeno přes Ansible. `tests/test_ssh_sudo.py` (11 testů).
- **352** — SSH passphrase přes ssh-agent: `ssh_execution.auth_sock` → `SSH_AUTH_SOCK` v prostředí ssh procesů (šifrovaný klíč místo plaintextu na disku).
- **334** — Plugin dependency check: `modul.REQUIREMENTS = [...]` ověřeno přes `importlib.util.find_spec` — chybějící závislost → plugin skip s hláškou místo runtime ImportError.

### AI & RAG (dokončení sekce 426–435)
- **428** — RAG auto-learning z vyřešených issues: `mark_resolved` → `_rag_learn_resolved` (jen s komentáři) → inkrementální chroma index + `learned_kb.txt`.
- **429** — AI confidence skóre u autofixu: JSON `"confidence"` 0-100 + barevný badge „Jistota AI".
- **430** — Per-user konverzační paměť chatu: `conv_append`/`conv_history` per uživatel místo globální historie.
- **431** — AI denní digest: scheduler v `ai_digest_hour`, `GET/POST /api/analyze/daily_digest`, Centrum událostí v UI.
- **433** — Embeddings cache: reindex reuse vektorů z Chroma dle md5 ID (275 chunků: ~100 ms).
- **434** — AI eval suite: `sentinel/ai_evals.py` — 6 doménových testů, keyword scoring, `POST /api/ai/eval/run`, custom testy v `/var/lib/sentinel/ai_evals.json`.
- **435** — Token usage tracking: `state.record_token_usage()`, denní statistika, `GET /api/ai/token_stats`, řádek v Connection modalu.

### Monitoring & Analytics
- **404** — SLO tracking s error budgetem: `GET /api/analytics/slo`, config `slo_targets`, UI v Tools → Analytics (uptime %, výpadky, error budget bary).
- **406** — Webhook delivery log: tabulka `webhook_deliveries` (url, event, status, latence), `GET /api/webhooks/deliveries`.
- **408** — DNS monitoring: config `dns_checks`, hodinová kontrola resolvability + změn A/MX (DNS_FAIL/DNS_CHANGE issues), kontrolní doména odliší výpadek resolveru, `POST /api/dns/check`.
- **397** — Per-day-of-week anomaly baseline: σ počítáno zvlášť pro po-pá vs víkend (7denní okno, fallback 24h) — méně false positives.
- **327** — Aktivní SNMP polling (`sentinel/snmp_poll.py`): config `snmp_poll` (enabled/interval/targets), dotazování OID přes `snmpget` → `save_telemetry_snapshot()`, takže hodnoty projdou anomaly detekcí i `telemetry_alerts`. Podpora v1/v2c/v3 (authPriv), `delta: true` pro countery (přírůstek/s místo surové hodnoty, ošetřeno přetečení), přerušitelné čekání na shutdown, tichá degradace bez net-snmp. Doplněk k pasivnímu trap receiveru.

### Issue lifecycle
- Per-severity stale TTL (`lifecycle.stale_ttl_by_severity`), `resolve_stale_problems()` zahrnuje validating+acknowledged.
- `resolve_reason`/`resolved_by` v `issue_history`; recheck endpoint `POST /api/issues/<key>/recheck` (deterministické ověření platnosti).
- Stale badge „🕓 Xh bez detekce" + recheck tlačítko na kartách.

### UI/UX
- **378** — Drag-drop pořadí dashboard widgetů (localStorage).
- **380** — Uložené filtry issues (localStorage, rychlé přepínání).
- **385** — Multi-select agentů: checkboxy + bulk lišta (skupina/maintenance/ignore/delete).
- **386** — Pojmenované konverzace chatu (uložit/otevřít/nová).
- **390** — Breadcrumb v modálech (chip „← Zpět na Issues").
- **392** — Loading skeletons místo spinnerů v issues modalu.
- **395** — Inline expandace issue karet: klik rozbalí plnou zprávu + timeline bez modalu.

### Integrace & Ops
- **424** — CLI klient `sentinel-cli` (stdlib-only): `status`, `issues`, `ack`/`resolve`, `agents`, `digest`, `slo`; X-API-Key auth, config přes env / `~/.config/sentinel-cli.conf`.
- **329** — Hromadné nasazení agentů: seznam/CSV hostnames → registrace → SSH for-loop nebo Ansible playbook.
- **292** — Volitelné zpracování zrotovaných logů (`process_rotated_logs`): `.log.1`/`.log.1.gz` (<24h) při startu.

### Opravy
- Interní watchdog používal `http://` i při zapnutém HTTPS → falešné „Web UI unresponsive" (nyní respektuje `HTTPS_ENABLED` + `verify=False`).
- AI task watchdog: naive-local vs UTC `processed_at` → na UTC+2 resetoval běžící tasky (duplicitní zpracování); sjednoceno na UTC.
- Stored XSS: hodinový vtip vkládal host/plugin z agentů bez `html.escape`.
- CPU ollama fallback: špatný payload formát na `/v1/` URL + neparsoval `choices[]`.
- AI timeout 90 s hardcoded → config `ai_timeout_seconds` (default 180).

## [2026.06.022] - 2026-06-11

**Souhrn:** Masivní milestone — zbývající ~50 TODO položek, nové testy (security + integration), aktualizace dokumentace.

### Nové funkce — Bezpečnost
- **350** — Secrets masking: `/api/config/view` maskuje password/token/secret/api_key jako `***`
- **353** — Audit 403/401 přístupů do `sentinel_errors` (detekce skenování)
- **354** — SSRF ochrana: `/api/admin/validate_url` odmítne privátní IP rozsahy
- **356** — Rate limit `/api/analyze/*`: max 10 req/min per IP
- **359** — Security headers test: `/api/admin/security_check` vrací grade A/B/C/D

### Nové funkce — Výkon & Stabilita
- **366** — `prune_issue_history(days=90)` + volání ze scheduleru; retenční politika pro issue historii
- **367** — VACUUM po >10k smazaných záznamech v `prune_telemetry` + `prune_issue_history`
- **369** — HTTP cache headers pro statiku: ETag + max-age + 304 conditional GET
- **371** — Telemetry write batching pro `save_telemetry_snapshot()` přes buffer
- **372** — WS message dedup: duplikátní zprávy stejného typu v 1s okně přeskočeny
- **373** — `/api/v1/ingest/bulk`: pole alertů najednou (méně HTTP overhead)
- **374** — Startup time profiling: trvání init fází logováno
- **375** — Memory watchdog: background thread, RSS >1.5GB → warning + telemetrie

### Nové funkce — Analytics & Monitoring
- **314** — Log parser efektivita report v Tools → tracking `sentinel.lines_parsed_per_min`
- **339** — Timezone display config: `DISPLAY_TZ`, `/api/timezone/info`, `/api/timezone/convert`
- **398** — Composite health score per host: `/api/agents/<hostname>/health_score` (0-100, A-D grade)
- **399** — Issue forecast: `/api/analytics/forecast` s lineární regresí (7 dní výhled)
- **405** — Incident postmortem: `/api/issues/<key>/postmortem` AI-generovaný Markdown
- **407** — Heartbeat URL monitoring: `HEARTBEAT_URLS` config, ping v scheduleru
- **409** — SSL certifikát expiry check (<14 dní → security issue)

### Nové funkce — Integrace
- **351** — Agent token bulk rotation: `/api/agents/rotate_all_tokens`
- **373** — `/api/v1/ingest/bulk` endpoint
- **415** — Gitea issue sync: `GITEA_URL/TOKEN/REPO`, critical issue → Gitea repo
- **425** — Webhooks na issue lifecycle (CREATED/ACKNOWLEDGED/RESOLVED)

### Nové funkce — UI/UX
- **377** — Issue copy as Markdown: `/api/issues/<key>/markdown` + JS tlačítko
- **387** — Chat suggested queries: kontextové chips pod input area
- **393** — Toast queue: max 3 viditelné, stack overflow → zahazuje nejstarší

### Testy
- **tests/test_security.py** — 10 security testů: brute force, API scopes, hostname injection, secrets masking
- **tests/test_integration.py** — 7 integration testů: celý issue lifecycle v reálné DB
- **tests/bench_dashboard.py** — performance benchmark dashboardu
- **Makefile** — přidán `make ci` target (lint + test)
- Celkem: **118 testů OK**

---

## [2026.06.021] - 2026-06-11

**Souhrn:** Dávka 10 — Runbooks UI, Keyboard+ARIA, Grafana annotations, SSH known_hosts UI, S3 backup, Config schema validace, Graceful shutdown, SIGHUP hot-reload, Instance name v alertech, Log level endpoint.

### Nové funkce
- **305** — Runbooks tab v Tools s CRUD seznamem + otevření v runbook modalu
- **308** — ARIA `role="dialog"`, `aria-modal`, `aria-labelledby` na všechny `.modal-overlay` při init; Escape handler pro zavírání existoval
- **326** — Grafana annotations: `_send_grafana_annotation()` při critical/security alertu, config `grafana_annotations.url/api_key`
- **328** — SSH known_hosts UI v agent detailu: zobrazení klíčů, Rescan, Delete; API endpointy `/api/agents/<h>/ssh_keys`
- **330** — S3/MinIO backup: `/api/admin/backup/download` (tar.gz) + `/api/admin/backup/s3` (upload na S3)
- **331** — Config schema validace (jsonschema): kritická pole web.port, worker_threads, db_retention_days atd.
- **335** — Graceful SIGTERM: flush telemetry buffer + MQTT `sentinel/status: offline` event
- **336** — SIGHUP hot-reload rozšířen: reloaduje i watcher patterns + pluginy (DETECTORS, LOG_GROUPS)
- **337** — Instance name jako prefix do všech notifikačních titulků (`[Instance] CHANNEL alert`)
- **338** — `/api/admin/log_level` GET/POST — změna log levelu za běhu bez restartu

---

## [2026.06.020] - 2026-06-11

**Souhrn:** Moderní interaktivní grafy s min/max/avg — dashboard trend chart, timeline chart, agent detail telemetrie.

### Grafy — přepracování
- **Dashboard trend chart** — průměrná přerušovaná linie, tooltip zobrazuje celkem+MAX/MIN marker, stacked bar se správnými barvami kanálů
- **Dashboard donut** — cutout 68%, střed zobrazuje celkový počet issues, tooltip s procenty, hover efekt
- **Alert timeline chart** (Tools → Alert Timeline) — totéž jako dashboard: avg linie, MIN/MAX v tooltipu
- **Agent detail telemetrie sparklines** — min/max/avg badge nad každým grafem, avg přerušovaná linie v grafu, interaktivní tooltip s hodnotou

---

## [2026.06.019] - 2026-06-11

**Souhrn:** Dávka 10 — Discord/Telegram/Opsgenie, Zabbix inbound, analytics tab, health trend chart, agent drift alert, config snapshot diff, bugfix joke_log.

### Nové funkce
- **301+303** — Analytics tab v Tools: SLA resolution time tabulka + alert fatigue Chart.js bar chart
- **315** — Agent offline duration tracking: délka offline uložena do telemetrie při reconnectu
- **318** — Health snapshot trend: Chart.js line chart (score+issues 7 dní) na dashboardu
- **320** — Agent version drift alert: issue při registraci starší 30 dní
- **321** — Discord webhook (`_send_discord`, Embeds format s barvou dle severity)
- **322** — Telegram bot notifikace (`_send_telegram`, sendMessage API)
- **323** — Opsgenie integrace (`_send_opsgenie`, Events API v2)
- **325** — Zabbix inbound webhook `/api/inbound/zabbix` (flat JSON Zabbix Media Type format)
- **333** — Config snapshot diff: endpoint `/api/config/history/diff?from=X&to=Y` + rozšířený config_diff tab se selektory snapshotů

### Opraveno
- **Joke log bug**: `ChatService` nebyl importován v `api_infra_joke` — `except Exception: pass` tiše spolkl `NameError`, vtipy z dblclick se neukládaly do `joke_log`. Opraveno přidáním `from ..chat_service import ChatService as _CS`.

---

## [2026.06.018] - 2026-06-11

**Souhrn:** Dávka 10 — API key scopes, SocketIO backpressure, flapping widget, audit trail, self-health alert, weekly digest, scoping pro API klíče.

### Nové funkce
- **287** — API key fine-grained scopes: `read:issues`, `write:actions`, `admin:users` + zpětná kompatibilita; UI select aktualizován
- **299** — SocketIO backpressure: `frontend_queue = Queue(maxsize=500)`, `_enqueue_frontend()` s drop-oldest; `put_nowait()` v actions.py
- **302** — Flapping issues widget na dashboardu: async `_loadFlappingWidget()` s `/api/analytics/flapping`
- **311** — Audit trail viewer v Settings: tlačítko + inline panel `/api/admin/audit_trail` (config+SSH+actions)
- **312** — AI queue backlog alert: pokud `queue_depth > 50` → SENTINEL_SELF_HEALTH issue
- **316** — Weekly digest rozšířen: flapping issues + průměrná doba řešení (`get_flapping_issues`, `get_resolution_time_stats`)

### Potvrzeno hotové
- **307** — Dark/light theme toggle ikona (moon) v headeru existuje od dřívějška
- **310** — Triage view toggle button v issues modalu existuje od dřívějška
- **317** — Prometheus pushgateway implementován v _save_sentinel_self_metrics (148)
- **319** — False positive hit_count increment v api.py + zobrazení v FP tabulce

---

## [2026.06.017] - 2026-06-11

**Souhrn:** Dávka 10 — bezpečnost, výkon, DB management UI, session timeout.

### Bezpečnost
- **285** — Auto-register rate limit: max 10 pokusů/min per IP na auto-registraci agenta
- **286** — Session role refresh z DB každých 5 min (detekuje změny role za běhu)
- **348** — Session absolute timeout: session vyprší po 12h (konfig. `security.session_max_hours`)

### Výkon
- **289** — SMTP port 465 SSL: `smtplib.SMTP_SSL()` pro port 465, STARTTLS zůstává pro 587
- **290** — Env var cleanup: `{SECRET:ENV_VAR}` proměnné smazány z `os.environ` po substituci
- **297** — Batch SSH per-host timeout: `timeout=15s` v `/api/ssh/batch` (dříve 30s blokovalo ostatní hostitele)
- **298** — WAL checkpoint tuning: `wal_autocheckpoint=200` (bylo 500), `PRAGMA synchronous=NORMAL`, explicitní checkpoint po prune_telemetry

### DB Management UI (313 + 300)
- **300** — `/api/admin/aggregate_telemetry` endpoint + `/api/admin/db_stats` endpoint
- **313** — DB panel v Settings modal: velikost + počty záznamů (problems/history/telemetry), tlačítka „Prune nyní" a „Agregovat telemetrii"
- **304** — Potvrzeno hotové (changes since login banner byl v script-core.js od dřívějška)

---

## [2026.06.016] - 2026-06-11

**Souhrn:** Password hashing (bcrypt), issues cache lock, composite DB indexy.

### Bezpečnost & Výkon

- **Bcrypt password hashing (347)** — `_check_password()` v `auth.py` detekuje `$2b$` prefix a ověřuje přes bcrypt; plaintext fallback pro zpětnou kompatibilitu. Config: `web.password_hash: "$2b$12$..."` (priorita před `web.password`). Nový endpoint `/api/config/hash_password` + UI tlačítko „Hash hesla" v Settings vygeneruje hash připravený ke vložení do config.yaml. Viewer analogicky přes `web.viewer_password_hash`.
- **Issues cache lock (364)** — `_issues_cache_lock = threading.Lock()` s double-checked locking vzorem: rychlá čtecí cesta bez locku (GIL-safe), zápis + rebuild vždy pod lockem. Brání souběžnému rebuild cache z více vláken.
- **Composite DB indexy (365)** — přidány `idx_problems_plugin_ch_ts (plugin_name, channel_type, last_seen)` a `idx_issue_hist_plugin_ts (plugin_name, resolved_at)` do `init_db()`. Vytvořeny v existující DB automaticky při startu.

---

## [2026.06.015] - 2026-06-10

**Souhrn:** Čtyři prioritní položky z bezpečnostní analýzy — 2FA/TOTP, watcher thread-safety, notifier retry queue s exponential backoffem a per-severity throttling.

### Nové funkce

- **2FA / TOTP (346)** — celý stack: pyotp, DB tabulka `user_totp`, funkce `totp_setup/enable/disable/verify` ve `state_issues.py`, dvou-krokový login flow v `routes/main.py` (platné přihlášení → TOTP krok), endpointy `/api/2fa/status|setup|enable|disable`, UI panel v Settings modal s QR kódem (base64 PNG, qrcode lib). Funguje s Google Authenticator / Authy. Admin může deaktivovat 2FA libovolnému uživateli.
- **Watcher thread-safety (361)** — `LogHandler._file_positions` chráněn `threading.Lock` (`_pos_lock`); read a write pozice, delete a moved eventi — vše přes lock. Brání race condition při logrotaci a souběžném zpracování inotify eventů z více vláken.
- **Notifier retry queue (362)** — `_with_retry()` wrapper spouští každý kanál; při výjimce zařadí do `_retry_queue` (deque maxlen=200). Background vlákno `NotifierRetry` zkouší znovu s delays 30s/120s/300s (max 3 pokusy), poté `logger.warning`.
- **Notifier per-severity throttle (363)** — `_THROTTLE_BY_SEV` dict: `critical/security/root` 15min, `high` 1h, `medium/low/agent/infra` 4h. Nahrazuje hardcoded `THROTTLE_SECONDS=3600` pro všechny kanály.

### Závislosti

- `pyotp>=2.9.0` — TOTP implementace (RFC 6238)
- `qrcode>=8.2` + `pillow` — generování QR kódů jako PNG

---

## [2026.06.014] - 2026-06-10

**Souhrn:** Bezpečnostní hardening kolo 2 — opravy kritických nálezů z celkové bezpečnostní analýzy (brute-force na form login, XSS v AI odpovědích, hostname validace SSH, config backup, validace int parametrů) + oprava setup wizardu.

### Bezpečnost

- **Brute-force ochrana na form login (281)** — `/login` POST nyní kontroluje `is_ip_banned()` (vrací 429) a registruje selhání přes `register_failed_login()`; dříve šel formulářový login zcela mimo ochranu, která kryla jen Basic auth. IP ban po 5 pokusech na 300 s (konfigurovatelné v `security.login_max_attempts/login_ban_time`).
- **XSS v AI odpovědích (283)** — `routes/issues.py`: AI reply v `/api/analyze/active_issues`, `/api/analyze/trend_report` a AI korelaci šel do `innerHTML` bez `html.escape()`. AI cituje obsah logů → útočníkem řízený text v lozích mohl injektovat HTML/JS do admin session. Nyní všechny AI reply escapovány; chybové hlášky taktéž.
- **Hostname validace v SSH endpointech (282)** — `_valid_host()` regex `^[a-zA-Z0-9][a-zA-Z0-9._-]{0,253}$` v `/api/ssh/execute`, `/api/ssh/stream` a `/api/ssh/batch`; brání injection přes host parametr.
- **Config restore backup (284)** — `/api/config/restore` před přepsáním zálohuje aktuální config do `/var/lib/sentinel/config_backups/config_<ts>.yaml` (drží 10 nejnovějších).
- **Validace integer parametrů (288)** — 20 výskytů `min(int(request.args.get(...)), MAX)` bez spodní meze nahrazeno `int_param(value, default, 1, MAX)`; záporné hodnoty už nemohou generovat neplatné SQL `datetime()` intervaly a nevalidní vstup vrací default místo HTTP 500.

### Opraveno

- **Setup wizard `sentinel_init.py`** — generoval config nekompatibilní s `config.py`: sekce `teams` → `teams_channels`, `home_assistant` → `homeassistant`, `mqtt.password` → `mqtt.pass`, LDAP `viewers` → `viewer_users`. Doplněn dotaz na admin/viewer hesla (odmítne výchozí „admin"), sekce ntfy + stuby gotify/smtp/matrix, odstraněny neznámé klíče (`chromadb_path`, `log_file`).
- **Sparkline fetch** — `days=0.04` (neplatný int) → `days=1` v `_drawAgentListSparklines()`.

---

## [2026.06.013] - 2026-06-10

**Souhrn:** Dokončení zbývajících TODO položek 250–280 — analytické reporty, sparklines v agent listu, integrace Gotify/Matrix/ntfy/SMTP, HA action config, plánované akce v agent detailu, oprava resolution time trackingu.

### Nové funkce

- **Telemetry query cache (250)** — `/api/dashboard` sparklines dotaz cachován 5 minut (`_dashboard_sparklines_cache`).
- **Issue resolution time stats (258)** — opraveno `_archive_problem()`: nyní ukládá `first_seen` z `problems` do `issue_history`; `/api/analytics/resolution_time` vrací reálná data.
- **Top flapping issues (259)** — `/api/analytics/flapping` — issues které se nejčastěji opakují.
- **Alert fatigue report (260)** — `/api/analytics/alert_fatigue` — false positive stats per plugin.
- **Change detection po přihlášení (262)** — `/api/analytics/changes_since_login` — počet nových/vyřešených issues od poslední session.
- **Log parser error rate (263)** — watcher.py trackuje `sentinel.lines_parsed_per_min` v telemetrii.
- **Mini CPU/RAM sparklines v agent listu (264)** — funkce `_drawAgentListSparklines()` kreslí Chart.js mini grafy do canvas elementů v agent tabulce.
- **Záložka "Plánované akce" v agent detailu (269)** — `_appendScheduledActionsSection()` + `/api/agents/<hostname>/scheduled_actions` endpoint.
- **Gotify integrace UI (274)** — status/toggle/save/test endpointy + zobrazení v Connection modal.
- **Matrix integrace UI (277)** — status/toggle/save/test endpointy + zobrazení v Connection modal.
- **HA Action config (278)** — `HA_ACTION_SERVICE` + `HA_ACTION_ENTITY` v config.yaml; `send_ha_action()` v notifier.py volán pro security/root alerty.
- **ntfy/SMTP v Connection modal** — přidány jako řádky v Integrace sekci.

### Opraveno

- `_archive_problem()` nyní správně propaguje `first_seen` do `issue_history`, což umožňuje výpočet doby řešení v analytics.
- `load_config()` nyní načítá ntfy/gotify/smtp/matrix/ha_action sekce z config.yaml.
- Integrations status/toggle/save endpointy rozšířeny o ntfy, gotify, smtp, matrix.

---

## [2026.06.012] - 2026-06-10

**Souhrn:** Bezpečnostní hardening (CSRF, SSH, tokeny, secrets), refaktoring architektury (scheduler, notifier extrakce), audit kódu a opravy UI (mobilní responsivita, UNKNOWN kategorie, rozbité modaly).

### Opraveno (bugfix)

- **`_DASH_WIDGETS` duplicitní deklarace** — `SyntaxError` způsoboval odmítnutí celého `script-ui.min.js`; žádné modaly nefungovaly. Přejmenováno na `_SYS_SECTION_CATS` v `script-modals.js`.
- **UNKNOWN kategorie v issues** — HA detector ukládal `"cluster":"UNKNOWN"` do JSON details; groupovací logika ho brala jako platnou hodnotu. Opraveno v `routes/issues.py`.
- **LIVE chat kontext `plugin_name=?`** — endpoint `/api/v1/issues` nevracel `plugin_name`. Přidáno.
- **CSP blokoval cdnjs.cloudflare.com** — highlight.js nefungoval. Přidán do Content-Security-Policy.
- **Header z-index** — chyběl `position: relative`; z-index 200 neměl efekt. Opraveno.
- **Mobilní responsivita issues karet** — `[data-issue-card]` není flex container, starý mobile CSS `flex-direction:column` neměl efekt. Přidány třídy `.issue-row-inner`, `.issue-content-area`, `.issue-actions`; na mobilu se akční tlačítka wrapují pod obsah.
- **Vtip (logo)** — AI vracel "Generuji vtip:" prefix místo samotného vtipu. Přepracováno na předgenerované šablony s reálnými daty (offline servery, plugin names, issue counts), bez AI latence.

### Bezpečnost

- **CSRF ochrana** — token v session + cookie (SameSite=Strict) + globální `window.fetch` wrapper přidává `X-CSRF-Token` ke všem POST/PUT/DELETE requestům automaticky.
- **Hardcoded token odstraněn** — `sentinel_secret_token_2026` nahrazen auto-generovaným persistentním tokenem v `/var/lib/sentinel/client_api_key` (mode 600).
- **SSH hardening** — nový `sentinel/ssh_utils.py`: `build_ssh_cmd()` nahradil 4 výskyty `StrictHostKeyChecking=no` za `accept-new` + `UserKnownHostsFile`; `scan_host_key()` spustí `ssh-keyscan` při registraci agenta.
- **X-Forwarded-For** — `get_real_ip()` čte reálnou IP klienta za reverzní proxy, pouze z `TRUSTED_PROXIES` (konfigur. v config.yaml).
- **Revokované sessions v DB** — `revoked_sessions` tabulka; revokace přežije restart.
- **Varování na výchozí hesla** — CRITICAL log + UI banner pokud `WEB_PASS == "admin"`.
- **SECRET_KEY persistentní** — načítán ze souboru `/var/lib/sentinel/secret_key`, generován jednou.
- **HMAC podpis webhooků** — `_verify_webhook_auth()` podporuje `X-Hub-Signature-256` i token query param + replay ochrana přes `X-Webhook-Timestamp`.
- **Audit trail konfigurace** — tabulka `config_audit` (kdo, kdy, IP, jaké klíče) při každém config update.
- **Hostname validace** — regex `^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$` v register a ingest endpointech.
- **SSH command pre-validace** — `_pre_validate_ssh_command()` ověří allowlist v `actions.py` před SSH voláním.
- **ENV secrets v config.yaml** — podpora `{SECRET:ENV_VAR}` syntaxe, rekurzivní substituace.

### Výkon

- **DB indexy** — přidány `idx_problems_severity` a `idx_telemetry_cat_metric_ts` (composite).
- **`get_active_issues()` cache** — TTL 5s in-memory cache; invalidace při `save_problem()` a `mark_resolved()`. Méně DB dotazů při 30s polling.
- **Agent badge cache** — fetch max 1× za 10s místo při každém render.
- **Conversation history limit** — max 100 zpráv.
- **WebSocket watchdog** — 45s ticho → force reconnect.
- **Geo-IP cache a session GC** — hodinový cleanup v scheduleru.

### Přidáno

- **`sentinel/notifier.py`** — odchozí notifikace (Teams, Webhook, PagerDuty, Slack, ntfy.sh, Gotify, SMTP, HA) extrahovány z `ChatService`; standalone `send_notification()`.
- **`sentinel/scheduler.py`** — background maintenance loop extrahován z `ChatService`; `Scheduler` class se třemi úrovněmi (minutová, hodinová, noční).
- **`sentinel/ssh_utils.py`** — centrální SSH bezpečnostní modul.
- **ntfy.sh notifikace** — `NTFY_ENABLED`, `NTFY_URL`, `NTFY_TOKEN` v config.yaml.
- **Gotify notifikace** — `GOTIFY_ENABLED`, `GOTIFY_URL`, `GOTIFY_TOKEN`.
- **SMTP email** — `SMTP_ENABLED`, `SMTP_HOST/PORT/USER/PASS/FROM/TO`, STARTTLS.
- **Issues bulk CSV export** — tlačítko v bulk baru + `Alt+E` shortcut.
- **Chat export do Markdown** — tlačítko v input area.
- **Dashboard live clock** — hodinky v záhlaví dashboardu.
- **`Alt+A`** — bulk acknowledge, **`Alt+E`** — CSV export (klávesové zkratky).
- **DB size alert** — `_run_sentinel_health_checks()`: varování pokud DB > `DB_SIZE_ALERT_MB`.
- **Synthetic HTTP health check** — `SYNTHETIC_CHECKS: [{name, url, timeout}]` v config.yaml.
- **No-agent alert** — critical issue pokud žádný agent neodesílá heartbeat >5 min.
- **SIGHUP handler** — `config.load_config()` bez restartu.
- **Agent deployment helper** — `_showDeployHelper(hostname)` generuje install one-liner.
- **Hodinový vtip log** — v "O systému Sentinel" záložka "Historie vtipů (24h)".
- **`/healthz` endpoint** — JSON health probe pro Kubernetes/UptimeKuma (DB check, HTTP 503 při chybě).
- **`/status` přepracován** — modernní design, filtrace hw/alert agentů, auto-refresh 30s.

### CI/CD & Kvalita

- **`.gitea/workflows/ci.yml`** — Gitea Actions: pytest + node --check + make build.
- **`pre-push` git hook** — lokální záchranná síť (JS check + pytest).
- **`requirements.txt`** — 13 pinovaných závislostí.
- **`.min.js` mimo git** — build artefakty odstraněny z repo, buildí se při deploy.
- **`eslint.config.js`** — `no-redeclare=error` zachytí duplicitní JS deklarace.
- **`pyproject.toml`** — ruff konfigurace, `make lint` target.
- **12 route testů** — Flask test client: status, issues, agents, CSRF, hostname injection.
- **`CONTRIBUTING.md`** — architektura ASCII diagram, vývojový workflow, bezpečnostní pravidla.
- **21× `except: pass`** → `logger.warning()` ve `state_issues.py` a `chat_service.py`.

## [2026.06.011] - 2026-06-09

**Souhrn:** Dokončení všech [A] položek z todo.md — fullscreen issue detail, kapacitní předpověď, porovnání oken telemetrie, Prometheus pushgateway, CVE scanner, file integrity monitoring, Ansible runner, HW metriky (net/GPU/SMART/UPS).

### Přidáno

- **137** — Issue fullscreen overlay: klik na ↕ ikoně → celá obrazovka s detailem issue, AI analýzou, komentáři a podobnými incidenty (Esc pro zavření)
- **148** — Prometheus pushgateway: `prometheus.pushgateway_url` v config.yaml → periodický PUT sentinel metrik
- **150** — Porovnání dvou časových oken telemetrie: tab "Srovnání" v Tools, výpočet delta a % rozdílu
- **151** — Kapacitní předpověď: `/api/predictions/capacity` + tlačítko "Předpověď kapacity" v tab Kapacita (linear regression, TTL do plného disku/RAM)
- **171** — CVE scanner: `/api/agents/<hostname>/cve_scan` → `apt list --upgradable | grep security` nebo `dnf --security check-update` přes SSH, výsledky v agent detail
- **176** — File Integrity Monitoring: `watcher.fim_check()` volaná každou minutu, SHA-256 hash kritických souborů, alert při změně (channel: security)
- **181** — Ansible playbook runner: `/api/ansible/run` → validace cesty, sestavení ansible-playbook příkazu, streaming výstupu
- **197-200** — HW metriky přes SSH: `/api/agents/<hostname>/hw_metrics` pro net (/proc/net/dev), GPU (nvidia-smi/rocm-smi), SMART (smartctl), UPS (apcaccess/upsc); panel v agent detail

### Konfigurace

- `config.yaml.example` rozšířen: `prometheus.pushgateway_url`, sekce `fim:` (enabled, paths)
- `config.py`: nové globální proměnné `PROMETHEUS_PUSHGATEWAY_URL`, `FIM_ENABLED`, `FIM_PATHS`

## [2026.06.010] - 2026-06-09

**Souhrn:** Oprava 22 chyb z chyby.md + 8 nových TODO funkcí — Grafana/AlertManager webhook příjem, Sentinel self-metriky, virtual scroll issues, mobile swipe, responsivní charts, chat LIVE tag, LOG Viewer vylepšení, dashboard settings.

### Opraveno (chyby.md)

- **#2** — `auto_clusters`: naive/aware datetime mismatch → `_parse_ts` strippuje TZ pro konzistentní porovnání
- **#3** — Inline komentář se mazal: `refreshModalIssuesContent` přeskočí re-render při focus v inputu nebo neprázdném textu
- **#4/#22** — UNKNOWN skupiny → OSTATNÍ; `delete_all` pro infra maže všechny non-agent/security/root issues
- **#5** — Responsivita: CSS media queries pro issues modal (max-height dle viewport, toolbar wrap)
- **#6** — `_try_auto_remediate` NameError: lazy import `check_command_allowed` z state_agents
- **#7** — LOG Viewer detektor: auto-načtení log řádků, popis panelu, inline formulář, název souboru
- **#8** — QR kód: `requestAnimationFrame` + viditelný fallback text
- **#9** — Dashboard: odkaz "Veřejný" → /status, nastavení widgetů (hide/show)
- **#10** — Agent health tab: auto-refresh 30s, clearInterval při zavření
- **#11/#12** — Záložky Heatmap a Geo Mapa odstraněny z Tools modalu
- **#14** — Similar incidents modal: `background:var(--bg)`, border, padding
- **#15** — Připojení klienti: odstraněn externí ISP fetch (ip-api.com)
- **#16** — Stav spojení: intRow nezobrazuje host/port/URL
- **#17** — AI timeout: skryta chybová zpráva, jemný hint
- **#18** — Instance badge: klik → sentinel-docs.example.com
- **#19** — O systému Sentinel: redesign bez repozitářů
- **#20** — Chat LIVE tag: enrichuje dotaz o kontext aktivních issues
- **#21** — Klik na logo → AI sarkastický vtip (toast 6s)
- **#23** — Login: odkaz na /status
- **#24** — AI markdown v chatu: `_mdRender()` (bold, heading, code, bullets)

### Přidáno (TODO)

- **184** — Grafana webhook příjem (`/api/inbound/grafana`): legacy i unified alerting formát
- **194** — AlertManager webhook příjem (`/api/inbound/alertmanager`): Prometheus AM formát
- **204** — Sentinel self-metriky: RAM, threads, queue, issues, agents_online, load1 → telemetrie každou minutu
- **223** — Mobilní swipe na issue kartách: pravý swipe = acknowledge, levý = delete
- **225** — Responsivní charts: CSS media queries pro canvas v Tools modalu
- **226** — Virtual scroll issues: stránkování po 50, tlačítko "Načíst více"
- **228** — HTTP caching: bylo již implementováno (označeno [X])

### Technické

- `routes/integrations.py` — nové endpointy `/api/inbound/grafana` a `/api/inbound/alertmanager`
- `chat_service.py` — nová metoda `_save_sentinel_self_metrics()`
- `routes/issues.py` — `generate_modal_issues_html` s offset/limit, fix `delete_all` pro infra
- `state_issues.py` — fix `check_agent_thresholds` lazy import
- `script-core.js` — `_enrichWithLiveContext()`, `_mdRender()`, `_detAddSubmit()`
- `script-modals.js` — `_initSwipeGestures()`, `_loadMoreIssues()`, refresh ochrana inputů
- `style.css` — responsivní media queries pro issues modal a charts

## [2026.06.009] - 2026-06-09

**Souhrn:** Maintenance window per-host, per-agent thresholdy s vynucením, batch SSH na více agentů, zobrazení balíčků přes SSH, heartbeat timeout v UI, QR kód pro registraci, AI návrh regex patternů, AI kapacitní plánování, auto-clustering issues.

### Přidáno

- **Maintenance window per-host (207)** — `snooze_rules` tabulka rozšířena o sloupec `hosts` (CSV hostů; NULL = globální). `apply_snooze_rules()` filtruje UPDATE dle hostname. Formulář Maintenance Windows má nové pole "Hosts". Agent detail modal má sekci "Plánovaná okna údržby" s pre-fill hostname a vlastním seznamem oken.

- **Per-agent CPU/RAM alert threshold s vynucením (141)** — nová funkce `check_agent_thresholds(hostname, metrics_dict)` v `state_issues.py`: při každém ingest payloadu s polem `metrics: {}` zkontroluje pravidla z tabulky `agent_thresholds`, vytvoří issue při překročení nebo vyřeší při návratu do normy. Quick-buttons CPU >90%, RAM >90%, Disk >85% v agent detail modalu.

- **Labels per-agent (142)** — označeno [X], bylo hotové od TODO 038.

- **Batch SSH na více agentů (145)** — endpoint `POST /api/ssh/batch`: paralelní SSH přes `ThreadPoolExecutor` (max 10 vláken, limit 50 hostů), safety + allowlist check, logy per host. Nový modal "Batch SSH" v agent health pane s checkboxy agentů (online/offline indikátor), výsledky per host s OK/FAIL barvami.

- **Nainstalované balíčky přes SSH (146)** — endpoint `POST /api/agents/<hostname>/packages`: spustí `dpkg-query` s fallbackem na `rpm -qa`, parsuje výstup, podporuje live `filter` parametr. V agent detail modalu sekce "Nainstalované balíčky" s on-demand načtením a inline filtrem.

- **Heartbeat timeout per-agent v UI (153)** — sekce v agent detail modalu s numerickým inputem (30–86400 s), zobrazuje aktuální hodnotu nebo "(globální default)". Tlačítka Uložit a Reset. Funkce `_saveHeartbeatTimeout()` a `_clearHeartbeatTimeout()`.

- **QR kód pro registraci agenta (155)** — přidána offline QR knihovna `qrcode.min.js` (qrcodejs, ~20 KB, MIT). Token modal nyní generuje QR kód 160×160 px s payloadem `{hostname, token, ingest_url}`. Bezpečnostní upozornění vedle QR.

- **AI návrh regex patternů z historických issues (158)** — v Pattern Editor modalu nová sekce "AI návrh patternů" s tlačítkem "Navrhnout". `_suggestPatterns()` volá existující `/api/patterns/suggest`, renderuje karty s name/plugin/pattern/reason a tlačítkem jedním klikem přidat. `_applySuggestion(i)` přidá pattern a označí jako "✓ Přidáno".

- **AI kapacitní plánování (163)** — nový tab "Kapacita" v Tools modalu. Endpoint `POST /api/reports/capacity_plan`: agreguje telemetrii (cpu_pct, ram_pct, disk_pct aj.) per host, posílá AI, AI vrátí strukturované HOST/PROBLÉM/DOPORUČENÍ/PRIORITA bloky. UI renderuje barevné karty (high=červená, medium=oranžová, low=zelená) + collapsible celý AI výstup.

- **Auto-clustering issues (168)** — endpoint `POST /api/analyze/auto_clusters`: algoritmické seskupení aktivních issues — (1) stejný plugin na 2+ hostech v 30min okně, (2) stejný host s 2+ issues v 30min okně. Volitelně AI pojmenuje root cause jedním promptem pro všechny clustery. Tlačítko "Clustery" (zelené) v issues toolbar, výsledky inline v modalu.

### Technické změny

- `state_base.py` — migrace `hosts` sloupce do `snooze_rules` (CREATE TABLE + ALTER pro existující DB)
- `state_issues.py` — nová `check_agent_thresholds()`, nový `hosts` parametr v `add_snooze_rule()`
- `routes/agents.py` — ingest zpracovává `metrics` pole, nový `/packages` endpoint, `/api/ssh/batch`
- `routes/issues.py` — nový `/api/analyze/auto_clusters`
- `routes/system.py` — nový `/api/reports/capacity_plan`
- `routes/actions.py` — nový `/api/ssh/batch`
- `sentinel/static/qrcode.min.js` — přidána QR knihovna

## [2026.06.008] - 2026-06-08

**Souhrn:** Konfigurace integrací přímo v modalu Notifikace, per-detektor/kanál notify toggles, oprava modalu Stav spojení (uptime, DB size, auto-refresh), heatmap popis, AI analýza per kategorie, oprava UNKNOWN kategorie.

### Přidáno

- **Integrace — konfigurace v modalu Notifikace & Integrace** — každý tab (MQTT, HA, Teams, Webhook, Slack, PagerDuty) má inline config formulář s tlačítky Uložit a Test. Nový endpoint `POST /api/integrations/<name>/save` zapisuje do paměti i config.yaml. Status endpoint rozšířen o plné hodnoty pro předvyplnění. MQTT a HA sekce odstraněny ze Settings modalu (odkaz tam zůstal).
- **Per-detektor notify toggle** — každý plugin v Plugin Stats má sloupec 🔔 (klikatelná ikona). Nový endpoint `POST /api/plugins/toggle_notify` uloží `notify: true/false` do YAML. `state_issues.py` kontroluje příznak před odesláním HA/MQTT notifikace.
- **Per-kanál notify toggle** — tlačítko 🔔 vedle tlačítka Korelace v issues modalu otevírá modal „Nastavení notifikací" se dvěma sekcemi: Kanály (infra/agent/security/root) a Integrace (zapnout/vypnout). Nové endpointy `GET /api/channels/notify` a `POST /api/channels/<ch>/notify/toggle`.
- **Bell ikona v issue kartách** — jemná 🔔 ikona vedle názvu detektoru v každé issue kartě, klik otevře Nastavení notifikací.
- **Heatmap popis** — info box nad canvasem vysvětluje co heatmap zobrazuje a jak ji číst.

### Opraveno

- **Modal Stav spojení — uptime statický** — JS četl `st.uptime_seconds` (z `d.stats`), ale API vrací `uptime_seconds` v `d.server`. Opraveno.
- **Modal Stav spojení — DB size = 0** — backend volal `getattr(state, 'DB_PATH', None)` (neexistuje), opraveno na `state_base.DB_FILE`.
- **Modal Stav spojení — redesign** — přidány stat karty (Uptime / Aktivní issues / DB size), auto-refresh každých 30 s, AI statistiky (requests, errors, latence), formát DB size KB/MB.
- **AI Souhrn/Korelace — pouze aktuální kategorie** — obě funkce předávají `currentOpenChannel` backendu; backend filtruje issues dle channel_type. Výsledek vždy jde do chatu + thinking bubble při zpracování.
- **UNKNOWN kategorie pro availability/ha detektor** — `channel_type` v DB je uppercase (`INFO`, `INFRA`, `CLUSTERS`), mapa barev v `script-agents.js` hledala lowercase. Opraveno: normalizace na lowercase + mapování `info → infra`, `clusters → infra`. Správné barvy pro všechny kategorie.
- **Bell tlačítko 2× vyšší** — globální CSS `button { display:flex; padding:12px 20px }` způsoboval výšku. Změněno na `<span>` s `display:inline-block` — není ovlivněn globálním button CSS.
- **UNKNOWN v plugin stats** — SQL filtr `lower(plugin_name) != 'unknown'` v obou dotazech v `get_plugin_stats()`.
- **Detector UNKNOWN v issue kartě** — `(i.get('plugin_name') or 'unknown').upper()` → `(i.get('plugin_name') or i.get('channel_type') or '?').upper()`.

---

## [2026.06.007] - 2026-06-04

**Souhrn:** f2b/security záznamy per technologie, UX provádění akcí, kopírování tokenů, sentinel-alert satellite, agent re-afirmace, doladění instalátoru.

### Přidáno

- **Security/f2b — všechny záznamy per technologie** — `detector_security` (HPC) drží plný seznam záchytů (IP, typ, počet) a ukládá ho do detailu issue; karta SEC issue má rozbalovací `<details>` se všemi záznamy dané infrastruktury (Cluster-A, Cluster-B, Cluster-C…). Žádné stovky samostatných issue.
- **Kopírování tokenu** — tlačítko „Kopírovat" u všech modalů generujících token (registrace agenta/alert-node/HW i inline net-registrace) přes `safeCopyText()` (clipboard + fallback okno pro ruční kopii).
- **Integrace — konfigurace v modalu** — u MQTT a HomeAssistant lze v integračním modalu nastavit hodnoty (host/port/user/topic, URL/notify service) a uložit (přes `/api/config/update`, zápis do config.yaml + reload). Toggle a Test už existovaly. Secret pole (heslo/token) se NEzobrazují a prázdná hodnota je nepřepíše → žádné prosakování sensitivních údajů.

### Opraveno

- **Provedení akce (SSH/pending)** — výstup se zobrazí i u tichých příkazů (`systemctl restart` → „exit 0, bez výstupu") a modal se nezavírá hned; uživatel vidí výsledek.
- **Sdílení issue** — clipboard-first s fallback oknem (již dříve, potvrzeno).

### Agenti / Satellite

- **sentinel-agent** — re-afirmuje všechny aktivní issues každý cyklus, aby je server po restartu „nezapomněl" (delta-only push je nechával auto-resolvnout). Platí pro WORK i HOME agenta.
- **sentinel-alert** — aktualizace na novou verzi (mikrotik/pihole/proxy_monitor), oprava ingest URL satellite (`/api/v1/agent/ingest`).

### Instalátor

- `sentinel_init.py`: vytváří `/var/lib/sentinel`, generuje službu s `WatchdogSec=900` a `ExecStartPre` (wal_checkpoint).

---

## [2026.06.006] - 2026-06-04

**Souhrn:** Stabilizace HPC instance (auto.hpc.cz) — odstranění příčin "UI offline": deadlock AI semaforu, kontence DB na hot read-path, a zahlcení dev serveru spojeními. Plus přístup k root relacím pro admina, oprava velikosti DB v modalu, rychlejší načítání a diagnostika watchdog pádů.

### Opraveno

- **Deadlock AI semaforu (pravděpodobně původní "dotaz na AI → umřelo, pomůže jen kill -9")** — `execute_ollama()` interně bere `llm_semaphore`. Endpointy `/api/analyze/correlate`, `active_issues` a `trend_report` braly stejný `Semaphore(1)` JEŠTĚ PŘED voláním `execute_ollama` → re-entrantní zabrání → trvalý deadlock → veškeré AI viselo → `stop-sigterm timeout → SIGKILL`. Odstraněna všechna vnější `llm_semaphore.acquire()` z `routes/issues.py`; serializaci řeší výhradně `execute_ollama`.
- **DB kontence → zatuhnutí webu** — `get_pending_actions()` volal `prune_expired_actions()` (zápis pod `db_lock`) na hot read-path (každý `/api/status_check` poll). Kolidovalo s agent ingestem → request vlákna zatuhla v SQLite → accept-loop hladověl → "offline". Prune odstraněn z `get_pending_actions` (expiraci dělá background `action_cleanup_loop`).
- **Velikost DB = 0 v modalu Stav spojení** — `/api/connection/status` četl neexistující `state.DB_PATH`. Opraveno na `state.DB_FILE`.
- **Ollama HTTP timeout 600s → 90s** — jedno zaseknuté volání drželo workera (a semafor) až 10 minut a roztáčelo connection-storm. Bezpečně ohraničeno.
- **`_loadSparklineData is not defined`** — `script-core.js` volal funkci definovanou až v `script-modals.js` (načítá se později). Iniciální volání odloženo na `window.load` + `typeof` guard.

### Přidáno

- **Root relace viditelné i pro roli `admin`** (dřív jen `superadmin`) — `generate_modal_issues_html` v `routes/issues.py`.
- **`api.add_root_audit()`** — idempotentní (jeden aktivní záznam per server+ip, žádné duplikáty každých 5 min) + reverzní DNS (audit ukazuje `IP (hostname)` = kdo to je).
- **`faulthandler.enable()`** — při watchdog SIGABRT vypíše tracebacky všech vláken do journalu (diagnostika tuhnutí; funguje i při drženém GILu).
- **Dashboard polling 5s → 30s** (`script-core.js`) — nižší trvalá zátěž.

### Poznámky k nasazení (specifické pro auto.hpc.cz, mimo tento repozitář)

- nginx: `limit_conn 10/IP`, `proxy_read_timeout 120s`, `proxy_next_upstream off`, přímé servírování `/static/` s cache (ochrana proti connection-storm + rychlejší assety).
- HPC detektory (`sentinel-plugins-hpc`) a sběrové skripty (`Overhealth`) — viz jejich repozitáře.

---

## [2026.06.005] - 2026-06-02

**Souhrn:** Oprava LDAP přihlášení (fallback přes přímý ldap3 bind), oprava mizejících skupin logů po config reload, oprava chat inputu jako heslo, oprava DOMContentLoaded v deferred skriptech.

### Opraveno

- **LDAP přihlášení selhávalo po config reloadu** — po detekci změny `config.yaml` watcherem se volal `load_config()`, ale `ldap_manager` (flask-ldap3-login) se znovu neinicializoval → zůstal `None` → přihlášení selhálo tiše. Opraveno: `_reinit_ldap()` v `watcher.py` po každém reloadu configu.
- **LDAP fallback přes přímý ldap3 bind** — přidána záložní cesta v `check_auth()`: pokud `ldap_manager` je `None`, provede se přímý `search + bind` přes `ldap3` (bez flask-ldap3-login). Funguje pro lldap i OpenLDAP.
- **Skupiny logů zmizely po reloadu** — inotify `IN_MODIFY` firuje při prvním zapsaném bajtu souboru (ne po `close()`). `load_config()` četl neúplný `config.yaml` → `LOG_GROUPS = {}`. Opraveno: `time.sleep(1.0)` před čtením v `ConfigHandler.on_modified()`.
- **Chat input nabízel uložení jako heslo** — `name="sentinel-chat"` + `<input type="password">` v settings modalu na stejné stránce spustilo password manager. Opraveno: `type="search"` (browser neasociuje se credentials) + `autocomplete="new-password"` na všech password fieldech v settings.
- **DOMContentLoaded v deferred skriptech** — s `defer` atributem se skripty spouštějí po `DOMContentLoaded`, takže `addEventListener('DOMContentLoaded', cb)` uvnitř deferred skriptu nikdy nevyprší. Opraveno: `_onReady()` helper v `script-core.js` a `script-modals.js` (kontroluje `document.readyState`).
- **rpizero2 false alarm** — server byl v `DEFAULT_DOWN_SERVERS` (očekávaně offline), přestože je normálně online. Odstraněn ze seznamu.
- **CSS pro `input[type="search"]`** — po změně typu chat inputu ztratil styl (`flex:1`, barvy, padding). Přidán selektor vedle `input[type="text"]`.

---

## [2026.06.004] - 2026-06-02

**Souhrn:** Oprava autofixu, oprava Socket.IO offline badge za reverzním proxy, výkonnostní optimalizace načítání, nové testy.

### Opraveno

- **`execute_ollama` (EXTERNAL_OLLAMA větev)** — parametr `messages` byl ignorován; vždy se posílalo `[{"role": "user", "content": prompt}]`. Autofix volá `execute_ollama(prompt=None, messages=[system+user])`, takže API dostalo `content: null` → prázdná odpověď → "AI Error (No response field)". Nyní se `messages` použije pokud je nastaven.
- **Autofix system prompt** — upraven aby vždy vracel reálný bash příkaz (diagnostický nebo opravný), nikoliv `N/A`.
- **Socket.IO offline badge za reverzním proxy** — `transports: ['websocket']` znemožňovalo připojení přes proxy (router, Cloudflare) bez WebSocket upgrade podpory. Změněno na `['polling', 'websocket']` s `upgrade: true` — Socket.IO začíná přes HTTP long-polling (prochází každým proxy) a automaticky upgraduje na WebSocket pokud je k dispozici.

### Výkon

- **Statické soubory — Cache-Control** — změněno z `max-age=600` (10 min) na `max-age=31536000, immutable` (1 rok). Soubory mají `?v=subversion` versioning, takže cache je bezpečně invalidována při každém deploymentu.
- **`defer` na externích skriptech** — všech 7 `<script src>` tagů dostalo atribut `defer`. Prohlížeč parsuje a kreslí HTML okamžitě, skripty se stahují paralelně na pozadí a spouštějí se až po dokončení parsování.
- **`<link rel="preload">`** — přidány preload hinty pro kritické soubory (`fa.min.css`, `style.min2.css`, `socket.io.js`, `script-core.min.js`) — prohlížeč začne stahovat dříve než HTML parser discovery scan normálně dosáhne.
- **Gzip komprese** — Flask-Compress byl již nakonfigurován (level 6, min 2 KB), ověřeno že je aktivní pro JS/CSS/JSON/HTML odpovědi (~75% úspora přenosu).

### Testy

- **`tests/test_v006_features.py`** — 27 nových testů pro funkce z verze 006:
  - `TestTelemetrySave` (4 testy) — ověří že `save_telemetry_snapshot()` skutečně zapisuje do SQLite (oprava kritické chyby chybějícího INSERT)
  - `TestTelemetryBuffer` (2 testy) — buffer flush do DB, prázdný buffer bez pádu
  - `TestFalsePositiveMatching` (8 testů) — fnmatch logika vzorů, kompletní test `_is_false_positive()` s reálnou DB
  - `TestIssueDependsOn` (3 testy) — `depends_on` sloupec existuje, JSON round-trip, více závislostí
  - `TestSocketIOTransport` (4 testy) — polling transport přítomen, polling před websocket, upgrade enabled
  - `TestCacheControlHeaders` (3 testy) — `max-age=31536000`, `immutable`, absence staré hodnoty 600
  - `TestDeferredScripts` (3 testy) — všechny external scripty mají `defer`, preload hinty přítomny
- **`tests/run_tests.sh`** — přidán krok `[5/5]` pro nový test soubor

---

## [2026.06.003-hpc] - 2026-06-01

**Souhrn:** Nasazení na HPC produkční instanci (auto.hpc.cz) — kompatibilita s Rocky Linux 9.7, OpenLDAP, OpenAI-compatible Ollama proxy.

### HPC instance (auto.hpc.cz)

- **Python 3.12** — source běží přes `python3.12 -m sentinel -e` (Rocky Linux 9.7 má Python 3.9 systémový)
- **RAG / embeddingy** — opravena URL `/v1/embeddings` (OpenAI-compatible server) + parsování `data[0].embedding`
- **LDAP** — OpenLDAP vyžaduje `ldaps://` prefix v `host` poli; odstraněn hardcoded `objectClass=inetOrgPerson` (LLDAP-specific), volitelný `ldap.user_object_filter` v configu
- **`api.py`** — `DB_PATH` přejmenováno na `DB_FILE` v `state_base.py`; aliasováno pro zpětnou kompatibilitu
- **`routes/issues.py`** — ošetřeny NULL hodnoty (`plugin_name`, `host`, `last_line`) ze starší DB při renderování issue karet
- **HPC pluginy** — deduplication klíče po zdrojové IP (security) / username (login_compute) místo `hash(celý řádek)`
- **`routes/chat.py`** — limit vstupu pro group/single analýzu (posledních 8 000 / 30 000 znaků) — prevence blokování Flask threadů
- **Jazyk odpovědí** — prompty detekují jazyk uživatelského dotazu (EN→EN, CS→CS)
- **Config** — `infrastructure_mapping`, `detectors`, `prompts` doplněny do `/etc/sentinel/config.yaml`

---

## [2026.06.003] - 2026-06-01

**Souhrn:** 120 — Síťová topologie ze SNMP/CDP dat, Canvas force-directed graf.

### Přidáno

- **120 — Síťová topologie**: `topology.py` — builder z agentů + manuálních linků + SNMP CDP/LLDP.
- **API** `GET /api/topology/data` — vrátí nodes + edges pro vizualizaci.
- **Canvas force-directed graf** v Tools "Mapa" tab — iterativní simulace, skupiny jako uzly sítě, barvy dle stavu, legenda.
- **SNMP polling** background thread (spustí se pokud nakonfigurováno `topology.snmp_targets`).
- **Config** `topology.manual_links`, `topology.snmp_targets`, `topology.snmp_poll_interval`.
- **snmpwalk subprocess fallback** — pokud není nainstalován, polling se přeskočí.

---

## [2026.06.002] - 2026-06-01

**Souhrn:** Implementace 10 TODO položek: FP klasifikátor, Similar Incidents, Dep Graph, Geo Mapa, SNMP trap, Async AI worker, HTTPS/HTTP2, Settings rozšíření, UI opravy.

### Přidáno

- **057 — False Positive klasifikátor**: FP vzory v DB, auto-potlačení matching issues, správa v Tools tab.
- **059 — Similar incidents**: Jaccard text similarity nad issue_history, lupa ikona na každé kartě.
- **081 — SNMP trap receiver**: UDP listener, minimální BER parser, OID→channel mapping, bez externích závilostí.
- **118 — Geografická mapa**: Leaflet.js + OpenStreetMap, ip-api.com geolokace veřejných IP, cache 1h.
- **119 — Dependency graph**: Canvas-based vizualizace issue závislostí, barevné uzly dle stavu.
- **126 — Async AI worker**: asyncio event loop místo ThreadPoolExecutor, asyncio.Semaphore(1) pro Hailo.
- **129 — HTTPS/HTTP2**: SSL/TLS podpora v chat_service.py, hypercorn fallback pro HTTP/2, volba v sentinel_init.py.

### Opraveno

- **Chat input autofill**: -webkit-autofill CSS override (bílý text na bílém pozadí).
- **Settings**: Rozšířen o MQTT, HA, LDAP, Hailo, Log Dir sekce + restart checkbox.
- **api/config/update**: YAML load/update/write, podpora nested klíčů (mqtt.*, ldap.*, hailo_ollama.*).

---

## [2026.06.001] - 2026-06-01

**Souhrn:** Issue závislosti (depends_on) — správa závislostí mezi issues, modal, API.

### Přidáno

- **Issue závislosti (023)**: Nový sloupec `depends_on` (JSON array) v tabulce `problems`. Každé issue může záviset na N jiných issues.
- **API endpointy**: `GET/POST/DELETE /api/issues/<key>/depends`, `GET /api/issues/<key>/blocked_by`.
- **UI badge**: Issue karta zobrazuje oranžový badge s počtem závislostí (kliknutím otevře modal).
- **UI tlačítko**: Admin/superadmin vidí ikonu řetězu pro správu závislostí přímo z karty.
- **Depends modal**: Přehled na čem issue závisí + co blokuje, přidání/odebrání závislostí.

---

## [2026.05.061] - 2026-05-31

**Souhrn:** Monitoring modal — heatmap přepracována na Canvas, Graf opraven (Chart.js), UI vylepšení.

### Opraveno

- **Graf nefungoval**: `<script>` injektovaný přes `innerHTML` prohlížeč nevykoná. Přepsáno — Chart.js inicializace probíhá přímo v JS po vložení HTML. Totéž v Srovnat (agent compare charts).
- **Heatmap přepracována**: Ošklivá HTML tabulka nahrazena Canvas-based vizualizací (GitHub-styl). Barevná škála intenzity 0–maxVal, číselné hodnoty v buňkách, popisky hostů + dnů. Legenda pod grafem.

### Přidáno / Vylepšeno

- **Monitoring modal — záložky**: Odstraněny redundantní inline `style="color:..."` z tab tlačítek — `.tools-tab.active` nyní správně zvýrazní aktivní záložku.
- **Patterns inline editor**: Přidat/toggle/smazat/test regex přímo v pane bez otevírání dalšího modalu.
- **Srovnat inline tab**: `agent-compare-modal` přesunut jako tab `tools-pane-srovnat` s Chart.js grafy (opraveno inicializování).
- **Report**: Karta se 2 sloupci, date picker, preset tlačítka Dnes/7d/30d/90d, export sekce.
- **Log Viewer**: Level filter (ERROR/WARN/INFO/DEBUG), Tail, Copy, počítadlo řádků.
- **Znalostní báze**: Sekce indexovaných souborů z `/api/kb/files`.

---

## [2026.05.060] - 2026-05-31

**Souhrn:** Opravy UI, SSH stream, config přístup, správa sítě vylepšena.

### Opraveno

- **SSH stream Permission denied**: `api_ssh_stream` četl z neexistujícího `config.SSH_CONFIG` (prázdný dict → žádný `-i` klíč). Opraveno na `config.SSH_KEY_PATH` / `SSH_USER` / `SSH_JUMP_HOST`.
- **Config z UI pro admin**: `/api/config/update`, `/api/system/ssh-config`, `/api/system/ssh-key` blokovaly uživatele s rolí `admin` (vyžadovaly `superadmin`). Opraveno na `not in ('admin', 'superadmin')`.
- **sentinel-ai-vision API nepřipojeno**: JS čekal pole `d.connected`, zařízení vrací `d.status='online'`. Opraveno: `d.connected || d.status === 'online'`.
- **Header badge výška**: FA bell má vyšší aspect ratio → badge notifikací byl o ~2px vyšší. Přidáno `height:22px; box-sizing:border-box` na `.badge`.
- **Správa sítě — první otevření**: `sat-panel-alert` chyběl `display:none` → oba panely viditelné naráz.
- **Alert nodes nenačteny**: `loadSentinelAlertAgents` měl `saLoadingInProgress` guard a `modal.style.display` check blokující load; přepsáno stejným vzorem jako `loadSentinelHWDevices` (přímý fetch, žádné guardy). Původní `fetchSentinelAlertNetwork` měl 5s timeout který při studeném startu vypršel.
- **Modal otvírání agentů/alert**: `openAgentManager` a `openSentinelAlertModal` sjednoceny — delegují přes `switchSatTab('agents'/'alert')` s `loadData=true`, stejný vzor jako HW tab.

### Přidáno

- **Správa sítě — registrační modal**: Inline formuláře odstraněny z panelů; tab bar dostal tlačítko **"+ Registrovat"** (vpravo). Otevírá malý modal adaptující se dle aktivní záložky (Agent / Alert Node / HW) s polem URL, tlačítkem **Test spojení** a zobrazením tokenu.
- **Endpoint `/api/system/test-url`**: HTTP dostupnost URL (pro registrační modal, timeout 6s).

---

## [2026.05.058] - 2026-05-30

**Souhrn:** Finalizace TODO, nové testy, opravy, sync pluginů, dokumentace.

### Přidáno / Opraveno

- **Testy**: 6 nových testů pro funkce v2026.05.052–057 (agent labels, heartbeat_timeout, telemetry aggregation, issue expiry, settings)
- **Issue expiry fix**: SQLite julianday() porovnání + přepočet na sekundy
- **Překlady**: chybějící `kb_choose_file`, `kb_drop_hint`, `kb_indexed_files` (CS + EN)
- **Plugins sync**: audit_detector, ha_detector, port_detector, services_detector aktualizovány v sentinel-plugins repozitáři

---

## [2026.05.057] - 2026-05-30

**Souhrn:** Notifications modal, sjednocení integrací, PagerDuty, tools panes inline, AI pattern suggest.

### Přidáno

- **Notifications modal**: tři separátní ikony (MQTT/Teams/HA) → jedna ikona 🔔 → unified modal se záložkami MQTT/Teams/HA/Webhook/Slack/PagerDuty
- **Tools modal**: záložky Heatmap/Graf/Config diff/Topology/Changelog/AI Trend/Patterns jsou inline panes
- **Plugin Graf**: rozšířen o plugin dependency + agent graph + alert distribution
- **001** theme per-user (DB + sync při načtení)
- **004** fullscreen live tail (button + F11)
- **045** SSH multi-command (`;`) s per-subcmd allowlist check
- **055** POST /api/patterns/suggest — AI navrhne regex z historických issues
- **070** GET /api/export/prometheus_rules.yaml z SLA/escalation
- **078** PagerDuty Events v2 API

---

## [2026.05.056] - 2026-05-30

**Souhrn:** v2026.05.056 — tools modal inline panes (přechodná verze).

---

## [2026.05.055] - 2026-05-30

**Souhrn:** SSH key manager UI, AI output fix, modal z-index fix.

### Přidáno / Opraveno

- **SSH key manager**: Settings → SSH klíč (superadmin) — fingerprint, upload klíče, config user/jump
- **AI výstup**: odstraněno html.escape() z AI batch/korelace/trend, prompt upraven bez "Výstup v HTML"
- **Modal z-index**: WeakMap prevence infinite loop v MutationObserver

---

## [2026.05.054] - 2026-05-30

**Souhrn:** Push notifikace, sticky toolbar, issue collapse, telemetry compare, logrotate UI, API key brute-force, reports, SSH z issue karty, AI výsledky do chatu.

### Přidáno

- **Push notifikace** (`007`): `_checkPushNotification()` zapojena do `updateStatus()` — prohlížeč zobrazí notifikaci při nárůstu alertů
- **Sticky toolbar** (`008`): toolbar v issues modalu má `position:sticky; top:0` — zůstává viditelný při scrollování
- **Collapsed/expanded issue karty** (`009`): klik na kartu (mimo tlačítka) ji schová/rozbalí; CSS `.collapsed` třída
- **Telemetry compare** (`068`): tlačítko „Porovnat" v graph modalu → overlay druhé metriky na stejný Chart.js graf (pravá osa Y)
- **Logrotate UI trigger** (`093`): `POST /api/system/logrotate` spustí `logrotate -f /etc/logrotate.d/sentinel`
- **API key brute-force ochrana** (`103`): `check_api_key_rate_limit()` — max 20 neplatných pokusů/min per IP → 429
- **Monthly trend report** (`111`): `GET /api/reports/monthly_trend` — počty issues per kanál za 12 měsíců
- **SLA compliance report** (`112`): `GET /api/reports/sla_compliance` — % issues v SLA + aktivní porušení
- **Plugin efficiency report** (`113`): `GET /api/reports/plugin_efficiency` — ack rate, high severity, resolved per plugin
- **SSH tlačítko na issue kartě**: terminál ikona na každé issue kartě (admin+) → přímé otevření SSH modalu na daný host
- **AI výsledky do chatu**: `_batchAiAnalyze()` a `_correlateAiAnalyze()` posílají výsledek do chatu (`appendMessage`) — výsledek zůstane i po zavření modalu; 3min AbortController timeout
- **Queue detail opraven**: `/api/queue/details` vrací `pending` = `chat_queue_depth` (LLM fronta) + `db_pending` (DB task queue)

---

## [2026.05.053] - 2026-05-30

**Souhrn:** LDAP fix, config history, heartbeat per-agent, health score, SSH recording, allowed-commands I/E, telemetry batch, keyboard shortcuts.

### Opraveno

- **LDAP login regrese** (`099`): `ldap_manager` se nastavoval do `chat_service` namespace místo `auth` — `check_auth` v `auth.py` ho nikdy neviděl; opraveno přes `_auth_mod.ldap_manager = ...`

### Přidáno

- **Config history** (`092`): snapshot se ukládá při startu + při každé změně config.yaml; UI `/api/config/history` fungovalo, chyběl jen startup save
- **Heartbeat timeout per-agent** (`037`): sloupec `heartbeat_timeout` v `agents`; watchdog používá per-agent hodnotu nebo global fallback (`agent_heartbeat_timeout` v config.yaml); `GET/POST /api/agents/<h>/heartbeat-timeout`
- **Agent health score** (`039`): výpočet composite score v `get_agent_health()` — status/lag/alerty/maintenance; nový endpoint `GET /api/agents/<h>/health-score` s grade A–D; zobrazení v agent detail modal
- **SSH session recording** (`047`): output limit zvýšen 2KB→8KB; kliknutelný záznam v SSH History otvírá detail v novém okně; `GET /api/agents/<h>/ssh_history/<id>`
- **Allowed commands import/export** (`048`): `GET /api/v1/allowed-commands/export` → JSON download; `POST /api/v1/allowed-commands/import?mode=merge|replace`
- **Telemetry batch insert** (`127`): `save_telemetry()` bufferuje záznamy; background thread `_telemetry_flush_loop` flushuje každých 5s; redukce DB zápisu pro high-freq metriky
- **Keyboard shortcuts** (`002`): stisk `?` → overlay s přehledem zkratek; `Esc` zavírá overlay/modal; `r/s/a/n/1-4` pro rychlou navigaci

### Technické

- `state._telemetry_buffer`, `_telemetry_buffer_lock`, `_telemetry_flush_loop()`, `_flush_telemetry_buffer()`
- `state.get_agent_labels()`, `set_agent_labels()`, `get_agent_health()` rozšířen o `health_score`
- DB migrace: `agents.heartbeat_timeout INTEGER DEFAULT NULL`
- `config.yaml.example`: `agent_heartbeat_timeout`

---

## [2026.05.052] - 2026-05-30

**Souhrn:** Issue expiry per-kanál, telemetry agregace, SSH streaming, agent labels, Slack webhook, DB vacuum.

### Přidáno

- **Issue expiry per-kanál** (`025`): `issue_expiry_days` v config.yaml; active issues starší než N dní auto-resolved bez ohledu na agenta; per-channel granularita (infra/agent/security/root)
- **Telemetry aggregation** (`066`): `aggregate_telemetry(hours)` v state.py; raw záznamy starší než N hodin komprimovány do jednoho průměru per metric per hodinu; spouštěno v cleanup loop (03:00); konfigurovatelné `telemetry_aggregate_after_hours`
- **SSH output streaming** (`046`): `POST /api/ssh/stream` SSE endpoint; SSH modal zobrazuje výstup průběžně přes `fetch+ReadableStream` místo blokujícího čekání; safety + allowlist guard zůstává
- **Agent labels/metadata** (`038`): sloupec `labels` (JSON) v tabulce `agents`; `GET/POST /api/agents/<hostname>/labels`; UI v agent detail modalu — zobrazení, přidání, odebrání štítků; labels vráceny i v `/api/agents/<hostname>/detail`
- **Slack webhook** (`079`): sekce `slack:` v config.yaml; `_send_notification` odesílá do Slacku; `/api/integrations/slack/status`, toggle, test
- **DB vacuum** (`130`): potvrzen — existuje od v2026.05.048 (`daily_cleanup_loop`, neděle 03:00)

### Technické

- `state.aggregate_telemetry(raw_after_hours)`, `state.get_agent_labels()`, `state.set_agent_labels()`
- `config.ISSUE_EXPIRY_DAYS`, `config.TELEMETRY_AGGREGATE_AFTER_HOURS`, `config.SLACK_ENABLED/WEBHOOK_URL/CHANNEL`
- DB migrace: `ALTER TABLE agents ADD COLUMN labels TEXT DEFAULT '{}'`
- `config.yaml.example` rozšířen o `slack:`, `issue_expiry_days:`, `telemetry_aggregate_after_hours:`

---

## [2026.05.051] - 2026-05-30

**Souhrn:** Refaktoring architektury — `chat_service.py` (5994 ř.) rozdělen do Flask Blueprintů.

### Technické

- **Blueprint architektura**: `setup_routes()` nahrazena registrací 8 blueprintů; routy přesunuty do `sentinel/routes/` balíčku
- **`sentinel/auth.py`**: extrahována autentizační vrstva (`JsonFormatter`, `requires_auth`, `check_auth`, LDAP helper, session tracking, `_REVOKED_SESSIONS`)
- **`sentinel/routes/main.py`**: hlavní stránka, login/logout, SocketIO events
- **`sentinel/routes/issues.py`**: všechny `/api/issues/*`, snooze, suppress, bulk-ack, AI korelace
- **`sentinel/routes/agents.py`**: správa agentů, sentinel-hw, sentinel-alert, hailo-ollama, ingest
- **`sentinel/routes/actions.py`**: AI akce, allowed-commands, SSH execute
- **`sentinel/routes/system.py`**: sys info, config, patterns, RAG, session management, Prometheus metrics
- **`sentinel/routes/export.py`**: CSV/MD/HTML/SQL exporty
- **`sentinel/routes/integrations.py`**: Teams/HA/MQTT/Webhook integrace, inbound webhook
- **`sentinel/routes/chat.py`**: AI chat, SSE streaming, log analýza, file upload
- `chat_service.py` zkrácen z **5994 → 1840 řádků** (−69 %)
- 116 testů prošlo bez změny

---

## [2026.05.050] - 2026-05-30

**Souhrn:** Config validace, agent auto-registration, RAG hot-reload z UI, sparklines v topbar, favicon badge s počtem alertů.

### Přidáno

- **Config validace** (`091`): `_validate_config()` volaná po každém `load_config()`; detekuje neznámé klíče, výchozí heslo `CHANGE_ME`, neplatný port, neexistující cesty, špatné SLA/escalation rules; pouze WARNING log, ne fatální chyba
- **Agent auto-registration** (`036`): `auto_register_token` v config.yaml; agent pošle tento token → Sentinel ho automaticky zaregistruje a vygeneruje unikátní token; prázdné = vypnuto
- **RAG hot-reload z UI** (`058`): `POST /api/rag/reindex` spustí re-indexaci v background threadu; `GET /api/rag/status` vrátí stav; tlačítko "Re-index KB" v Settings modal s polling statusu každé 2s
- **Sparklines v topbar** (`069`): mini Canvas sparkline v Issues badge (12h trend počtu alertů); data z `health_snapshots`; aktualizace každých 5 minut
- **Favicon badge** (`006`): Canvas API dynamicky překresluje favicon — červené číslo s celkovým počtem alertů; title baru aktualizován na `(N) Sentinel Commander`; aktualizováno při každém `updateStatus()`

### Technické

- `_validate_config()` s `_KNOWN_KEYS` sada v config.py
- `AUTO_REGISTER_TOKEN` v config.py; auto-reg v ingest endpointu před `verify_agent_token`
- `_updateFaviconBadge(count)`, `_loadSparklineData()`, `_drawSparkline()` v script.js
- `reindexRag()` s async polling `GET /api/rag/status`

---

## [2026.05.049] - 2026-05-30

**Souhrn:** Session management, CSP hlavičky, bulk acknowledge, issue assignee, AI trend report.

### Přidáno

- **Session management** (`101`): tabulka `active_sessions`; sledování aktivních přihlášení (username, role, IP, user agent, last_seen); superadmin může revokovat libovolnou session; revokovані UUID v in-memory blacklistu; `prune_stale_sessions(24h)` v cleanup loop; odkaz v Settings modalu
- **CSP hlavičky** (`104`): `after_request` handler přidá `Content-Security-Policy`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy`, `Permissions-Policy` ke každé Flask response
- **Bulk acknowledge** (`024`): tlačítko "Potvrdit" v bulk action baru; `POST /api/issues/bulk_acknowledge`; potvrdí všechny vybrané issues naráz
- **Issue assignee** (`021`): sloupec `assigned_to` v problems; `POST /api/issues/<kb64>/assign`; `GET /api/users/list`; badge `@username` na kartě; kliknutím otevře picker uživatelů; `@—` pro rychlé přiřazení (admin+)
- **AI trend report** (`056`): `POST /api/analyze/trend_report?days=7`; LLM analyzuje top pluginy, hosté, SLA violations; tlačítko "AI Trend" v Tools modal; výsledek v changelog modal

### Technické

- `active_sessions` tabulka v DB; `session_register()`, `session_touch()`, `session_remove()`, `list_sessions()`, `revoke_session()`, `prune_stale_sessions()`
- `_REVOKED_SESSIONS` in-memory set; `_SESSION_TOUCH_TS` throttle dict (touch max 1×/min)
- Session UUID ukládán do Flask session jako `_suuid`; registrace při loginu, mazání při logout
- `assign_issue(key, username)` s idempotentní DB migrací `assigned_to` sloupce

---

## [2026.05.048] - 2026-05-30

**Souhrn:** Triage view, audit CSV, SSH history, AI korelace, Grafana export, maintenance notifikace, per-agent thresholds, self-monitor webhook, issue merge, týdenní digest. Fix: AI Souhrn zobrazuje výsledek přímo v modal okně.

### Přidáno

- **Issue triage view**: `GET /api/issues/triage` — urgency score = severity×3 + SLA ratio×2 + occurrence score; tlačítko "🔥 Triage" zobrazí seřazený panel přímo v issues modal
- **Audit trail CSV**: `GET /api/export/audit.csv` — action_audit + actions JOIN, admin+
- **SSH history per host**: `GET /api/agents/<hostname>/ssh_history`; zobrazeno v agent detail modalu (SSH History sekce)
- **AI korelace (root cause)**: `POST /api/analyze/correlate` — LLM grupuje issues dle příčiny; tlačítko "Korelace" vedle AI Souhrn
- **Grafana dashboard export**: `GET /api/export/grafana_dashboard.json` — Grafana JSON s panely pro Prometheus metriky Sentinelu
- **Maintenance notifikace**: při vstupu agenta do maintenance → notifikace přes HA/webhook/MQTT
- **Per-agent thresholds**: tabulka `agent_thresholds`; `GET/POST /api/agents/<hostname>/thresholds`, `DELETE /api/agents/thresholds/<id>`; UI v agent detail modalu (přidat/smazat)
- **Self-monitoring webhook**: `self_monitor.webhook_url` v config.yaml; Sentinel posílá vlastní health JSON každých N sekund
- **Issue merge**: `POST /api/issues/<kb64>/merge` — linked issue → `merged_into` + resolved; `merged_into` sloupec v problems tabulce
- **Týdenní digest**: `weekly_report.day/hour` v config.yaml; obsah: top recurring, SLA violations, offline agenti
- **Fix AI Souhrn**: výsledek se zobrazí přímo v issues modal jako barevný panel (ne v chatu)

### Technické

- `ssh_execute_log`, `agent_thresholds` tabulky; `merged_into` sloupec v problems
- `SELF_MONITOR_WEBHOOK`, `SELF_MONITOR_INTERVAL`, `WEEKLY_REPORT_DAY/HOUR` v config.py
- `state.log_ssh_execute()`, `get_ssh_history()`, `merge_issues()`, `get_triage_issues()`
- `state.set_agent_threshold()`, `get_agent_thresholds()`, `delete_agent_threshold()`
- `_run_self_monitor_webhook()`, `_send_weekly_report()` metody ChatService

---

## [2026.05.047] - 2026-05-30

**Souhrn:** Recurring detection, agent config push, telemetry alerts, dashboard layout, topology, changelog, pattern editor, InfluxDB, health history, SSH modal (admin+).

### Přidáno

- **Recurring issues**: issue s `occurrence_count >= 3` za 24h → automaticky tag `recurring` + bump severity na `high`
- **Agent config push**: `POST /api/agents/<hostname>/config` uloží JSON; při dalším ingestu vrácen v response jako `config_update`; tabulka `agent_config_queue`
- **Telemetry alerting rules**: `telemetry_alerts:` v config.yaml — pevné thresholdy (above/below) per fnmatch metriky; throttle 1h; vytváří TALERT issue
- **Dashboard widget layout**: `openDashLayout()` — toggle viditelnosti sys monitor sekcí; stav v localStorage; automaticky aplikován po každém refresh sys monitoru
- **Síťová mapa agentů** (topology): modal s kartami agentů seskupenými do skupin; barva = stav; data lag badge; klik → agent detail
- **Changelog**: `GET /api/changelog` — git log posledních 40 commitů; modal s ikonami dle typu (feat/fix/chore/docs)
- **Log Pattern Editor**: UI pro přidání custom regexů; regex tester; toggle/delete; tabulka `custom_patterns`; `GET/POST /api/patterns`, `DELETE/toggle /api/patterns/<id>`, `POST /api/patterns/test`
- **InfluxDB export**: `influxdb:` sekce v config.yaml; každý telemetrický snapshot zapisuje do InfluxDB line protocol přes HTTP (non-blocking thread)
- **Health Score Historie**: tabulka `health_snapshots` (hourly); `GET /api/health/history`; Chart.js graf score+issues v modal (kliknutím na score circle v sys monitor)
- **SSH modal (admin/superadmin only)**: `POST /api/ssh/execute` — host + command přes allowlist + safety classifier; modal otevíratelný z agent detail (tlačítko SSH); výstup v monospace poli
- **i18n**: nové klíče CS+EN pro všechny nové funkce

### Technické

- `agent_config_queue`, `health_snapshots`, `custom_patterns` tabulky v DB
- `TELEMETRY_ALERTS`, `INFLUXDB`, `SLA_RULES` v config.py
- `_write_influxdb()` non-blocking background thread
- `_save_health_snapshot()` voláno každou hodinu z cleanup loop
- SSH endpoint: role guard admin+, safety + allowlist check

---

## [2026.05.046] - 2026-05-30

**Souhrn:** Komentářové šablony, error logging do DB, SLA tracking, host heatmap, inbound webhook, plugin dependency graph, config diff.

### Přidáno

- **Komentářové šablony**: tabulka `comment_templates`; API `GET/POST /api/comments/templates`, `DELETE /api/comments/templates/<id>`; tlačítko "Šablona" v comment input → popup picker vyplní text
- **Sentinel error log**: Python `_DBErrorHandler` zachycuje ERROR/CRITICAL ze všech sentinel loggerů → tabulka `sentinel_errors`; `GET /api/system/errors`; odkaz "Chyby systému" v sys monitor (admin+); prune po 7 dnech
- **SLA tracking**: `sla_rules:` v config.yaml (channel → hours); badge na issue kartě — oranžový (≤25% zbývá), červený "SLA +Nh" (po vypršení)
- **Host heatmap**: `GET /api/alerts/host_heatmap?days=7`; barevná matice host × den s počty alertů; tlačítko Heatmap v Tools; výběr 7/14/30 dní
- **Inbound webhook**: `POST /api/inbound/webhook?token=X` — mapuje Grafana/Alertmanager/Zabbix JSON na `save_problem()`; klíče: host, plugin, message, severity, status; `inbound_webhook.token` v config.yaml
- **Plugin dependency graph**: `GET /api/plugins/graph` — nodes (log, plugin, channel) + edges; vizualizace v Tools modal jako třísloupkový layout
- **Config diff**: `GET /api/config/diff` — unified diff current config vs. example; barevné zobrazení v modalu; tlačítko v Tools
- **i18n**: nové klíče CS+EN pro templates, errors, heatmap, SLA, config diff

### Technické

- `comment_templates` a `sentinel_errors` tabulky v DB
- `SLA_RULES: dict`, `INBOUND_WEBHOOK_TOKEN: str` v config.py
- DB error handler: `_DBErrorHandler(logging.Handler)` registrován na `logging.getLogger('sentinel')`
- `state.get_host_heatmap()`, `get_comment_templates()`, `add_comment_template()`, `get_sentinel_errors()`, `prune_sentinel_errors()`

---

## [2026.05.045] - 2026-05-29

**Souhrn:** Issue workflow (acknowledged), SSH jump host, plugin hot-reload, telemetrie grafy v agent detail, escalation pravidla, logrotate, REST API klíče, issue timeline.

### Přidáno

- **Issue acknowledged stav**: žlutý border, badge `✓ POTVRZENO — uživatel`; tlačítko ✓✓ na kartě; API `POST /api/issues/<kb64>/acknowledge|unacknowledge`; zahrnut v `get_active_issues()`
- **SSH jump host (ProxyJump)**: `ssh_execution.jump_host` v config.yaml; SSH cmd rozšířen o `-J bastion` pokud nastaven
- **Plugin hot-reload**: `POST /api/plugins/reload` — znovu načte pluginy bez restartu; tlačítko v Settings modal (superadmin)
- **Telemetrie grafy v agent detail**: Chart.js sparklines pro top-4 metriky agenta (24h); zobrazeny v agent detail modalu
- **Escalation pravidla**: `escalation_rules:` v config.yaml; background loop (60s) zvyšuje severity issues starších než N hodin; notifikace přes HA/webhook/MQTT (bez Teams)
- **Logrotate**: `/etc/logrotate.d/sentinel` — daily, rotate 14, compress, copytruncate; install.sh to vytváří automaticky
- **REST API klíče**: tabulka `api_keys` (name, scope, hash, expiry); `POST /api/apikeys` vrátí raw token (jednou); DB ověření v `requires_auth`; management UI v Settings (superadmin); scope: read/write/admin → viewer/admin/superadmin
- **Issue timeline**: `GET /api/issues/<kb64>/timeline` — chronologická osa: komentáře + auto-remediace + action audit + acknowledge + tagy; zobrazena v comments modalu přes tlačítko "Timeline"
- **i18n**: nové klíče CS+EN pro acknowledge, escalation, API keys, timeline, plugin reload

### Technické

- `acknowledged_by` + `acknowledged_at` sloupce v `problems` tabulce
- `api_keys` tabulka s SHA-256 hashem tokenu
- `state.verify_api_key()`, `create_api_key()`, `list_api_keys()`, `delete_api_key()`
- `state.acknowledge_issue()`, `unacknowledge_issue()`
- `state.get_issue_timeline()` — UNION komentáře + auto-remediace + action audit + tagy

---

## [2026.05.044] - 2026-05-29

**Souhrn:** Issue prioritizace, auto-remediace service/mount selhání, issue tagging, tag cloud, agent detail modal, batch AI analýza, API dokumentace (OpenAPI/Swagger), action audit log UI, occurrence counter, agent data lag tracking, enhanced daily digest.

### Přidáno

- **Issue severity (priorita)**: sloupec `severity` (low/medium/high/critical) v `problems` tabulce; barevný badge na kartě (🔴🟠🟡⚪); popup picker kliknutím (admin+); API `POST /api/issues/<kb64>/severity`
- **Auto-remediace**: jednoráz. SSH oprava při novém selhání služby (`systemctl restart *.service`) nebo mount problému (`mount -a`); podmínka: příkaz musí být v `allowed_commands` s `auto_execute=1`; úspěch → stav `OVĚŘOVÁNÍ`; selhání → nové issue `AUTOFAIL|...` s badge `⚡ AUTO-OPRAVA SELHALA` a severity=critical
- **Výchozí allowed_commands**: seed při prázdné tabulce — `systemctl restart *.service`, `mount -a`, `df -h`, `systemctl status *.service` (auto_execute), + manuální příkazy pro schválení
- **Issue tagging**: tabulka `issue_tags`; API `GET/POST /api/issues/<kb64>/tags`, `DELETE /api/issues/tags/<id>`, `GET /api/issues/tags/all|counts`; tag pills na kartách; klik na tag filtruje; tag modal (přidat/smazat); `#tag` filtr v search baru
- **Auto-tag pravidla**: sekce `auto_tags:` v `config.yaml`; fnmatch glob na plugin/host/channel; tag přiřazen automaticky při novém issue
- **Tag cloud**: tlačítko 🏷 v issues toolbar → floating panel; velikost textu proporcionální počtu; klik filtruje issues
- **Agent detail modal**: klik na agenta otevře modal s info tabulkou (lag, verze, skupina, registrace), statistikami alertů 24h/7d/total, seznamem aktivních issues se severity barvami
- **Batch AI analýza**: tlačítko "AI Souhrn" v issues modal → `POST /api/analyze/active_issues`; max 50 issues → LLM souhrn s akcemi; výsledek v chat
- **OpenAPI/Swagger**: `GET /api/docs` (Swagger UI), `GET /api/openapi.json` — ~30 endpointů zdokumentováno se schématy
- **Action audit log UI**: tlačítko v Akce & AI Návrhy → modal s plným audit logem; fulltextový filter; barevné event badges; API `GET /api/actions/audit_log`
- **Occurrence counter**: sloupec `occurrence_count` v `problems`; badge `×N` na kartě + "od DD.MM HH:MM" datum prvního výskytu
- **Agent data lag**: sloupec `last_data_lag_ms`; ingest počítá rozdíl `ingest_time − data_timestamp` z payloadu; zobrazeno v Agent Health (zelená/oranžová/žlutá dle zpoždění)
- **Agent version v health řádku**: SHA verze v podtitulku agenta v health dashboardu
- **Enhanced daily digest**: top 5 pluginů, top 5 hostů, jmenovitý seznam offline agentů
- **Agent self-check API**: `GET /api/agents/<hostname>/issues`, `GET /api/agents/<hostname>/telemetry`
- **i18n**: nové klíče pro severity, auto-remediaci, tagy, batch AI, agent detail (CS + EN)

---

## [2026.05.043] - 2026-05-29

**Souhrn:** Výkon DB, UX vylepšení, anomaly detection, backup, rozšířená konfigurace.

### Přidáno

- **plugin_name / host / last_line jako sloupce**: migrace `problems` tabulky, backfill, indexy — odstraněn pomalý `json_extract`
- **Maint windows UX**: klikatelné dny týdne (Po–Ne) místo číselného textpole; čitelné zobrazení v seznamu
- **Bulk maintenance skupiny**: tlačítka 30m / 2h / ✕ v group header Agent Health; API `POST /api/agents/group/<group>/maintenance`
- **Resolve notifikace pro security**: při `ok`/`resolved` statusu i auto-reconcile — odešle `✅ VYŘEŠENO` přes Teams/HA/webhook
- **Telemetry anomaly detection**: `save_telemetry_snapshot()` detekuje spike >3σ od 24h průměru (min 30 vzorků, throttle 1h) → issue `TELEMETRY_ANOMALY`
- **DB backup**: `GET /api/export/db_backup` — SQL dump přes `sqlite3.backup()`, odkaz v sys monitor (superadmin)
- **SSH konfigurace**: sekce `ssh_execution:` v `config.yaml` — `key_path`, `user` s fallbackem na defaults
- **Denní report čas**: `analytics.daily_report_hour` v `config.yaml` (default 8)

---

## [2026.05.042] - 2026-05-29

**Souhrn:** Nové funkce — telemetry CSV, HA thresholds, alert suppression rules, agent version tracking, WebSocket reconnect.

### Přidáno

- **Telemetry CSV export**: `GET /api/export/telemetry.csv?days=7&category=HomeAssistant&metric=` — odkaz v status table vedle incidents CSV
- **HA sensor thresholdy konfigurovatelné**: sekce `ha_thresholds:` v `config.yaml` — battery, disk/server/RPi teploty, napětí, proud, 3D tisk; fallback na původní hardcoded hodnoty
- **Alert suppression rules**: tabulka `suppress_rules` (host_pattern glob + plugin_pattern glob) — filtruje `get_active_issues()`; UI tab "Suprese" v Tools modalu (admin/superadmin); API `GET/POST/DELETE /api/suppress/rules`
- **Agent version tracking**: sloupec `agent_version` v `agents` tabulce; ingest zachytí SHA z top-level `version`/`agent_sha` fieldu nebo z eventu `agent_core_updater`; zobrazeno v agent detail modalu
- **WebSocket reconnection**: explicitní `io()` konfigurace (15 pokusů, backoff 1–15 s); badge zobrazuje "Reconnecting N/15…"; `reconnect_failed` → výzva k reloadu; po reconnectu: `updateStatus()` + restart live tail SSE

### Opraveno

- **KeyError `'ingest'`**: `request_history` byl `defaultdict` s pevnými klíči `{chat, upload}` — přístup na `'ingest'` padil celý ingest endpoint → všichni agenti offline; opraveno na `defaultdict(deque)`
- **sentinel-ai-vision "Invalid hostname"**: `/api/sentinel-hw/<hostname>/live` odmítal hostname bez prefixu `sentinel-hw-`; opraveno na DB lookup `category='hw'`

---

## [2026.05.041] - 2026-05-29

**Souhrn:** Bezpečnostní fix SSH klíče + opravy UI chyb.

### Opraveno

- **#9 SSH akce — klíč a uživatel**: `actions.py` nyní používá `-i /opt/Sentinel/conf/.id_ed25519 -l root`; klíč odebrán z git trackingu, `conf/` přidáno do `.gitignore`
- **#1 Modal skupiny pluginů**: `<details>` skupiny si pamatují open stav při 3s auto-refreshi modalu
- **#2 RAG badge**: ukazuje `Vector` / `Text` bez zbytečného prefixu `RAG:`
- **#3 AI latence**: latence se zapisuje i při `GeneratorExit` (přerušený SSE stream)
- **#4 Integration modal**: tlačítka Toggle/Test mají flex layout a stejnou šířku
- **#5 Verze**: opravena na `2026.05.041` v `config.py`
- **#6 Historie issues**: UNION s `problems` tabulkou → zobrazuje i aktivní issues s badge AKTIVNÍ/VYŘEŠEN
- **#7 Animace AI**: `analyzeFile` / `analyzeGroup` zobrazují thinking bubble při čekání
- **#8 Action tlačítka**: uniformní 32×32px flex layout v pending actions tabulce

---

## [2026.05.040] - 2026-05-29

**Souhrn:** Oprava 21 chyb z chyby.md + nové funkce (notifikace, Prometheus, sparklines, KB upload).

### Opraveno

- **#1 Modal filter/bulk výběr**: chyběly `data-issue-card` atributy v `generate_modal_issues_html()` — filter, checkboxy a bulk operace nyní fungují; přidán okamžitý refresh po smazání/ignorování
- **#5 Agent Health — datum registrace**: backfill `registered_at` z `last_seen` pro starší agenty; ON CONFLICT v `register_new_agent()` zachovává původní datum místo přepsání
- **#7 Root audit — garbage IP**: smazáno 344 záznamů (timestamps jako `16`, `12`; tmux sessions); server-side regex zpřísněn na IPv4/hostname
- **#8 Predikce — výběr senzorů**: toggle skrytí senzoru (👁 ikona), uložení v `kv_settings`, reset; sekce "skryté senzory"
- **#9 "Spolupracovníci"**: opraven překlad tabu `other_collaborator_tab`
- **#13 Root audit — špatný formát**: server-side IP regex preferuje IPv4, odmítá timestampy (12:01 → "Neznámá IP")
- **#14 Kopírování — Browser restriction**: přidána `safeCopyText()` s `execCommand` fallbackem a modal pro ruční kopírování
- **#18 Autofix**: opraven system/user prompt (bez ukázkového JSONu v user zprávě); post-processing odmítá placeholder text
- **#21 Více IP adres**: `ip_addresses` JSON sloupec v agents tabulce, ukládáno při každém ingestu, zobrazeno v detail modalu

### Přidáno

- **#4 Alert timeline redesign**: heatmap přetočena (řádky = dny, sloupce = hodiny); KB tab přepracován s drag&drop uploadem souborů, listingem a mazáním
- **Automatické notifikace** (`_send_notification()`): při novém security/root/clusters alertu odešle přes Teams/webhook/HA; throttling 1x/hod na klíč
- **Prometheus `/metrics` endpoint**: sentinel_info, active_issues, agent_online, telemetry gauges; auth přes scrape_token nebo session
- **Dashboard temperature sparklines**: top-6 hostů dle teploty, SVG sparkline grafy bez Chart.js
- **KB upload/listing/delete API**: `POST /api/kb/upload`, `GET /api/kb/files`, `POST /api/kb/delete`
- **DB VACUUM**: jednorázový (22→16 MB) + týdenní automatický ve watchdogu

### Technická oprava

- `request.json` → `request.get_json(silent=True) or {}` na 5 endpointech (ochrana před 500 při non-JSON body)

---

## [2026.05.034] - 2026-05-27

**Souhrn:** Oprava watchdog chyby — agent s timezone-naive `last_seen` způsoboval error každou minutu.

### Opraveno

- **Watchdog datetime crash** (`state.py`): `sentinel-hw-rpizero2` měl uložený `last_seen` bez timezone info; porovnání s `datetime.now(timezone.utc)` házelo `can't subtract offset-naive and offset-aware datetimes` každou minutu; opraveno přidáním `replace(tzinfo=timezone.utc)` pro naive datetime po parsování

---

## [2026.05.033] - 2026-05-27

**Souhrn:** Oprava chatu — odpověď přepsána chybou po dokončení streamu; přidán `hailo_done` flag a `reader.cancel()` po přijetí `done`.

### Opraveno

- **Chat "přepsání odpovědi chybou"** (`chat_service.py`, `script.js`): po úspěšném streamu hailo-ollama přišel `done:true`, JS finalizoval odpověď, ale pak `reader.read()` zavolal znovu a zachytil exception při uzavření spojení → catch blok přepsal celou odpověď textem „Chyba komunikace"; opraveno dvojitě: (1) JS po `ev.done` okamžitě volá `reader.cancel()` a vrátí se, (2) server nastaví `hailo_done=True` a při exception po dokončení ignoruje chybu bez spuštění CPU fallbacku

---

## [2026.05.032] - 2026-05-27

**Souhrn:** Oprava chatu — hailo-ollama `/v1/chat/completions` odmítá `stream:true`; přepnuto na `/api/chat` s nativním Ollama formátem.

### Opraveno

- **Chat "communication error"** (`chat_service.py`): streaming chat posílal `stream:true` na `/v1/chat/completions` — hailo-ollama vrátil 400 `"streaming not supported on this endpoint"`; opraveno přepnutím na `/api/chat` (odvozeno z URL) s nativním Ollama wire formátem (`message.content` místo `choices[0].delta.content`, `done:true` jako stop signál); fallback na CPU ollama při chybě NPU zachován

---

## [2026.05.031] - 2026-05-27

**Souhrn:** Agent detail panel — metadata, issue statistiky, poznámky a regenerace tokenu přímo z UI.

### Přidáno

- **`/api/agents/<hostname>/detail`** (`chat_service.py`): vrací metadata agenta (status, last_seen, registered_at), počet aktivních issues, počet resolved issues za 7 dní, posledních 10 issues
- **`/api/agents/<hostname>/notes`** (`chat_service.py`): uloží poznámku do `agents.notes` sloupce (admin+)
- **`/api/agents/<hostname>/regenerate-token`** (`chat_service.py`): vygeneruje nový token a zapíše do DB; vrátí nový token pro zobrazení v token modalu (superadmin only)
- **Agent detail modal** (`script.js`): kliknutí na agenta nyní zobrazí: status badge, last_seen, registered_at, počet issues, resolved za 7 dní; posledních 10 aktivních issues; editovatelná poznámka; tlačítko Regenerovat token (superadmin)

---

## [2026.05.030] - 2026-05-27

**Souhrn:** Tlačítko „Test" v integračním modalu — ověření funkčnosti Teams, HA, MQTT, Webhook bez čekání na reálný alert.

### Přidáno

- **Test notifikace** (`chat_service.py`, `script.js`): každý integrační modal (Teams, Home Assistant, MQTT, Webhook) nyní obsahuje tlačítko **Test** vedle Toggle; endpoint `/api/integrations/<name>/test` odešle testovací zprávu přímo (bypasses `ENABLED` flag) a vrátí výsledek; výstup se zobrazí pod tlačítkem (✅ OK nebo ❌ chyba)

---

## [2026.05.029] - 2026-05-27

**Souhrn:** Confirm modal pro spuštění akcí — místo `confirm()` se zobrazí plný modal s příkazem, serverem a risk skóre; skutečná SSH exekuce (ne dry run).

### Změněno

- **Confirm execute modal** (`index.html`, `script.js`): kliknutí na ▶ v panelu Akcí & AI Návrhů otevře modální okno zobrazující příkaz, node, cluster, risk badge, důvod a varování o nevratnosti akce; tlačítko **Spustit** provede akci, výstup SSH se zobrazí přímo v modalu; `_actionCache` zásobuje modal daty bez dalšího fetch
- **Skutečná exekuce** (`chat_service.py`, `state.py`): endpoint `/api/v1/actions/<id>/execute` nyní před voláním SSH nastaví mode=`approved` (`state.approve_action_mode()`), čímž zruší dry_run guard v `run_ssh_command_real` — akce se skutečně provede přes SSH

---

## [2026.05.028] - 2026-05-27

**Souhrn:** Kompletní přepis `hailo_models.py` — Unicode TUI, htop-style HW bary, TPS srovnávací graf, NPU statistiky, disk usage.

### Změněno

- **`hailo_models.py` — TUI rewrite** (440 → 619 řádků):
  - **Unicode box drawing** (`┌─┐│└┘`) v `box()` pro modální okna stahování/mazání
  - **`draw_header()`**: htop-style CPU/RAM progressbary s `█`/`░` znaky, síťový RX/TX (MB/s), NPU arch + FW verze (`hailortcli fw-control identify`), hailo-ollama service status (●ONLINE/●OFFLINE), počet stažených modelů, disk usage (GB), uptime systému
  - **`draw_detail()`**: TPS bar chart relativní vůči max TPS celé databáze, typ/zaměření/vydání/kontext, česky popsaný detail modelu
  - **`draw_compare()`** — nový pohled přepínaný klávesou `[S]`: všechny modely seřazené od nejrychlejšího, ASCII bar graf výkonu vedle každého modelu, ● = staženo, legenda
  - **`TYPE_COLORS`**: barevné mapování podle kategorie modelu (LLM=cyan, Coder=green, Logic=yellow, Instruct/Agent=magenta, Vision=blue, Audio=bright)
  - **`MODEL_DB`**: pole `tps` změněno z string na float, přidáno `size_gb` (float) pro programatický výpočet
  - **`disk_usage_mb()`**: nová helper funkce pro součet velikosti souborů v `MODELS_DIR`
  - **`htop_bar()` / `bar()`**: extrahované pomocné funkce pro konzistentní kreslení progress barů
  - **Scroll indikátor** `▐` pro dlouhé seznamy modelů
  - **`argparse`** s `--url` a `--models-dir`, `get_hailo_info()` a `_hailo_svc_cache` zachovány
  - Veškerý text v češtině s diakritikou

---

## [2026.05.027] - 2026-05-27

**Souhrn:** Nasazení sentinel-agentů na všechny hosty, oprava konfigurace, výluky HW zařízení z panelu klientů.

### Přidáno

- **Masové nasazení agentů** (`pct exec/push`): sentinel-agent nainstalován na 16 LXC kontejnerů (pihole, komga, audiobookshelf, uptimekuma, mariadb, navidrome, octoprint, spoolman, lldap, proxmox-backup-server, gitea, jellyfin, motioneye, downloader, minecraft, nextcloud); každý s vlastním tokenem a konfigurací odpovídající službám a mountům
- **`excluded_client_ips`** (`config.py`, `chat_service.py`): konfigurovatelný seznam IP adres hardwarových zařízení, která se nemají zobrazovat v panelu připojených klientů; výchozí 192.168.2.110 (sentinel-hw rpizero2)
- **`IGNORED_FAILED_SERVICES`** (`config.py`): konfigurovatelný seznam services ignorovaných při detekci i auto-remediaci (výchozí: motd-news.service, apt-news.service)
- **Auto-resolve `PORTS|*` issues**: port_detector nyní resolví PORTS alert, jakmile se port list stabilizuje (předtím donekonečna refreshoval `last_seen`)
- **Reconciliation `SERVICE_FAILED|*` issues**: services_detector na konci každého scanu resolví service issues, které nejsou v aktuálním logu

### Opraveno

- **Agent config — root_login_ignore_ips**: přidáno 192.168.2.115 na všechny hosty (rpi5, rpi, docs, proxy, server, semaphore)
- **Server mounts config**: oprava formátu mountů (list stringů → list objektů s `path:` a `severity:`)
- **Modal integrace**: toggle po přepnutí refreshuje obsah modalu (status tečka a popis se okamžitě aktualizuje)

---

## [2026.05.026] - 2026-05-26

**Souhrn:** Oprava toggleu integrací (Teams, HA, MQTT, Webhook) na read-only filesystému a oprava zobrazení stavu po přepnutí.

### Opraveno

- **Integration toggle errno 30** (`chat_service.py`, `state.py`, `config.py`): endpoint `/api/integrations/<name>/toggle` se pokoušel zapisovat do `/etc/sentinel/config.yaml` na read-only FS; přepnut na in-memory přepínání (`setattr(config, ...)`) s persistencí do SQLite (`kv_settings` tabulka); `_apply_db_overrides()` obnoví stav při restartu
- **Status po toggleu neaktuální** (`script.js`): modal integrace po přepnutí neukazoval nový stav (tečka a popis zůstaly staré); `toggleIntegration()` nyní po úspěchu volá `openIntegrationModal()` pro refresh obsahu

---

## [2026.05.025] - 2026-05-26

**Souhrn:** Auto-resolve issues — issues se automaticky resolví, pokud je agent přestane hlásit. Dvě vrstvy: ingest reconciliation (rychlá, po 3 chybějících reportech) a time-based záchranná síť (ONLINE agent bez update déle než N hodin).

### Přidáno

- **`reconcile_agent_issues(hostname, reported_keys)`** (`state.py`): po každém ingestu porovná aktivní issues v DB s tím, co agent aktuálně hlásí; issue chybějící v N po sobě jdoucích reportech (`AUTO_RESOLVE_MISSING_COUNT`, default 3) je automaticky resolved
- **Time-based auto-resolve** (`state.py`, `auto_resolve_old_problems`): aktivní issues z ONLINE agentů, které nebyly aktualizovány déle než `AUTO_RESOLVE_HOURS` hodin (default 4), jsou automaticky resolved — záchytná síť pro pluginy, které nevysílají explicitní OK status
- **`AUTO_RESOLVE_HOURS`** a **`AUTO_RESOLVE_MISSING_COUNT`** (`config.py`): konfigurovatelné přes `config.yaml` (`auto_resolve_hours`, `auto_resolve_missing_count`)
- **SocketIO `issue_resolved`** (`chat_service.py`, `script.js`): server emituje event při auto-resolve; frontend okamžitě aktualizuje UI

---

## [2026.05.024] - 2026-05-26

**Souhrn:** Oprava sentinel-hw proxy (session-based auth) a odstraněn dead-code duplikátních standalone modálů.

### Opraveno

- **sentinel-hw proxy `/api/sentinel-hw/<hostname>/live`** (`chat_service.py`): zařízení (RPi Zero 2) používá Flask session auth, ne Bearer token; přidána `_hw_get_session()` — přihlásí se přes `/login` (zkouší config credentials, fallback `admin/sentinel`), cachuje session v `_hw_sessions`, při expiraci se automaticky znovu přihlásí
- **Prázdné tools panely — agent health, alert timeline, plugin statistiky** (`index.html`): odstraněny 4 staré standalone modály s duplicitními HTML ID (`#maint-modal`, `#agent-health-modal`, `#timeline-modal`, `#plugin-stats-modal`); `getElementById` vracel první (skrytý) element místo tools pane — dead code způsoboval prázdné panely

---

## [2026.05.023] - 2026-05-26

**Souhrn:** Opravy prázdných dashboardů, špatného počtu agentů, RAG modalu a bugu s připojenými klienty. Audit instalace.

### Opraveno

- **`state.py` — špatný název sloupce** (`created_at` → `last_seen`): `get_agent_health()`, `get_alert_timeline()`, `get_plugin_stats()` používaly neexistující sloupec `created_at`; nahrazeno `last_seen`
- **`state.py` — plugin_name sloupec neexistuje**: `plugin_name` je uložen v JSON poli `details`; opraveno na `json_extract(details, '$.plugin_name')` v SQL a `json.loads(details)['plugin_name']` v Pythonu
- **Počet agentů (10/11 → 9/8)**: badge JS, `api_dashboard` a `get_detailed_metrics()` nově filtrují `sentinel-hw-*` a `sentinel-alert` z počtu agentů — jsou to satelitní uzly, ne standardní agenti
- **RAG modal — "unknown"**: `api_rag_info` volal špatné klíče; přepsáno na `rag.rag_system.get_metrics()` s klíči `rag_model`, `rag_db_items`, `rag_chunks_loaded`
- **Připojení klienti — sentinel-hw jako "admin"**: `requires_auth` decorator trackoval všechny autentizované požadavky; přidán skip pro agent paths (`/api/v1/`, `/api/sentinel-hw/`, `/api/sentinel-alert`)
- **Connection modal — AI sekce odstraněna**: zobrazuje pouze server a integrace; AI engine sekce odebrána
- **Maintenance windows redesign**: flex layout s labely, zaoblené rohy
- **Integration modal** (`script.js`, `i18n.js`): async fetch stavu, tabulka detailů, toggle pro admin/superadmin

### Přidáno

- **`/api/integrations/<name>/status`** (`chat_service.py`): endpoint vrací stav konkrétní integrace s citlivými daty filtrovanými (tokeny zkráceny, hesla skryta)
- **7 nových testů** (`tests/test_improvements.py`): MQTT pole, HA token nezveřejněn, Teams bez webhook URLs, webhook URL zkrácena, webhook secret skryt, struktura connection status

---

## [2026.05.022] - 2026-05-26

**Souhrn:** Integration modal s detaily spojení a novým endpoint `/api/integrations/<name>/status`.

### Přidáno

- **Integration Status endpoint** (`chat_service.py`): `GET /api/integrations/<name>/status` vrací podrobný stav každé integrace (mqtt/ha/teams/webhook/rag/ai) s filtrovanými citlivými hodnotami
- **Integration modal redesign** (`script.js`, `i18n.js`, `index.html`): klik na integraci otevírá modal s tabulkou detailů a togglem; šířka 500px; admin/superadmin vidí přepínač

---

## [2026.05.021] - 2026-05-26

**Souhrn:** Connection status modal, viewer/operator role enforcement v pending actions, operator bez delete/ignore, theme persistence bez flickeru, regenerace tokenů pro sentinel-alert agenty.

### Přidáno

- **Connection Status modal** (`chat_service.py`, `script.js`, `index.html`): klik na online badge v záhlaví otevře modal s přehledem — hostname, port, verze, uptime, WS klienti, velikost DB, AI backend/URL/model/statistiky, stav integrací (MQTT host:port, HA URL, Teams)
- **Backend proxy `/api/connection/status`**: agreguje data ze serverové konfigurace a metrik, bezpečně je zpřístupní frontendu

### Opraveno

- **Viewer/operator — pending actions modal** (`script.js`): tlačítka Execute/Edit/Re-analyze/Review/Delete jsou skryta pro `window.currentRole === 'viewer'`
- **Operator role — delete/ignore záznamy** (`chat_service.py`): ignore a delete ikony v issues HTML renderovány pouze pro `admin`/`superadmin`; operator a viewer je nevidí (dříve operator mohl ignorovat)
- **Theme persistence bez flickeru** (`index.html`, `script.js`): `toggleTheme()` ukládá volbu do `localStorage`; inline `<script>` v `<head>` aplikuje třídu před prvním vykreslením — žádné bliknutí bílé při načtení
- **Regenerace tokenu sentinel-alert agentů** (`chat_service.py`, `script.js`): revoke-token nyní generuje nový token (ne NULL) a vrací ho; `revokeTokenSA()` zobrazuje nový token přes `showTokenModal()`
- **Verze** povýšena na `2026.05.021`

---

## [2026.05.020] - 2026-05-26

**Souhrn:** Opravy Sentinel Satellites — badge počítá HW i Alert uzly, proxy pro live data senzorů, kopírovatelný token při registraci HW, regenerace tokenu při revoke, plný překlad HISTORY.md do češtiny.

### Opraveno

- **Badge Sentinel Satellites** (`script.js`): `updateSentinelAlertBadge()` nyní fetchuje zároveň `/api/sentinel-alerts/list` i `/api/sentinel-hw/list` a zobrazuje součet obou typů uzlů; barva odznáčku odráží online/offline stav celé skupiny
- **Live data senzorů HW zařízení** (`chat_service.py`, `script.js`): přidán backend proxy endpoint `GET /api/sentinel-hw/<hostname>/live` — server stahuje `/api/live` z `web_ui_url` zařízení a vrací data klientovi; odstraněn přímý fetch z browseru (CORS/síťové problémy)
- **Token při registraci HW zařízení** (`script.js`): `registerNewSentinelHW()` nyní zobrazuje token přes `showTokenModal()` místo `alert()` — token je kopírovatelný, zobrazí se jen jednou
- **Regenerace tokenu při revoke** (`chat_service.py`, `script.js`): `POST /api/sentinel-hw/<hostname>/revoke-token` nyní generuje nový token (místo NULL) a vrací ho; `revokeHWToken()` zobrazuje nový token přes `showTokenModal()`

### Přidáno

- **Celá HISTORY.md přeložena do češtiny**: záznamy .001–.016 (dříve anglicky) přeloženy; celý soubor je nyní v češtině
- **Verze** povýšena na `2026.05.020`

---

## [2026.05.019] - 2026-05-26

**Souhrn:** Velký UI refaktoring — unifikovaný modal Monitoring & Nástroje, standalone modaly pro sys info/ignorované/RAG/frontu/historii/role/integrace, animace „přemýšlení" v chatu, přístupová práva (viewer/operator/admin/superadmin), auto-mazání starých záznamů, kopírovatelný token agenta po registraci, limit 2048 tokenů pro analýzu souborů.

### Přidáno

- **Unifikovaný modal „Monitoring & Nástroje"** (`index.html`, `script.js`): Agent Health, Alert Timeline, Plugin Statistiky, Maintenance Windows a KB Reindex jsou nyní v jednom tabbed modalu; rychlé menu uklidněno — jedna položka místo pěti
- **Report modal vylepšen**: tlačítka Export Markdown a Export CSV přesunuta přímo do footeru Report modalu; odstraněna ze seznamu rychlých akcí
- **Sys Info modal** (`/api/sys_info`): klik na „Info o serveru" otevírá standalone modal místo výpisu do chatu
- **Ignored modal** (`/api/ignored`, `/api/ignored/<key_b64>`): seznam ignorovaných záznamů ve vlastním modalu s tlačítkem „Sledovat"; odebrání přes REST DELETE
- **RAG Info modal** (`/api/rag/info`): klik na RAG odznáček v hlavičce otevírá modal se stavem znalostní báze (status, docs, chunks, provider, model, cesty)
- **Queue Details modal** (`/api/queue/details`): klik na fronta-odznáček otevírá modal s detaily fronty (pending, workers, latence, celkem požadavků)
- **History modal** (`/api/history`): klik na číslo verze vedle loga otevírá modal s renderovaným HISTORY.md
- **Role modal** (`/api/users/roles` GET/POST/DELETE): klik na role-odznak otevírá správu rolí; superadmin může přidávat/měnit/mazat role; ostatní role vidí info o kontaktu admina
- **Integration Toggle modal** (`/api/integrations/<name>/toggle`): klik na odznáčky Teams / Home Assistant / MQTT otevírá modal s přepínačem online/offline; změna se zapíše do `config.yaml` a ihned načte
- **Token modal** po registraci agenta: po úspěšné registraci se zobrazí dedikovaný modal s tokenem + tlačítko Kopírovat (clipboard API + fallback); token se zobrazí jen jednou
- **Animace „přemýšlení"** v chatu: po odeslání dotazu se zobrazí Sentinel ikona s animovanými tečkami; nahrazena odpovědí AI
- **Přístupové role** (`state.py`, `chat_service.py`): tabulka `user_roles` v DB; `check_auth()` kontroluje DB override před výchozí rolí; `_role_for_user()` helper; LDAP větev rozlišuje viewer/operator/admin/superadmin; `get_all_user_roles()`, `set_user_role()`, `delete_user_role()`
- **Auto-mazání starých problémů** (`state.auto_resolve_old_problems(days)`): volá se každých 60s z cleanup loopu; maže záznamy starší N dní (status != active/validating) a záznamy s missing_count > 50

### Změněno

- **Delete/ignore/unignore** příkazy vrací `{"silent": true}` → žádný výpis do chatu, jen tichý refresh UI
- **Limit souboru pro AI analýzu**: obsah souboru zkrácen na 8 192 znaků (~2 048 tokenů) před odesláním do LLM; platí pro chat i `analyze_single_file`
- **Welcome message** v chatu: odstraněna sekce „Dostupné příkazy"; čistý minimalistický pozdrav
- **CSS**: přidány styly `.tools-tab` (záložky tabbed modalu) a `.thinking-bubble` (animace přemýšlení)
- **i18n**: přidáno ~40 nových klíčů v cs+en pro všechny nové modaly a funkce
- **Verze** povýšena na `2026.05.019`

---

## [2026.05.018] - 2026-05-26

**Summary:** Dashboard overview modal — mission control pohled s grafy, statistikami a přehledem systému.

### Added

- **Dashboard modal** (`sentinel/state.py`, `sentinel/chat_service.py`, `sentinel/static/script.js`, `sentinel/templates/index.html`):
  - `GET /api/dashboard` — aggreguje data z aktivních issues, agentů, AI metrik, plugin statistik, nedávných alertů; odpovídá v jednom JSON objektu
  - `state.get_recent_issues(limit)` — posledních N aktivních issues řazeno dle `last_seen`
  - `state.get_queue_depth()` — počet pending položek v `task_queue`
  - **Stat cards** (6): Aktivní alerty, Odloženo, Agenti, Čekající akce, AI latence, Uptime
  - **System mini-bars**: CPU/RAM/Disk s barevnými progress bary (zelená/žlutá/červená dle zátěže)
  - **7-day trend bar chart** (Chart.js stacked, data z `/api/alerts/timeline`) + **Channel donut chart**
  - **Top 5 aktivních pluginů** (dnes / celkem) + **Recent 6 issues** feed s channel badges
  - Refresh tlačítko; `Promise.all` pro paralelní fetch dashboard + timeline dat
  - i18n: 21 nových klíčů v cs+en

---

## [2026.05.017] - 2026-05-26

**Summary:** Issue comments — přidat textové poznámky k alertům přímo v UI.

### Added

- **Issue comments** (`sentinel/state.py`, `sentinel/chat_service.py`, `sentinel/static/script.js`, `sentinel/templates/index.html`):
  - `issue_comments` DB tabulka: `id, problem_key, author, text, created_at` (indexováno na `problem_key`)
  - `GET /api/issues/<key_b64>/comments` — seznam komentářů k danému alertu
  - `POST /api/issues/<key_b64>/comments` — přidat komentář (author = přihlášený uživatel, max 2000 znaků)
  - `DELETE /api/issues/comments/<id>` — smazat komentář (admin+)
  - `GET /api/issues/comment_counts` — mapa `{key_b64: count}` pro badge aktualizaci
  - Ikonka komentáře (`fa-comment-dots`) na každé issue kartě — kliknutím se otevře modal s vláknem
  - Po přidání komentáře se ikonka změní na plnou s čítačem; `loadCommentCounts()` se volá po každém refreshi issues modalu
  - Klávesová zkratka: `Ctrl+Enter` odesílá komentář
  - i18n: 8 nových klíčů v cs+en

---

## [2026.05.016] - 2026-05-26

**Souhrn:** Heatmapa časové osy alertů, přehled zdraví agentů, maintenance windows (automatický plánovač snooze), vylepšení auditu root přístupů, statistiky pluginů a živý log tail.

### Přidáno

- **Alert Timeline / Heatmapa** (`sentinel/state.py`, `sentinel/chat_service.py`, `sentinel/static/script.js`): `GET /api/alerts/timeline?days=N` (max 30) vrací hodinová data heatmapy a denní počty dle kanálu. Modal zobrazuje barevnou heatmapu 24×N dní (zelená→oranžová→červená dle intenzity) a skládaný denní sloupcový graf (Chart.js). Souhrnné statistiky: celkem alertů, nejaktivnější den, nejaktivnější hodina. Přepínání zobrazení 7/14/30 dní.
- **Přehled zdraví agentů** (`sentinel/state.py`, `sentinel/chat_service.py`): `GET /api/agents/health` vrací všechny registrované agenty obohacené o počty alertů na agenta (24h/7d/celkem) a čas posledního alertu. Modal zobrazuje kartu pro každého agenta s indikátorem online/offline, relativním časem posledního výskytu a čítači alertů.
- **Maintenance Windows / Snooze Scheduler** (`sentinel/state.py`, `sentinel/chat_service.py`): DB tabulka `snooze_rules` (name, channels, start/end hour, days, enabled). `state.apply_snooze_rules()` volána každých 60s z `daily_cleanup_loop` — automaticky odkládá odpovídající aktivní záznamy do konce okna. CRUD API: `GET/POST /api/snooze/rules`, `DELETE /api/snooze/rules/<id>`, `POST /api/snooze/rules/<id>/toggle`. UI modal s formulářem pro přidání a seznamem pravidel se zobrazením aktivního okna.
- **Vylepšení Root Auditu** (`sentinel/static/script.js`, `sentinel/templates/index.html`): Sloupec Trvání (Xh Ym Zs), statistický řádek (aktivní/celkem), filtrační checkbox pouze aktivní, export CSV na straně klienta. Opraveno pevně zakódované "AKTIVNÍ" → `t('root_active_badge')`.

### Změněno

- **Verze** povýšena na `2026.05.016`.

---

## [2026.05.015] - 2026-05-26

**Souhrn:** Modal statistik pluginů, živý log tail (SSE streaming), dokončení i18n (všechny řetězce UI se nyní správně překládají v CS i EN).

### Přidáno

- **Modal statistik pluginů** (`sentinel/chat_service.py`, `sentinel/state.py`, `sentinel/static/script.js`, `sentinel/templates/index.html`): `GET /api/plugins/stats` vrací počty alertů na plugin seskupené dle `plugin_name` z tabulky `problems` — dnes, posledních 7 dní, celkem a čas posledního výskytu. Přístupné přes tlačítko "Plugin Statistiky" v postranním panelu rychlých akcí. Tabulka zvýrazní pluginy s dnešními detekcemi červeně.
- **Živý Log Tail (SSE)** (`sentinel/chat_service.py`, `sentinel/static/script.js`, `sentinel/templates/index.html`): SSE endpoint `GET /api/logs/tail/<filename>` streamuje posledních 50 řádků log souboru při připojení, poté každou sekundu polluje nový obsah. Automaticky se znovu připojuje při výpadku. Každý soubor v LOG Vieweru nyní zobrazuje ikonu satelitní antény otevírající dedikovaný live-tail modal s přepínačem automatického scrollování a tlačítkem smazat. Validace cesty přes `_safe_log_path()`.
- **i18n klíče pro nové funkce** (`sentinel/static/i18n.js`): `plugin_stats`, `plugin_col`, `today_col`, `week_col`, `total_col`, `last_seen_col`; `live_tail`, `live_tail_btn`, `live_tail_connecting`, `live_tail_connected`, `live_tail_live`, `live_tail_reconnecting`, `live_tail_autoscroll` — v obou jazycích `cs` a `en`.

### Změněno

- **Seznam souborů LOG Vieweru** (`sentinel/static/script.js`): Každá položka souboru nyní má tlačítko ikony živého tailu vedle oblasti kliknutí pro zobrazení; názvy souborů v seznamu jsou nyní escapovány HTML přes `_escape()`.

---

## [2026.05.014] - 2026-05-26

**Souhrn:** BM25-style RAG textové vyhledávání, bezpečnostní zpevnění (zabezpečení symlinkových cest, limit nahrávání), webhook notifikace, retence DB, hromadný výběr záznamů, tisknutelný HTML+CSV report s filtry, modal Nastavení, KB reindex jedním kliknutím, teplotní odznak Hailo NPU, opravy AI chatu (pouze angličtina, formát zpráv hailo, ochrana před halucinacemi).

### Přidáno

- **BM25-style TF×IDF textové záložní vyhledávání** (`sentinel/rag.py`): Pokud embedding ChromaDB není připraven (indexace) nebo nevrací výsledky, `_text_fallback()` nyní skóruje chunky pomocí TF×IDF (IDF předpočítáno při načtení přes `_build_idf_index()`). Bonus za shodu fráze ×3, bonus za řádek záhlaví ×2. Nahrazuje jednoduché skórování překryvem slov.
- **`POST /api/kb/reindex`** (`sentinel/chat_service.py`): Spouští `build_kb.py` v background threadu (admin+). Okamžitě vrací `{"status": "started"}`. Tlačítko v záhlaví spouští tuto akci.
- **Webhook notifikace** (`sentinel/utils.py`, `sentinel/api.py`, `sentinel/actions.py`): Generický HTTP POST s volitelnou hlavičkou `X-Sentinel-Signature` (HMAC-SHA256). Spouští se při AI návrzích. Konfigurace: `webhook.enabled`, `webhook.url`, `webhook.secret`.
- **Retence DB** (`sentinel/config.py`, `sentinel/chat_service.py`): Konfigurační klíč `db_retention_days` (výchozí 30). Denní maintenance smyčka ve 03:00 maže telemetrii starší než N dní přes `state.prune_telemetry(days=retention)`.
- **Hromadný výběr záznamů** (`sentinel/static/script.js`, `sentinel/templates/index.html`): Přepínač hromadného módu v modalu záznamů — přidá checkboxy ke každé kartě. Panel Vybrat vše, Ignorovat (vybrané), Smazat (vybrané).
- **Filtr záznamů** (`sentinel/static/script.js`, `sentinel/templates/index.html`): Živý textový filtr v modalu záznamů. Přetrvává a znovu se aplikuje po obnovení obsahu modalu.
- **Tisknutelný HTML report s filtry** (`sentinel/chat_service.py`): `GET /api/export/incidents.html` — samostatná tisknutelná stránka. Query parametry: `channels=`, `plugins=`, `statuses=`, `host=` pro selektivní export. Otevírá se z modalu "Tisk Reportu", kde uživatel zaškrtne požadované kategorie/pluginy/stavy.
- **Export CSV** (`sentinel/chat_service.py`): `GET /api/export/incidents.csv` — všechny aktivní záznamy jako RFC 4180 CSV.
- **`GET /api/issues/meta`** (`sentinel/chat_service.py`): Vrací živé kanály, pluginy a stavy z aktuálních aktivních záznamů. Používán modal filtru Tisk Reportu k naplnění dynamických zaškrtávacích políček.
- **Modal Nastavení** (`sentinel/templates/index.html`, `sentinel/static/script.js`): Ikona ozubeného kola v záhlaví (pouze superadmin). Editovatelná konfigurační pole (model, Hailo URL, porty, počet dní retence) podložená `GET/POST /api/config/view|update`.
- **`GET /api/config/view`, `POST /api/config/update`** (`sentinel/chat_service.py`): Čtení/zápis vybraných konfiguračních hodnot za běhu (superadmin). Zapisuje zpět do `/etc/sentinel/config.yaml`.
- **Teplota Hailo NPU** (`sentinel/chat_service.py`): `_get_hailo_fw_info()` spouští `hailortcli sensor-info` pro čtení teploty čipu NPU. `render_sys_monitor_html()` zobrazuje barevný teplotní odznak: zelená < 70°C, žlutá < 85°C, červená ≥ 85°C. Cache 30 s.
- **Seskupování alertů se sbalením** (`sentinel/chat_service.py`): `get_status_html()` seskupuje záznamy dle `plugin_name`. Skupiny s více než 3 záznamy sbalí přebytečné karty za JS přepínač.
- **MIT Licence** (`LICENSE`): Licence pro volné použití přidána do kořene repozitáře.

### Změněno

- **`call_ai_knowledge_base`** (`sentinel/chat_service.py`): Odstraněna instrukce "STRICTLY on documentation context" způsobující halucinace, když RAG vrátil nepříbuzné chunky. Přidána kontrola `has_context` — kontext zahrnut jen pokud je neprázdný a netriviální. Prompt nyní říká, aby odpovídal z obecné Linux/HPC odbornosti, pokud je kontext nepříbuzný. Sjednoceny kódové větve hailo/non-hailo.
- **File chat** (`sentinel/chat_service.py`): Větev aktivního souboru nyní používá split zpráv `system`/`user` pro hailo cestu (vyhýbá se chybě stripování nových řádků). Změněno "Output in CZECH" na "Answer in ENGLISH".
- **`analyze_group_complex`** (`sentinel/chat_service.py`): Cesty souborů pro členy log skupiny nyní procházejí přes `_safe_log_path()` pro zabezpečení symlinkových cest.
- **`.gitignore`**: Přidány vzory pro lokální pomocné skripty.
- **`config.yaml.example`**: Přidána sekce `webhook` a `db_retention_days`.

### Opraveno

- **AI halucinace na nepříbuzné dotazy** (`sentinel/chat_service.py`): Dotaz "Kdo je sentinel-user?" dříve vrátil 83s odpověď s nepříbuznou systémovou dokumentací. Opraveno odstraněním STRICTLY zámku a přidáním `has_context` ochrany.
- **File chat CZECH output**: Změněno na angličtinu pro konzistenci s ostatním UI.
- **File chat hailo cesta**: Používal raw stringový prompt (všechny nové řádky odstraněny → zkomolený kontext). Nyní používá správný formát zpráv.

### Bezpečnost

- **`_safe_log_path()`** (`sentinel/chat_service.py`): Kontrola `os.path.realpath()` zajistí, že vyřešená cesta zůstane v `LOG_DIR`. Používáno v `set_active_log`, `view_log`, `analyze_single_file` a `analyze_group_complex`.
- **Limit velikosti nahrávání**: `upload_file()` čte maximálně `_MAX_UPLOAD_BYTES` (5 MB) + 1 byte pro detekci příliš velkých souborů bez bufferování celého nahrávání.
- **`secure_filename`**: Aplikováno na všechna uživatelem zadaná jména souborů přes werkzeug.

### Odstraněno

- `chyba_sentinel` — debugovací zachytávací soubor
- `resume.sh` — lokální pomocný skript (není součástí balíčku)
- `config.yaml.bak` — přebytečná záloha

---

## [2026.05.013] - 2026-05-25

**Souhrn:** Plná i18n UI (CS/EN), oprava echo bugy, optimalizace promptů pro qwen-coder, anglické AI odpovědi, htop rozšíření hailo_models.py, oprava cesty konfigurace, trvalá volba modelu, kompletní přepis build_kb.py.

### Přidáno

- **UI i18n — čeština/angličtina** (`sentinel/static/i18n.js`, `sentinel/templates/index.html`, `sentinel/static/script.js`): Plné dvojjazyčné rozhraní. Čeština je výchozí jazyk. Kompaktní tlačítko `EN/CS` v záhlaví přepíná jazyk a ukládá výběr do `localStorage`. Implementováno přes HTML atributy `data-i18n`, `data-i18n-placeholder`, `data-i18n-title` zpracovávané přes `applyI18n()`. Dynamické JS řetězce nahrazeny voláními `t(key, vars)` (~110 klíčů napříč 90 překlady). Podmíněné Jinja2 titulky řešeny přes vypočítané klíče atributů: `data-i18n-title="{{ 'teams_active' if teams_enabled else 'teams_disabled' }}"`.
- **`i18n.js`** (`sentinel/static/i18n.js`): Nový soubor. Základní API: `t(key, vars)` s interpolací `{placeholder}`, `applyI18n()`, `toggleLang()`, `_updateLangBtn()`. Načítán před `script.js`. `DOMContentLoaded` automaticky spouští `applyI18n()`.
- **CSS tlačítka jazyka** (`sentinel/static/style.css`): Hover styly `#lang-btn` — přechod barvy rámečku a textu při najetí myší.
- **hailo_models.py — htop rozšíření**: Přidány 3 nové pomocné funkce: `get_hailo_info()` (čte verzi FW + architekturu z `hailortcli`, cachováno globálně), `get_disk_stats(path)` (statvfs využití disku), `get_hailo_service_status()` (pinguje hailo-ollama API, výsledek cachován 5 s pro zamezení blokování TUI). `draw_top_stats()` rozšířena o dva nové řádky: `NVM [bar] použito/celkem` diskový bar a informační řádek `NPU HAILO10H FW:5.3.0  hailo-ollama: ● RUNNING  Sentinel active: qwen2.5-coder:1.5b`. Seznam modelů: aktivní model (z `/etc/sentinel/config.yaml`) zvýrazněn žlutě s markery `>`. Záhlaví a seznam posunuty o 2 řádky dolů.
- **Trvalá volba modelu** (`sentinel/chat_service.py`): `api_hailo_ollama_set_model` nyní zapisuje vybraný model zpět do `/etc/sentinel/config.yaml` přes regex substituci po aktualizaci v paměti. Změna přežije restart Sentinelu.
- **`build_kb.py` — kompletní přepis**: Nová architektura:
  - **Extraktory**: `.md`, `.txt`, `.rst` (podtrhávací záhlaví → `##`), `.docx` (styly záhlaví + tabulka → Markdown), `.pdf` (pypdf), `.xlsx/.csv` (pandas Markdown tabulky), `.yaml/.yml` (parsováno + citlivé klíče redigovány), `.conf/.ini` (inline redakce hesel)
  - **Chunker**: rozdělení na všech úrovních záhlaví (`#` až `######`), příliš velké sekce rozděleny dle odstavců s překryvem 300 znaků mezi sousedními chunky pro kontinuitu přeshraničního kontextu
  - **META sekce Sentinel**: automaticky generována z živého `/etc/sentinel/config.yaml` (sanitizováno) + seznam pluginů + index dokumentů
  - **MD5 deduplikace**: identické chunky přeskakovány napříč všemi zdroji
  - **CLI**: `-s/--sources`, `-o/--output`, `--no-meta`, `--dry-run`, `-v/--verbose`
  - **Výstup průběhu**: počet chunků na soubor, součty na adresář, závěrečný souhrn s počtem znaků, velikostí, uplynulým časem
- **Bootstrap `knowledge_base.txt`**: Vytvořen z `docs/` (3 dokumenty, 38 chunků, 34 KB). RAG automaticky indexuje při restartu.

### Změněno

- **`execute_ollama`** (`sentinel/chat_service.py`): Přidán parametr `max_tokens=None`; předán do payloadu hailo-ollama, pokud je nastaven.
- **`call_ai_knowledge_base`** (`sentinel/chat_service.py`): Hailo cesta nyní používá správný split zpráv `system`/`user` (vyhýbá se echo buze způsobené plochým formátem jedné zprávy se stripováním nových řádků). Slice historie změněn z `[-5:]` na `[-5:-1]` — vylučuje aktuální zprávu, která byla již přidána před tímto voláním. Systémový prompt změněn z češtiny na **angličtinu se strukturovanou instrukcí výstupu** ("Use clear structure: short paragraphs or bullet points. Be concise."). Standardní cesta (non-hailo) aktualizována identicky.
- **Autofix prompt** (`sentinel/chat_service.py`): Přepnuto na formát `messages` s úzkým systémovým promptem ("Linux SysAdmin. Output ONLY valid JSON, no other text.") a uživatelskou zprávou ve stylu JSON-completion. Limit `max_tokens=200`. Konfigurační override `chat_autofix` odstraněn z `/etc/sentinel/config.yaml`, takže je aktivní nový výchozí kód.
- **Nápravný prompt** (`/etc/sentinel/config.yaml`): Nahrazen verbose víceřádkový šablona jednořádkovou: `'SysAdmin. Node: {node} Error: {raw_line} Output ONLY JSON: {"description":"one sentence fix","command":"exact bash command or N/A"}'`. `ollama_service.py` hailo payload omezen na `max_tokens=200` pro `ai_request` úlohy, `max_tokens=512` pro ostatní.
- **Prompt analýzy jednoho souboru** (`sentinel/chat_service.py`): Zkrácen, přidáno "max 4 věty", angličtina.
- **Prompt skupinové analýzy** (`sentinel/chat_service.py`): Zkrácen, přidáno "max 5 vět", angličtina.
- **Startovací zpráva** (`sentinel/__main__.py`): Nyní zobrazuje `config.HAILO_OLLAMA_MODEL` pokud je hailo povoleno, místo vždy zobrazovat CPU zálohu `config.OLLAMA_MODEL`.
- **`install.sh`**: `CONFIG_FILE` změněno z `$SENTINEL_DIR/config.yaml` na `/etc/sentinel/config.yaml`. `/etc/sentinel` přidáno do smyčky `mkdir -p` v kroku 4.
- **`check.sh`**: Cesta konfigurace aktualizována na `/etc/sentinel/config.yaml`. Odstraněna duplicitní položka `/opt/Sentinel/config.yaml`.

### Opraveno

- **Echo buga** (`sentinel/chat_service.py`): Model vracel přesný vstup uživatele jako svou odpověď. Příčina 1 — `conversation_history.append()` se spouští před `call_ai_knowledge_base`, takže aktuální zpráva se v kontextu objevila dvakrát. Příčina 2 — `prompt.replace('\n', ' ')` zkolaboval celý 369-znakový flat blob, což způsobilo, že malý qwen model opakoval poslední viděný text. Oprava: správný split system/user + slice `[-5:-1]`.
- **hailo_models.py `import re`**: Přidán `import re as _re` pro podporu regex parsování `get_active_sentinel_model()`.

---

## [2026.05.012] - 2026-05-25

**Souhrn:** Modal Autofix, unified panel Akce & AI Návrhy, Allowed Commands DB, autonomní spouštění, UI polish (kompaktní rychlé akce, tenké scrollbary, sloučená tlačítka).

### Přidáno

- **Modal Autofix** (`sentinel/chat_service.py`, `sentinel/static/script.js`, `sentinel/templates/index.html`): Tlačítko kouzelné hůlky v seznamech záznamů nyní otevírá dedikovaný modal místo směrování přes chat. Modal zobrazuje spinner při AI analýze, poté vykreslí kartu výsledku (popis + příkaz + tlačítko kopírovat + odznak rizika + tlačítka Fronta/Re-analyzovat). Tlačítko "Odeslat do chatu" přidá výsledek do historie chatu. Opravena chyba b64 kódování — tlačítko hůlky nyní předává payload přes atribut `data-payload` a dekóduje pomocí `atob()`.
- **Unified tlačítko "Akce & AI Návrhy"** (`sentinel/templates/index.html`, `sentinel/static/script.js`): Sloučena dvě samostatná tlačítka postranního panelu ("Čekající akce" + "AI Návrhy") do jednoho. Tlačítko zobrazuje inline odznak s počtem čekajících akcí. Otevírá unified pending-actions modal.
- **Správa akcí v pending-actions modalu** (`sentinel/static/script.js`): Každý řádek akce nyní má tlačítka Spustit ▶, Upravit ✏️, Prohlédnout 👁, Smazat 🗑. Inline úpravy příkazu bez zavírání modalu. Spuštění volá nový endpoint `/api/v1/actions/<id>/execute`.
- **Allowed Commands DB & UI** (`sentinel/state.py`, `sentinel/chat_service.py`, `sentinel/templates/index.html`, `sentinel/static/script.js`):
  - Nová tabulka `allowed_commands`: `pattern` (fnmatch glob), `description`, `auto_execute`, `risk_max`, `note`, `created_at`.
  - Plné CRUD API: `GET/POST /api/v1/allowed-commands`, `PUT/DELETE /api/v1/allowed-commands/<id>`.
  - Modal správy přístupný přes "⚙️ Allowed Commands" v zápatí panelu akcí.
- **Autonomní spouštění** (`sentinel/actions.py`): Po AI návrhu nápravného příkazu `check_command_allowed()` zkontroluje příkaz vůči povolené listině. Pokud `auto_execute=True` a `risk_score ≤ risk_max`, příkaz se spustí okamžitě bez schválení člověkem. Výsledek zaznamenán do audit trailu a odeslán do Teams.
- **Chatový příkaz `save_action`** (`sentinel/chat_service.py`): Zařadí výsledek autofix přímo z chatu jako čekající akci. Dekóduje b64 JSON payload obsahující `command` + `description`, spustí klasifikátor bezpečnosti, vytvoří `dry_run` čekající akci.
- **Nové API endpointy** (`sentinel/chat_service.py`):
  - `POST /api/v1/actions/<id>/delete` — smazání čekající akce
  - `POST /api/v1/actions/<id>/execute` — okamžité spuštění akce (admin+)
  - `POST /api/v1/actions/<id>/update-command` — úprava příkazu na místě (admin+)
- **Info NPU firmware v sys monitoru** (`sentinel/chat_service.py`): Výstup `hailortcli fw-control identify` (verze firmware, architektura) cachován a zobrazen v řádku panelu AI Engine.
- **`raw_line` uložen v akcích** (`sentinel/state.py`, `sentinel/actions.py`): Původní řádek logu uložen do sloupce `actions.raw_line`. Tlačítko "Re-analyzovat" v modalu čekajících akcí používá `raw_line` pokud je dostupný, jinak se vrátí k `reason`.

### Změněno

- **Panel rychlých akcí** (`sentinel/static/style.css`): Šířka panelu 280→260px. Obě sekce (rychlé akce + log skupiny) se scrollují nezávisle. Rychlé akce omezeny na `max-height: 42%`. Písmo a odsazení zmenšeny pro kompaktní vzhled.
- **Globální stylování scrollbaru** (`sentinel/static/style.css`): Unified tenký 4px scrollbar ve všech posuvných oblastech — průhledná stopa, tmavý thumb odpovídající pozadí panelu, zvýraznění při najetí myší.
- **Handler `autofix_text`** (`sentinel/chat_service.py`): Detekuje a dekóduje b64 payloady (pro starší kódové cesty). Vylepšena výstupní HTML karta: tlačítko kopírovat na bloku příkazu, tlačítka akcí Fronta/Re-analyzovat.
- **Chatový příkaz `pending`** (`sentinel/chat_service.py`): Nyní vrací kompaktní inline zprávu s počtem + tlačítko pro otevření modalu Akce místo vykreslování plného seznamu karet v chatu.

### Opraveno

- **Kódování payloadu tlačítka hůlky** (`sentinel/chat_service.py`): Dříve tlačítko hůlky kódovalo text záznamu jako base64, ale předávalo ho v raw formátu do handleru `autofix_text`, který ho zpracovával jako prostý text — AI přijala zkomolený b64 místo skutečné chyby. Opraveno použitím `openAutofixModal(b64)` + dekódováním `atob()` v JS modalu.
- **Detekce Hailo-10H NPU** (`sentinel/ollama_service.py`, `sentinel/chat_service.py`): Všechny kontroly aktivity NPU nyní používají `os.path.exists('/sys/module/hailo1x_pci')` navíc k `/dev/hailo0`. Hailo-10H (AI HAT 2+) používá PCIe driver `hailo1x_pci` — žádný node `/dev/hailo0` není vytvořen.

---

## [2026.05.011] - 2026-05-25

**Souhrn:** Plná integrace Hailo AI HAT 2+ (hailo-ollama 5.3.0) — LLM backend, přepínač modelů, izolace embeddingů, inicializační průvodce, testy, service soubory.

### Přidáno

- **LLM backend Hailo AI HAT 2+** (`sentinel/config.py`, `sentinel/ollama_service.py`): Konfigurační proměnné `HAILO_OLLAMA_ENABLED/URL/MODEL`. Pokud je povoleno, všechny LLM inference jsou směrovány do hailo-ollama (port 8000, kompatibilní s OpenAI). CPU ollama zůstává na portu 11434 pro embeddingy (nomic-embed-text není podporován hailo-ollama).
- **Izolace URL embeddingu** (`sentinel/config.py`, `sentinel/rag.py`): Nový konfigurační klíč `EMBEDDING_OLLAMA_URL`. RAG vždy používá tuto URL (nebo odvozuje z `OLLAMA_URL`) pro `nomic-embed-text` — zajišťuje použití CPU ollama i při zpracovávání LLM provozu přes hailo-ollama.
- **Přepínač modelů za běhu** (`sentinel/chat_service.py`, `sentinel/static/script.js`):
  - `GET /api/hailo-ollama/status` — vrací stav povolení, aktuální model, modely z hailo-ollama `/api/tags`, dostupnost, příznak aktivity NPU
  - `POST /api/hailo-ollama/model` — přepíná aktivní hailo model za běhu (admin+); bez nutnosti restartu
  - Informační panel sekce AI Engine: inline rozbalovací seznam modelů pro všechny známé modely 5.3.0 s indikátorem stavu NPU
- **Podpora Hailo-10H v inicializačním průvodci** (`sentinel_init.py`): `detect_hailo()` nyní rozlišuje Hailo-10H (AI HAT 2+, PCIe `1e60:000b`, LLM) od Hailo-8/8L (počítačové vidění). Detekuje binárku `hailo-ollama`. `select_ai_backend()` nabízí dedikovanou hailo-ollama volbu se seznamem modelů; `generate_config()` zapisuje sekci `hailo_ollama:`.
- **TUI hailo_models.py** (`hailo_models.py`): Přesunut do `/opt/Sentinel`. Přidány CLI argumenty `--url`/`--models-dir` (env: `HAILO_OLLAMA_URL`, `OLLAMA_MODELS`). Opravena výchozí cesta modelů na `/mnt/nvme/hailo_system/models`. Zápatí zobrazuje aktivní URL a adresář modelů. Přidán plný docstring modulu s příklady použití.
- **Referenční service soubory** (`service/`): `hailo-ollama.service`, `ollama.service`, `open-webui.service` — referenční kopie s env `OLLAMA_MODELS`, `TimeoutStartSec=90`, `StandardOutput=journal`. Nasazení přes `sudo cp service/*.service /etc/systemd/system/ && sudo systemctl daemon-reload`.
- **Test suite** (`tests/`): 58 automatizovaných testů napříč 5 moduly:
  - `test_safety.py` (13): ochrana AI-akcí
  - `test_config.py` (9): výchozí hodnoty a load_config()
  - `test_state.py` (18): DB schéma, ON CONFLICT, ověření tokenu, fronta úloh, watchdog práh 180s
  - `test_hailo.py` (13): směrování hailo-ollama, argparse, kontrakty detect_hailo()
  - `test_rag.py` (5): výběr URL embeddingu, záložní přechod 404→textové vyhledávání

### Změněno

- **ollama_service.py**: `process_single_task()` nyní má tři cesty: hailo-ollama → externí Ollama → lokální binárka. `ollama_monitor()` kontroluje endpoint `/models` hailo-ollama pokud `HAILO_OLLAMA_ENABLED`. `_log_hailo_status()` hlásí jak Hailo-10H LLM, tak Hailo-8/8L embedding čip.

---

## [2026.05.010] - 2026-05-22

**Souhrn:** UI Sentinel Satellites (HW Devices & Alert Nodes), integrace fyzického zařízení Sentinel HW, individuální konfigurace LED, oprava MQTT brokeru a webové UI pro konfiguraci HW.

### Přidáno

- **Sentinel Satellites – záložka HW Devices** (`sentinel/templates/index.html`, `sentinel/static/script.js`): Přepracován existující modal Sentinel-Alert do dvouzáložkového panelu. Záložka "Alert Nodes" zachovává existující registrační postup sentinel-alert. Nová záložka "HW Devices" umožňuje registraci fyzických Sentinel HW zařízení (RPi roboti) s hostname a URL webového UI.
- **Modal detailu zařízení** (`sentinel/templates/index.html`, `sentinel/static/script.js`): Kliknutím na řádek agenta nebo HW zařízení se otevírá modal s detailem. U agentů zobrazuje aktivní záznamy filtrované dle hostname. U HW zařízení navíc načítá živá data senzorů (stav, osvětlení v luxech, přítomnost, počet záznamů) přímo z endpointu `/api/live` webového UI zařízení přes cross-origin fetch.
- **REST API Sentinel HW** (`sentinel/chat_service.py`): Čtyři nové autentizované endpointy pro správu HW zařízení:
  - `GET /api/sentinel-hw/list` — seznam všech registrovaných HW zařízení (hostname prefix `sentinel-hw-`) se stavem, last_seen, počtem active_issues a web_ui_url
  - `POST /api/sentinel-hw/register` — registruje nové zařízení, automaticky přidá prefix `sentinel-hw-` k hostname, generuje 32-byte hex token, ukládá web_ui_url do pole `agents.notes`; vyžaduje roli `superadmin`
  - `POST /api/sentinel-hw/<hostname>/revoke-token` — obnoví token pro zařízení
  - `POST /api/sentinel-hw/<hostname>/delete` — odstraní záznam zařízení
- **Migrace schématu tabulky Agents** (`sentinel/state.py`): Idempotentní migrace `ALTER TABLE agents ADD COLUMN notes TEXT DEFAULT ''` přidána do `_ensure_schema()`. Používáno pro uložení `web_ui_url` u HW zařízení bez narušení schématu u existujících nasazení.
- **Filtrování seznamu agentů** (`sentinel/static/script.js`, `loadAgentsList`): Tabulka agentů již nezobrazuje záznamy `sentinel-alert-*` a `sentinel-hw-*` — tyto jsou spravovány v dedikovaném UI Satellites.
- **Aktualizace ikony odznáčku** (`sentinel/templates/index.html`): Ikona odznáčku v horní liště změněna z `fa-tower-broadcast` na `fa-satellite`; sekce přejmenována z "Sentinel-Alert Network" na **"Sentinel Satellites"** v celém UI.

### Opraveno

- **MQTT Odpojeno**: Pythonová knihovna `paho-mqtt` chyběla v systému, způsobila tiché přeskakování MQTT připojení navzdory dostupnému brokeru. Opraveno instalací `paho-mqtt` přes pip. Sentinel se znovu připojí k brokeru na `192.168.2.202:1883` při dalším spuštění.

### Externální — projekt Sentinel HW (`/opt/sentinel-hw`)

Následující práce byla provedena v doprovodném projektu fyzického zařízení:

- **Webové UI** (`web_ui.py`): Nová Flask aplikace na portu 5055 se session-based autentizací. 8-záložkový SPA (Přehled / LEDs / Senzory / Oči / Chování / Připojení / Logy / Testy). Log ring-buffer (deque 500), deep-merge ukládání konfigurace, validace GPIO pinů s detekcí kolizí.
- **Individuální konfigurace LED** (`drivers/leds.py`): `set_status_individual(status, scale, individual)` — dvoufázový algoritmus: nejprve vyhodnoceny přímé LED (react_to list), poté propojené LED kopírují cílovou barvu (index `link_to`). Zabraňuje cyklickým závislostem; řetězové linky nejsou záměrně podporovány.
- **Klient SentinelAPI Polling** (`drivers/sentinel_api.py`): `_poll_once()` extrahován pro testovatelnost. Sleduje množinu `_known_keys`; spouští callback `on_new_incident` pouze pro nově vzniklé klíče záznamů. Thread-safe s `threading.Lock`.
- **Lokální simulace** (`tests/`): `mock_hardware.py` (MockDisplay, MockLEDs, MockBuzzer, …), `mock_chat_service.py` (HTTP server simulující `/api/v1/issues` s inject endpointem pro scénáře), `run_local.py` (monkey-patche drivery před importem, volitelný příznak `--mock-api`).
- **Automatizované testy**: 46 testů napříč `test_leds.py` (10), `test_sentinel_api.py` (18), `test_web_ui.py` (18) — vše prochází.

---

## [2026.05.009] - 2026-05-18

### Přidáno
- **Optimalizace centrálního API**: Přidán explicitní alias `resolve_problem(key)` v `api.py` odkazující na `state.mark_resolved(key)`. Zabraňuje pádům daemona za běhu při spouštění mechanismu auto-healing u moderních detektorů.
- **Watchdog Inotify Core**: Implementován handler události `on_moved` v `watcher.py`. Poskytuje plnou nativní podporu pro atomické přepínání souborů pomocí `os.replace`, eliminuje potřebu spoléhat se na krkolomné triky se souborovým systémem.
- **Log Aggregator & Deduplicator**: Implementován in-memory buffer v `system_detector.py` pro omezení spamu v logu. Pokud se stejná chyba opakuje vícekrát na uzlu, odešle se pouze jeden komprimovaný report formátovaný jako `(X events) Last: <text>`.

### Změněno
- **Universal Watcher**: Kompletně odstraněno pevně zakódované pole `_snapshot_files` z `watcher.py`. Resety ukazatele souborů nyní fungují plně dynamicky na základě změn stavu inotify a snížení velikosti souboru.
- **Směrování webového UI**: Přepracována filtrovací matice uvnitř metod `generate_modal_issues_html` a `status_check` v `chat_services.py`. Zobrazení záznamů v "Security Center" nyní plně respektuje přiřazený `channel_type` a nevyžaduje starý nucený prefix `AGENT|`.
- **Kanalizace záznamů**: Všechny výstupní struktury pocházející z `AUDIT_DET_ECTOR` (bezpečnostní aktualizace, zranitelnosti debsecan a příznaky restartu) jsou nyní striktně směrovány do kanálu `security`.

### Opraveno
- **Pád při víceřádkovém ZFS**: Opraveno parsování logu v `storage_detector.py`. Když `zpool status -x` vrací víceřádkový výpis chyby, detektor již nespadne ani nespamuje databázi, ale bezpečně spojí řádky pomocí bezpečného oddělovače.
- **Výpadek webového UI**: Vyřešen problém, kdy nově generované logy z konkurenčního asynchronního Python orchestrátoru se nepromítly do panelu záznamů kvůli slepotě watchdogu vůči atomickým zápisům a nesprávnému přiřazení kanálu modalu.

## 2026.05.008

**Souhrn:** Unifikovaný MQTT telemetrický payload, rozšíření sady senzorů Home Assistant, živý stavový odznak MQTT brokeru v UI a odolnost vůči chybám při přetypování na float.

### Funkce a vylepšení

* **Unifikovaná smyčka telemetrického vysílání:** Migrován veškerý MQTT messaging do jedné synchronizované 15-sekundové background smyčky (`mqtt_telemetry_loop`) v `chat_service.py`. Zajišťuje univerzální přenos kompletního víceklíčového JSON payloadu, zcela řeší chybu stavu "Unknown" (Neznámý) v Home Assistant způsobenou fragmentovanými aktualizacemi stavu.
* **Rozšířená sada auto-discovery pro Home Assistant:** Rozšířena MQTT discovery architektura pro okamžité generování 13 nativních entit v Home Assistant. Přidána explicitní podpora, ikony a přesné třídy stavů pro: využití disku logu, swap prostor, velikost databáze, aktivní vlákna serveru, celkové AI požadavky, průměrná AI latence, hloubka AI fronty, aktivní připojené klienty, stav RAG enginu a uptime serveru.
* **Živý odznak stavu MQTT v UI:** Integrována dynamická ikona sítě přímo do záhlaví webového UI (`index.html`). Odznak reaguje v reálném čase na životní cyklus brokeru, svítí zeleně (`#107c10`) s CSS stínem při aktivitě a bliká výstražně červeně (`var(--error)`) při výpadku připojení.

### Opravy chyb a refaktorování

* **Oprava přetypování desetinných čísel:** Opravena kritická výjimka `ValueError: invalid literal for int() with base 10: '0.0'` způsobující úplné zastavení MQTT backend threadu při sběru metrik. Implementovány bezpečné parsovací wrappery `int(float(...))` pro zpracování desetinných hodnot kódovaných jako řetězce.
* **Synchronizace serializace stavu API:** Vylepšen REST endpoint `/api/status_check` pro explicitní zpřístupnění backendových konfiguračních proměnných (`mqtt_enabled` a `mqtt_connected`) do JS runtime smyčky frontendu, umožňující přesné vykreslení stavového odznáčku.
* **Čištění telemetrického znečištění:** Odstraněny starší izolované MQTT publikovací hooky z `state.py` napříč logikou `save_telemetry_snapshot`, `mark_resolved`, `delete_problem` a `save_problem` pro eliminaci race conditions a zamezení znečištění dat vůči nové centralizované telemetrické matici.

## 2026.05.007

**Souhrn:** Přímý P2P chat v reálném čase, 24/7 Android background service, dynamické UI téma a implementace routování dle Device-ID.

### Funkce a vylepšení

* **Přímý P2P chat klient (Admin-to-Client):** Navržen real-time peer-to-peer messagingový protokol pomocí privátních místností Flask-SocketIO. Administrátoři nyní mohou zahájit přímé, volatile (bez serverové historie) konverzace s libovolným připojeným klientem (Web nebo mobilní) přímo z matice aktivních klientů.
* **24/7 Android Background Service:** Integrována `flutter_background_service` pro nasazení persistentní Android Foreground Service. Mobilní aplikace nyní může udržovat aktivní WebSocket připojení, zajišťující příjem kritických alertů a přímých zpráv přes push notifikace i při zavřené, ukončené aplikaci nebo zamčené obrazovce.
* **Routování pomocí unikátního Device ID (UUID):** Přepracovány backendové a frontendové sledovače připojení na použití persistentního mapování `device_id` místo IP adres. Zaručuje přesné směrování zpráv na mobilní zařízení, která často přepínají sítě (Wi-Fi/LTE) a zabraňuje echo efektům zpráv při více zařízeních přihlášených pod stejným uživatelským jménem.
* **Dynamický Theme Engine (Světlý/Tmavý mód):** Kompletně refaktorováno mobilní UI pro podporu přepínání mezi světlým a tmavým módem za chodu. Eradikovány pevně zakódované hex barvy (`0xff161616`, `Colors.white`) napříč všemi obrazovkami (Dashboardy, Modaly, Chat Bubbles) ve prospěch reaktivních vazeb `Theme.of(context)` spravovaných `StorageService`.
* **Přepínač Background Service:** Zaveden dedikovaný přepínač v mobilním nastavení umožňující administrátorům ručně povolit nebo pozastavit 24/7 background listener, poskytující granulární kontrolu nad spotřebou baterie zařízení versus dostupností v reálném čase.
* **Interaktivní UI Chat Triggers:** Aktualizován webový UI (`script.js`) a mobilní UI (`info_screen.dart`) se stromem klientských tabulek. Dynamická ikona chatu se nyní objevuje vedle aktivních klientů a inteligentně skrývá pro fyzické zařízení, na kterém uživatel aktuálně pracuje, pro zabránění smyček sebeposílání.

### Opravy chyb a refaktorování

* **Oprava pádu Provider Lifecycle:** Opravena kritická výjimka `SentinelProvider was used after being disposed`. Oddělen kód pro načítání dat `refreshIssues` a `refreshMetrics` od sekvence biometrického auto-přihlášení, zabraňující pádu aplikace při ničení obrazovky `LoginGate` v průběhu rychlé navigace.
* **Migrace knihovny notifikací:** Upgradována a refaktorována implementace `flutter_local_notifications` pro soulad se striktními změnami syntaxe `v21.0.0`, nahrazeny poziční argumenty povinnými pojmenovanými parametry (`channelId`, `channelName`).
* **Chyby kompilace konstantních dekorací:** Opraveno více selhání kompilace `Invalid constant value` a `Color can't be assigned to BorderSide` ve Flutter widget stromu způsobených aplikováním modifikátorů `const` na dynamicky vyhodnocované vlastnosti tématu.
* **Bezpečnost LDAP/API hlaviček:** Zajištěno, že mobilní aplikace univerzálně předává hlavičku `X-Device-ID` spolu s `X-Client-User` a záložnými Basic Auth hodnotami, zabraňující smyčkám 401 Unauthorized při handshaku background socketu.

## 2026.06.006

**Souhrn:** Představení nativní Android aplikace, vylepšení mobilního API a optimalizace bezpečného autentizačního toku.

### Funkce a vylepšení

* **Představení Sentinel Client (Android):** Spuštěna první oficiální nativní Android doprovodná aplikace (`sentinel-app`) vytvořená ve Flutter. Aplikace poskytuje plně funkční mobilní velitelské centrum pro práci s Sentinel infrastrukturou s moderním tmavým UI.
* **Biometrické zabezpečení & autentizace (`local_auth`):** Integrována hardwarová biometrická autentizace (otisk prstu/rozpoznání obličeje) do Android klienta. Aplikace bezpečně ukládá přihlašovací údaje a vyžaduje úspěšné biometrické ověření pro zjednodušený přístup k dashboardu bez hesla.
* **Autentizace API klíčem (`X-API-Key`):** Přepracován Python backend (`chat_service.py`) pro podporu bezpečné autentizační metody hlavičkovým API klíčem navržené speciálně pro externí klienty a agenty. Eliminuje potřebu přenášet přihlašovací údaje prostým textem přes Basic Auth po síti pro každý požadavek.
* **Hybridní sledování sessions (Connection Tracker):** Upgradován globální connection tracker pro plynulé rozlišování mezi uživateli webového UI a uživateli mobilní aplikace. Mobilní klienti jsou automaticky označeni suffixem `(Mobil)` v seznamu aktivních připojení.
* **Unifikovaný nativní JSON endpoint (`/api/v1/issues`):** Implementován dedikovaný vysokovýkonný JSON endpoint navržený pro obejití vrstev HTML formátování. Endpoint doručuje surová SQLite data záznamů (včetně dvojitě mapovaných atributů `channel_type` a `channelType`) pro spolehlivé parsování pro silně typované mobilní datové modely (`IssueModel.fromJson`).
* **Real-time renderování mobilní telemetrie:** Android aplikace integruje interaktivní real-time widgety (`SysMonitorWidget`) zrcadlící stavové odznáčky webového UI. Zahrnuje barevné indikátory závažnosti, počty aktivních klientů, AI latenci a hloubku fronty, vše automaticky obnovováno bez zásahu uživatele.
* **Interaktivní mobilní matice záznamů:** Navržena drill-down architektura pro mobilní dashboard. Klepnutím na libovolný stavový odznáček (`LOGS`, `AGENTS`, `ROOT`, `SECURITY`) se otevírá dedikovaná obrazovka `IssueDetailsScreen` zobrazující parsované logy s akčními tlačítky pro AI Autofix, sdílení, ignorování a mazání záznamů přímo z telefonu.
* **Nativní push notifikace:** Implementovány systémové Android push notifikace (`flutter_local_notifications`). Aplikace nyní může přijímat background alarmy ze Sentinel core s dedikovaným přepínačem a testovací funkcionalitou vestavěnou přímo v mobilním nastavení.
* **Redesign mobilního AI chatu:** Transformováno mobilní chatové rozhraní pro elegantní zpracování raw Ollama výstupů. Přidán vlastní HTML parser (`_cleanHtml`) odstraňující formátovací tagy (`<b>`, `<br>`), prezentující AI odpovědi v čistých, čitelných chat bubblech s odlišnými vizuálními identitami pro uživatele a Sentinel Daemon.

### Opravy chyb a refaktorování

* **Zabránění přetečení mobilního viewportu:** Opraveny kritické výjimky renderování (`Vertical viewport was given unbounded height` a horizontální přetečení `AppBar`) nahrazením vnořených struktur `ListView` za `CustomScrollView` (`SliverFillRemaining`), `Expanded` a `FittedBox` wrappery, zajišťující stabilní renderování napříč všemi Android obrazovkami.
* **Zabránění destrukci UI komponent:** Migrován navigační core mobilní aplikace na architekturu `IndexedStack`. Zabraňuje destruktivnímu přestavování obrazovek při přepínání záložek, zachovává živý stav dashboardů a historií chatů při výrazném zlepšení výkonu.
* **Záložní Basic Auth (API Safety Net):** Zpevněn mobilní `api_service.dart` pro bezpečný přenos Basic Auth přihlašovacích údajů spolu s API klíčem jako záložní mechanismus, zabraňující tichým 401 Unauthorized výpadkům při neshodě ověření klíče.
* **Oprava inicializace biometrického kontextu:** Přesunuto spouštění biometrického promptu do lifecycle hooku `WidgetsBinding.instance.addPostFrameCallback`, zabraňující nativním Android `FragmentActivity` pádům způsobeným voláním hardwarových dialogů před plným načtením UI shellu.

## 2026.05.005

**Souhrn:** Přechod na stavovou správu vícookénkového UI, profilování síťových portů, ochrana před duplicitními notifikacemi a centralizovaná migrace modalu logů.

### Funkce a vylepšení

* **Architektura vícedoménových oken:** Rozšířeny UI odznáčky v záhlaví a serverové stavové správce pro podporu 4 plně nezávislých, izolovaných monitorovacích kategorií (`LOGS OK`, `AGENTS: OK`, `ROOT: OK`, `SECURITY: OK`). Kliknutím na libovolný odznáček se spustí dedikovaná maticová modalová zobrazení pro danou doménu, výrazně snižující únavu z alertů a uvolňující hlavní AI konzoli pro nezamotanou interakci.
* **Monitorování síťových socketů & profilování driftu:** Upgradován vzdálený agent daemon pro sestavení izolovaného profilového snímku baseline TCP/UDP naslouchajících socketů přes diagnostický nástroj `ss -tulpn`. Sentinel okamžitě spustí varování, kdykoli dojde k neautorizované expozici síťového socketu nebo úpravám naslouchání za bezpečnostními firewallem hostitele po inicializaci.
* **Anti-flapping alertů & stavové filtry:** Přepracována telemetrická smyčka agenta i serverová vrstva validace databáze (`state.save_problem`) pro striktní model stavového delta trackingu. Telemetrické smyčky a notifikace jsou potlačeny, dokud metrika infrastruktury nebo profil služby neprojde skutečným přechodem stavu.
* **Zpevnění notifikací Home Assistant & MS Teams:** Extraheny hluboké stavové indikátory při SQLite dotazech pro sledování životního cyklu alertů. Push notifikace směrované do Home Assistant a kritické Teams webhooky jsou přísně synchronizovány a omezeny na nově registrované nebo znovu otevřené aktivní výjimky, zcela eliminující duplicitní spam zpráv při aktualizacích daemona nebo restartech serveru.
* **Centralizovaná migrace logovacího panelu:** Oddělen strukturální `stav` panel monitorování logů od hlavního scrollovacího AI chat feedu, přesunut do autonomního modálního okna (kanál `infra`). Zachovány kompletní programové hooky pro real-time návrhy spuštění `Autofix`, hromadné zkracování a sdílení událostí přímo z izolovaného zobrazení.
* **Sjednocení UI estetiky:** Zpevněny JS frontendové vykreslovače odznáčků (`updateStatus()`) pro vizuální zarovnání sledovače root session se zelenými vlastnostmi ustáleného stavu (`ROOT: OK`) platformy, kdykoli jsou na uzlech clusteru detekovány nulové aktivní shelly.

### Opravy chyb a refaktorování

* **Robustní substring routování pluginů:** Přepnuty přísné textové podmínky rovnosti uvnitř `agent_ingest_payload` na flexibilní substring matching (`'root_monitor' in p_check`), eliminující kritická nesprávná umístění ingestion, kde vzdálené prefixy (např. `AGENT_`) způsobovaly přetékání dat do obecných front agentů místo bezpečných root kanálů.
* **Strukturální přepisy SQL konfliktů:** Vylepšeny parametry řešení konfliktů databáze (`ON CONFLICT(key) DO UPDATE`) pro explicitní přehodnocování a přepisování relačního atributu `channel_type`, umožňující plynulé živé přeřazování cachovaných telemetrických datových listů.

## 2026.05.004

**Souhrn:** Hybridní monitorovací evoluce, lehký Python agent daemon, bezpečné push ingest API, real-time UI streaming a automatizovaná TUI deployment suite.

### Funkce a vylepšení

* **Hybridní monitorovací architektura:** Transformován Sentinel na výkonný hybridní monitorovací systém doplněním existujícího pasivního modelu sledování logů (Pull) o aktivní distribuovaný agentní (Push) framework umožňující přímé reportování infrastruktury.
* **Bezpečný Ingest API Endpoint:** Navržena vysokopropustná autentizační trasa (`/api/v1/agent/ingest`) v `chat_service.py` zabezpečena kryptografickými Bearer Tokeny. Endpoint dynamicky autentizuje připojující se daemony, validuje identity přidružených uzlů a okamžitě vkládá příchozí event streamy do jádra stavového enginu se standardizovanými úrovněmi závažnosti (`CRITICAL`, `WARNING`, `OK`).
* **Lehký multifunkční agent (`sentinel_agent.py`):** Vyvinut Python daemon s nulovou závislostí a nízkým footprintem běžící jako izolovaná systemd service na spravovaných serverových uzlech. Agent obsahuje přizpůsobitelné ověřovací podrutiny:
    * **Stavový systém delta reportování:** Integrováno interní schéma sledování paměti (`self.last_reported_states`) vyhodnocující operační proměnné lokálně. Agent nyní potlačuje identické persistentní alert spamy a exkluzivně odesílá stavové pakety, kdykoli profil infrastrukturních metrik projde skutečným přechodem stavu.
    * **Profilovač baseline síťových socketů:** Autorun engine zachytí izolovaný snímek baseline všech lokálních naslouchajících rozhraní a bindingů procesů (`ss -tulpn`) při inicializaci. Okamžitá varovná telemetrie je spuštěna při detekci neautorizovaného driftu síťových socketů nebo nasazení nepovolených portů za firewallem systému po nastavení.
    * **Watchdog služeb:** Interfacuje přímo se `systemctl` pro vyhodnocení runtime zdraví definovaných klíčových služeb.
    * **Engine mountpointů blokového úložiště:** Validuje přístupnost cílových cest pro okamžité hlášení zastaralých nebo odpojených souborových systémů.
    * **Real-time Security Profiler:** Sleduje aktivní root shell přístupy (`who`), dotazuje lokální balíčkové správce (`apt`/`dnf`) pro hlášení čekajících bezpečnostních aktualizací a veřejných CVE zranitelností a agreguje statistiky brute-force z lokálních firewallů (`fail2ban`).
* **Asynchronní Agent Watchdog (Reaper):** Implementována neblokující background thread smyčka (`agent_watchdog_loop`) v `state.py`. Watchdog kontinuálně skenuje relační databázové struktury a automaticky přepíná chybějící uzly do stavu `OFFLINE`, pokud jejich živý heartbeat signál překročí striktní 3-minutové okno.
* **Plynulá synchronizace živého UI:** Připojen datový pipeline agenta přímo k frontendovým layout událostem. Záznamy s vysokou závažností jsou okamžitě přenášeny přes WebSockets (`self.socketio.emit`) pro vynucení real-time úprav stavu UI a zobrazení červeně pulzujících alert indikátorů na dashboardu bez nutnosti manuálního refetche klientem.
* **Zrcadlení stavu do Home Assistant:** Rozšířena smyčka endpointu pro automatické zrcadlení příchozích dat agentních záznamů do aktivního frameworku Home Assistant (`utils.send_ha_alert`), umožňující okamžité odesílání notifikací při kritických hardwarových nebo bezpečnostních anomáliích vzdálených uzlů.
* **Interaktivní TUI Inicializační průvodce** (`sentinel_agent_init.py`): Injektován barevný ANSI-řízený command-line nástroj pro automatizaci vzdálených nasazení agentů. Průvodce parsuje existující konfigurační parametry jako výchozí hodnoty, umožňuje granulární menu-řízené modifikace rozsahů monitorování služeb, mountpaths a síťových portů, automaticky generuje validní `systemd` unit soubory a poskytuje rychlé příkazy (`start`, `restart`, `enable`) podložené okamžitou zpětnou vazbou z logů.
* **Diagnostický test pipeline:** Vybaven agent daemon on-demand CLI argumentem `--test`. Trigger vloží umělý high-priority diagnostický záznam do aktivního pipeline a pozastaví jeho životní cyklus, umožňující operátorům vizuálně sledovat routování dat a ověřovací workflow napříč celým aplikačním stackem před odesláním auto-resolution cleanup paketu.

### Opravy chyb a refaktorování

* **Case-Insensitive mapování stavu databáze:** Refaktorovány handlery injekce stavu v ingest routě pro striktní kompilaci příznaků záznamů jako malá písmena (`"active"`), úspěšně řeší strukturální misalignment databáze, kde case-sensitive SQLite dotazy filtrovaly nebo chybně interpretovaly aktivní agentní záznamy.
* **Optimalizace payloadu UI šablony:** Přepracován slovníkový payload generovaný agentními událostmi pro explicitní poskytování starších kontextových polí (`"host"`, `"plugin_name"`, `"last_line"`), zajišťující plnou kompatibilitu s existujícími frontendovými renderery a datovými listy příkazu `stav`.

## 2026.05.003

**Souhrn:** Implementace mobilní responzivity, zpevnění viewportu a stabilizace UI/UX layoutu.

### Funkce a vylepšení

* **Off-Canvas mobilní drawer layout:** Transformováno rigidní dvousloupcové desktop flexbox rozhraní do dynamického mobilního layoutu. Při poklesu šířky obrazovky na `850px` nebo méně je panel nástrojů (`#tools-panel`) automaticky skryt mimo obrazovku (`left: -320px`) a může být plynule přepínán přes animovaný off-canvas sliding mechanismus.
* **Poloprůhledný mobilní backdrop:** Zaveden tmavý overlay element (`#mobile-backdrop`) dynamicky vykreslovaný za aktivním off-canvas panelem. Klepnutím kdekoliv na tento backdrop se okamžitě sbalí postranní menu pro zlepšení mobilní navigace a UX.
* **Zpevnění dynamické výšky viewportu:** Migrována hlavní omezení layoutu ze standardního `100vh` na moderní dynamickou jednotku výšky viewportu (`100dvh`). Efektivně obchází závažné problémy mobilního prohlížeče, kde nasazení virtuální klávesnice nebo panely adresního řádku tlačily vstupní sekci chatu mimo obrazovku.
* **Obrany layoutu proti flex-shrinkage:** Zpevněn chat input layout (`#input-area` a `#file-name-display`) explicitním definováním `flex-shrink: 0`. Přísně zaručuje, že kontejner uživatelského vstupu si zachová rozměry a viditelnost i při plnění wrapper kontextu chatu těžkými systémovými logy.
* **Refaktorování víceřádkového záhlaví:** Refaktorován core blok `<header>` pro zrušení jeho striktního omezení `55px` na mobilních obrazovkách. Nyní automaticky zabalí do dvou odlišných, vertikálně naskládaných řádků při omezeném prostoru, udržujíc podstatné elementy, odznáčky a ikony rychlých akcí dokonale zarovnané.
* **Automatický kontext zachycení menu:** Injektován globální event handler mapper do frontendového životního cyklu. Klepnutí na libovolné akční tlačítko, rozbalení stromu log adresáře nebo připojení konkrétního bloku souboru okamžitě vynutí zavření mobilního postranního draweru, vrátí fokus zpět na živou terminálovou konzoli.

## 2026.05.002

**Souhrn:** Pokročilá vlákna diagnostika, kompatibilita Vector DB pro přísná prostředí a OS Watchdog Heartbeats.

### Funkce a vylepšení

* **Patchování ChromaDB pro enterprise prostředí:** Vyřešen kritický problém blokování spouštění, kde standardním systémovým prostředím chyběla moderní databázová rozšíření vyžadovaná vektorovým znalostním enginem. Sentinel nyní zachycuje inicializační cestu v `__main__.py` a `rag.py` pro dynamickou substituci výchozího platformního modulu za `pysqlite3`.
* **Asynchronní pool vektorové indexace:** Přesunuty těžké kroky načítání textových chunků a kompilace indexu uvnitř `rag.py` do oddělené asynchronní background smyčky (`_ingest_worker`). Zajišťuje, že živé webové rozhraní může okamžitě přijímat dotazy uživatelů na portu `5050` i při aktivním zpracovávání obrovských vícemagabajtových administrátorských dokumentačních složek do vektorů.
* **Synchronizace stavu Systemd Service:** Vylepšena viditelnost runtime na pozadí navázáním přímé socket integrace s OS init systémem. Proces nyní odesílá operační telemetrické příznaky (`READY=1`) po dokončení fáze self-check a udržuje pravidelné heartbeat kontroly (`WATCHDOG=1`) pro zabránění vynuceným killům supervisora systemd service.

### Opravy chyb a refaktorování

* **Diagnostický dump před zabitím:** Upgradován interní webový UI supervisor skript pro monitorování zdraví připojení. Při vícenásobném výpadku komunikace po sobě watchdog systém automaticky zachytí plný volatilní footprint přes `get_ram_usage()` a spustí snapshot stack-trace threadu (`dump_stack_traces()`) před bezpečným restartem service instance.

## 2026.05.001

**Souhrn:** Dekuplování core do plugin architektury, ekosystém externích pluginů, unifikovaná podpora OS a telemetrický engine.

### Funkce a vylepšení

* **Transformace do oddělené architektury:** Provedena major systémová refaktorizace eliminující veškerou pevně zakódovanou logiku monitorování infrastruktury a operačního systému z core binárního distribučního stromu. Engine byl kompletně převeden na čistý, rozšiřitelný framework řízený výhradně standardními konfiguracemi a dynamickými hooky.
* **Repozitáře externího ekosystému:** Zřízen samostatný distribuční repozitář `sentinel-plugins`. Předdefinované systémové detektory (jako správci Slurm, watchdogy teploty a monitorování autentizace) nyní sídlí externě, umožňujíc systémovým administrátorům konstruovat, distribuovat a aktualizovat vlastní pluginy nezávisle.
* **Automatizovaný deployment a onboarding toolchain:** Navržen specializovaný inicializační nástroj (`sentinel_init.py`). Skript kompletně automatizuje vyhodnocení cílového serveru, nastavení oprávnění adresářů, generování konfiguračního skeletonu a synchronizaci standardních pluginů, minimalizujíc manuální chyby nasazení.
* **Unifikovaný cross-OS kompatibilní pipeline:** Standardizovány kódové cesty prostředí napříč enterprise a open-source Linux ekosystémy. Systémové hooky, vazby řízení procesů, memory-mapped logovací pipeline a background watchery byly důkladně zpevněny a ověřeny pro out-of-the-box provoz na RHEL, Debian a Ubuntu.
* **Prediktivní telemetrie a trend engine:** Implementován backend data science tracking framework podložený strukturovaným `telemetry` databázovým schématem uvnitř `state.py` a zpracovávaný přes `analytics.py`.
    * Nasazeny time-series vyhlazovací pipeline pomocí specializovaných klouzavých průměrů pro filtrování erratické telemetrické šumu.
    * Integrovány pokročilé modely trendové analýzy vyžadující těsnou matematickou spolehlivost (`MIN_R_SQUARED = 0.90`) pro mapování trajektorií a alert při persistentním driftu.
    * Umožněny přesné výpočty Time-To-Critical (TTC) pro upozornění operátorů dny předem před saturací souborových systémů nebo driftem hardwarových metrik mimo zdravé hranice.
* **Izolace životnosti akčních bloků:** Zaveden dedikovaný garbage collection cyklus (`action_cleanup_loop`) běžící paralelně s core službami uvnitř `state.py`. Daemon kontinuálně skenuje relační databázové struktury a automaticky expiruje čekající nápravné návrhy překračující striktní 15-minutové okno, zachovávajíc integritu databáze.

## 2026.01.16

**Souhrn:** Představení Sentinel Commander V2 webového GUI, kontextově-uvědomělé znalostní báze a algoritmů Sniper Search.

### Funkce a vylepšení

* **Pokročilý engine znalostní báze:** Nasazen automatizovaný kompilační pipeline skript (`build_kb.py`) navržený pro systematické parsování raw technických administrátorských souborů ve složce `admindocs/`. Skript odstraňuje non-textové vizuální obálky, optimalizuje bílé mezery a sestavuje konsolidovaný čistý referenční blok (`knowledge_base.txt`).
* **Logika Sniper Hierarchy Search:** Přepracovány backendové vrstvy routování dotazů v `chat_service.py` pro použití víceúrovňové architektury data hunting. Metriky váhy shody jsou posilovány, když výrazy protínají standardní Markdown záhlaví, zatímco přísné filtry mapování infrastruktury odstraňují volatilní log stopy pro zamezení kontaminace LLM kontextu.
* **Sentinel Commander V2 Frontend architektura:** Vypracován komplexní blueprint webového rozhraní operující přes Socket.IO připojení na portu `5050`. Responzivní tmavý/světlý operační dashboard exposuje real-time statistiky stavu a konzole pro okamžitou interakci.
* **Překlad přirozeného jazyka příkazů:** Injektovány střední překladové vrstvy schopné mapovat vícejazyčný operační vstup přímo na předvídatelné systémové příkazové čipy (`STAV`, `LOG`, `INFO`), zjednodušující zpracování dotazů na více clusterech.
* **Vylepšení MS Teams zpráv:** Upgradovány systémové background notifikace pro mapování přímo na bohaté HTML struktury, vylepšujíc rozvržení zpráv explicitními záhlavími a sledovacími kontexty.

### Opravy chyb a refaktorování

* **Detekce chlazení case-insensitive s debouncingem:** Zpevněny handlery alertů chladicího systému uvnitř `detectors.py` pro zpracování nestrukturovaného vstupu case-insensitivně, podpíraje kontroly přechodů stavu interním čítačem pro zamezení alert flappingu.
* **Prompty pro zabránění halucinacím:** Přepracovány interní systémové prompt omezení pro nucení integrovaných LLM modelů k přísným odpovědím na základě vložených vektorových segmentů, zamítajíce nepodložené kontextové předpoklady.

## 2026.01.02

**Souhrn:** Standardizace bohatých Teams notifikací, granulární klasifikátory zneužití výpočetních zdrojů a cluster-aware Slurm tracking.

### Funkce a vylepšení

* **Strategie bohatých vizuálních notifikací:** Kompletně refaktorovány background komunikační vrstvy uvnitř `utils.py` pro použití rozšiřitelného slovníkového mapovacího modulu. Odchozí alerty nyní automaticky bundlují relevantní kontextové operační symboly (🚨, ⚠️, ✅) a specifická barevná schémata.
* **Granulární trackery zneužití výpočetních uzlů:** Upgradovány výpočetní monitorovací pipeline pro aktivní sledování log stop emitovaných z `cluster-login-compute.py`. Aktualizovaný parser čistě extrahuje klasifikační rozsahy, měří hranice zdrojů a označuje prioritní události explicitním příznakem `CRITICAL LOGIN ABUSE`.
* **Host-aware Slurm Reboot Reporting:** Refaktorována interní mechanika sledování restartu clusteru (`detect_slurm_reboot`) pro extrakci strukturálních topologických kontextů z hostname serverů. Změna umožňuje jemné sledování přechodů strojů napříč regiony infrastruktury (např. Cluster-A, Cluster-B) a přímé hlášení zaseknutých stavů.
* **Potlačení šumu administrátorských alertů:** Aktualizován modul správce stavu (`state.py`) pro udržování distribučních smyček notifikací prázných od "Resolved" status zpráv napříč root administrátorskými cestami.

## 2025.12.10

**Souhrn:** Integrace monitorování konektivity HPC, dynamická náprava služeb a sledování Git verzí.

### Funkce a vylepšení

* **Monitorování failoveru infrastruktury HPC:** Integrovány automatizované monitorovací vrstvy (`detect_hpc_connectivity`) navržené pro parsování SNMP selhání. Modul sleduje výpadky připojení napříč explicitními seznamy cílů infrastruktury a označuje záznamy jako vyřešené pouze při návratu stabilních datových bloků.
* **Dynamická extrakce nápravy:** Upgradován modul nápravy systému pro obejití rigidních statických řetězců při identifikaci chyb služby. Systém využívá automatizované regulární výrazy pro zachycení přesného selhávajícího cíle daemona (např. `netcfg.service`) a předání přímo do logiky nápravy.
* **Automatizované sledování Git verzování:** Injektovány kódové cesty do `config.py` dotazující lokální repozitářový strom při spuštění aplikace. Funkce automaticky načítá krátký Git SHA identifikátor (`SUBVERSION`), tiskne ho do systémových logovacích pipeline a webových zápatí pro audit tracking.
* **Dvoúrovňová logika environmentálního varování:** Rozšířeny bezpečnostní wrappery hardwarových senzorů vytvořením odlišného dvoúrovňového pipeline vyhodnocování prahů. Stavy deplece kyslíku pod `14.2%` spouštějí prioritní varování nebezpečnosti, zatímco standardní high-boundary variance jsou vyhodnocovány nezávisle.

## 2025.12.08

**Souhrn:** Spuštění autonomních AI nápravných návrhů a kontextového sledování stavu clusteru.

### Funkce a vylepšení

* **Engine nápravných návrhů (`actions.py`):** Vytvořen zcela nový automatizovaný operační modul. Místo generování prostých textových chybových alertů Sentinel nyní odesílá raw telemetrii záznamů přímo do interních Ollama worker pipeline pro konstrukci explicitních nápravných provozních návrhů.
* **Izolované sandbox autorizační smyčky:** Nakonfigurovány nápravné řídící toky pro směrování všech navrhovaných terminálových spouštěcích skriptů do izolovaných evaluačních kanálů, zajišťujíc inspekci a ověření kódových sekvencí systémovými administrátory před spuštěním.
* **Kontextové sledování log segmentů:** Přepracovány stavové stroje parsování `detect_cluster` pro dynamické sledování aktivních blokových rozsahů (jako Mounts, SSSD nebo IB kontroly), zajišťujíc hlášení chyb spolu s jejich technickým sub-komponentním kontextem.

## 2025.12.05

**Souhrn:** Refaktorizace sledování záznamů, kontroly ECC chyb s debouncingem a ochrana před rotací logů.

### Funkce a vylepšení

* **Granulární životní cyklus sledování záznamů:** Přepracováno systémové sledování stavu pro izolaci problémů na konkrétní hostitele, služby nebo deskriptory procesů místo seskupování varování na úrovni broad log souboru.
* **ECC Error Flapping Debounce:** Zpevněny validační rutiny paměťových chyb (`detect_ecc_errors`) zavedením mechanismu debouncingu (`missing_count`). Záznamy jsou nyní bezpečně mazány z aktivního sledování teprve po zmizení ze systémových streamů po 3 po sobě jdoucích spouštěcích smyčkách.
* **State-Aware Log Rotation Handlers:** Přepsány file watchdogy monitorování logů pro čisté přizpůsobení se platformním `logrotate` nasazením. Pozorovatelé sledování souborů zachycují události mazání nebo přealokace, automaticky resetujíc ukazatele pro zamezení mezer ve sledování.
