# Přispívání do Sentinel Commander

Podrobný průvodce (architektura, databáze, API, frontend, testy) je ve vestavěné
dokumentaci, sekce **Pro vývojáře** (balíček `sentinel-docs`).

## Rychlý start

```bash
git clone https://github.com/foxik0070/Sentinel
cd Sentinel
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
SENTINEL_DB_DIR=$(mktemp -d) python -m pytest tests/    # celá sada testů
```

Sentinel čte konfiguraci vždy z `/etc/sentinel/config.yaml`, proto ho lokálně
spouštějte jen v jednorázovém VM nebo kontejneru. Kontrola configu bez spuštění:
`python -m sentinel --check-config`.

## Architektura v kostce

| Modul | Odpovědnost |
|---|---|
| `__main__.py` | start, vlákna, systemd watchdog (`WATCHDOG=1`) |
| `config.py` | načtení `config.yaml`, výchozí hodnoty, `{SECRET:ENV}`, validace, hot reload |
| `chat_service.py` | Flask aplikace, Socket.IO, smyčky na pozadí, chat |
| `watcher.py` | sledování logů (inotify) a změn configu |
| `plugin_manager.py` | načtení detektorů z `plugin_dir` (řetězec nebo seznam), vlastní vzory |
| `state.py` + `state_*.py` | SQLite (WAL), nálezy, agenti, telemetrie, audit |
| `issue_lifecycle.py` | automatické vyřešení, expirace, úklid |
| `notifier.py`, `user_notify.py` | kanály instance a osobní upozornění |
| `kanaly.py`, `nalezy_text.py` | třídění nálezů a srozumitelné texty |
| `actions.py`, `safety.py`, `policy.py` | Autofix: návrhy, klasifikace rizika, allowlist, SSH |
| `routes/` | HTTP API (blueprinty) |

Smyčky údržby (úklid, reporty) běží v `chat_service.py` a `issue_lifecycle.py`.

## Vývojový workflow

- **Testy:** `python -m pytest tests/` (CI spouští celou sadu). `make test` spouští jen rychlou podmnožinu.
- **JS a CSS:** minifikované soubory (`script-*.min.js`, `i18n.min.js`, `style.min*.css`) nejsou v gitu —
  Sentinel je vyrábí při startu z `static/*.js` a `style.css`. Knihovny třetích stran
  (`chart.min.js`, `qrcode.min.js`, `sortable.min.js`, `static/vendor/`) jsou verzované a nemažou se.
- **Texty v UI:** každý nový klíč v `static/i18n.js` česky i anglicky (hlídá test).
- **Verze:** kalendářní `YYYY.MM.NNN` v `sentinel/config.py` (`VERSION`), ke každému vydání záznam v `HISTORY.md`.

### Nový detektor

Detektor může ležet v libovolném adresáři z `plugin_dir`:

```python
from sentinel import api

class Detector(api.BaseDetector):
    def process(self, lines, file_path):
        for line in lines:
            if "ERROR" in line:
                api.report_problem("MOJE|chyba", {"status": "active", "last_line": line,
                                                  "channel_type": "infra", "severity": "WARNING"})
```

Zaregistrujte ho v `config.yaml` pod `detectors:` (`plugin`, `match_pattern`, `enabled`).

### Nový notifikační kanál

1. Odesílací funkce v `sentinel/notifier.py` podle vzoru stávajících kanálů.
2. Výchozí hodnoty a načtení v `sentinel/config.py` (a klíč do seznamu známých klíčů).
3. Test.

### Bezpečnostní pravidla

- Žádná tajemství v kódu ani v gitu (v configu `{SECRET:ENV_VAR}`).
- SSH výhradně přes `ssh_utils.build_ssh_cmd()`.
- HTML skládané v Pythonu: `html.escape()` na každý vstup.
- Nové endpointy s `@requires_auth` a kontrolou role uvnitř.
- Commit zprávy popisují změnu, ne prostředí (žádná jména strojů ani provozní čísla).
