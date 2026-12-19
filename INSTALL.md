# Installing Sentinel

The full guide (EN + CS) is part of the built-in documentation: *For administrators →
Installation*. This file is the short version.

## From packages (recommended)

Sentinel is distributed as `.deb` and `.rpm` packages. Each release on GitHub carries
both files; the same packages are also published in a signed apt/dnf repository.

```bash
sudo apt install ./sentinel_<version>_all.deb          # Debian 12 / Ubuntu 22.04+
sudo dnf install ./sentinel-<version>.noarch.rpm       # RHEL 9 and derivatives
```

Optional companions: `sentinel-plugins` (log detectors) and `sentinel-docs` (built-in
documentation).

| Path | Content |
|---|---|
| `/opt/Sentinel/` | code and its virtual environment (`venv/`, built by the package) |
| `/usr/lib/systemd/system/sentinel.service` | service (Type=notify, watchdog) |
| `/etc/sentinel/config.yaml` | configuration — created by you |
| `/var/lib/sentinel/` | database and other data |

```bash
sudo install -d -m 750 /etc/sentinel
sudo cp /opt/Sentinel/config.yaml.example /etc/sentinel/config.yaml
sudo chmod 600 /etc/sentinel/config.yaml
sudoedit /etc/sentinel/config.yaml            # web.username / password / secret_key, plugin_dir
sudo /opt/Sentinel/venv/bin/python -m sentinel --check-config
sudo systemctl enable --now sentinel
```

The web UI listens on port 5050. The account from `web.username` gets the superadmin role.

Requirements: Python 3.10+ (the package picks the newest interpreter it finds), 2 GB RAM
without a local model, internet access during installation (the package installs its
Python dependencies into the virtual environment).

### Updating

```bash
sudo apt-get install --only-upgrade sentinel     # or: sudo dnf upgrade sentinel
```

The configuration and the database are kept.

## From source (development)

```bash
git clone https://github.com/foxik0070/Sentinel
cd Sentinel
python3 -m venv venv && . venv/bin/activate
pip install -r requirements.txt
cp config.yaml.example config.yaml               # then edit it
python -m sentinel --check-config
python -m sentinel
```

On systems whose SQLite is older than 3.35 (RHEL 8/9), ChromaDB needs `pysqlite3-binary`
(`pip install pysqlite3-binary`); the package adds it by itself.

## AI

AI features are optional. Sentinel talks to any OpenAI-compatible API, directly or through
[sentinel-ai-gateway](https://github.com/foxik0070/sentinel-ai-gateway), which adds backend
fallback, a queue and limits. Configure it in the AI window of the UI or in the `ai_gateway`
section of `config.yaml`.
