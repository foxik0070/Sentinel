# systemd unity pro nasazeni rsyncem

Balickovane nasazeni si unit **generuje samo** (`packaging/build.sh`) a tyto
soubory se ho netykaji. Jsou pro instance nasazovane rsyncem, kde unit vznikl
rucne a dosud existoval jen na stroji — zmena v nem nebyla dohledatelna
a pri stavbe stroje znovu nebylo z ceho obnovit.

| soubor | patri do | pozn. |
|---|---|---|
| `Sentinel.service` | `/etc/systemd/system/` | hlavni sluzba |
| `sentinel-kb.service` | `/usr/lib/systemd/system/` | prestavba knowledge base |
| `sentinel-kb.timer` | `/usr/lib/systemd/system/` | rozvrh prestavby |

## Interpret se uvadi VERZOVANE

`ExecStart` zamerne rika `python3.13`, ne `python3`. Kod pouziva syntaxi,
ktera potrebuje aspon 3.10 (`str | None`), a na RHEL-like strojich je
`/usr/bin/python3` bezne jeste 3.9 — sluzba by pod nim nenabehla.
Pri zmene stroje je potreba overit, ze uvedena verze tam existuje:

```
python3.13 --version
```

## Dve umisteni jsou past

`/etc/systemd/system/` ma vyssi prednost nez `/usr/lib/systemd/system/`.
Unit stejneho jmena na obou mistech znamena, ze plati ten z `/etc` a druhy
je mrtvy — ale prevezme se ve chvili, kdy ten prvni zmizi. Pokud se tedy
unit upravuje, je potreba vedet, kolik kopii na stroji je:

```
systemctl show Sentinel.service -p FragmentPath --value
ls -l /etc/systemd/system/Sentinel.service /usr/lib/systemd/system/Sentinel.service
```

## Instalace

```
cp deploy/systemd/Sentinel.service /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now Sentinel.service
```

## Udrzba

Po uprave unitu na stroji je potreba srovnat i kopii zde, jinak prvni
obnova vrati starou hodnotu.
