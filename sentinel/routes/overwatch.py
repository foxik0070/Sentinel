"""Prijem hlaseni od sentinel-overwatch z management uzlu.

Overwatch posila dve veci: INVENTAR (uzly clusteru a jejich stavy, kdo je
prihlasen) a NALEZY (vady). Inventar jde do vlastni tabulky, aby byl videt
i kdyz nic nehori; nalezy se zakladaji jako issue pres `save_problem`, aby
na ne platilo prirazeni kanalu, ignorovani i utlumeni opakovani.

Overwatch nic nemeni na strojich a tento endpoint nic neposila zpet — je to
jednosmerny prijem.
"""
from datetime import datetime, timezone

from flask import g, Blueprint, jsonify, request

import hmac
import re
import secrets

from .. import config, state, state_overwatch, utils
from ..auth import int_param, requires_auth

# Strop na jedno hlaseni. Cluster muze mit stovky uzlu, ale ne desetitisice.
MAX_UZLU = 5000
MAX_NALEZU = 200
ZAVAZNOSTI = ('info', 'warning', 'critical')


def _cisty_text(hodnota, limit):
    return str(hodnota or '').strip()[:limit]


def _bezpecny_prvek(hodnota, limit=64):
    """Cast klice issue. Svisla carka oddeluje casti, takze v nich byt nesmi."""
    t = _cisty_text(hodnota, limit)
    return t.replace('|', '_').replace('\n', ' ')


_HOST = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.-]{0,127}$")


def _platny_host(h):
    return bool(h and _HOST.match(h))


def create_blueprint(_service):
    bp = Blueprint('overwatch', __name__)

    @bp.route('/api/overwatch/ingest', methods=['POST'])
    def overwatch_ingest():
        body = request.get_json(force=True, silent=True)
        if not isinstance(body, dict):
            return jsonify({'status': 'error', 'error': 'ocekavan JSON objekt'}), 400

        host = _bezpecny_prvek(body.get('host'), 128)
        if not host:
            return jsonify({'status': 'error', 'error': 'chybi host'}), 400

        # Token se overuje proti tabulce agentu, aby bylo odvolani na jednom
        # miste. Hlavicka je prednostni; v tele se prijima kvuli hlasicum,
        # ktere hlavicky nastavit neumi.
        token = request.headers.get('X-Overwatch-Token') or body.get('token') or ''
        # Automaticka registrace sdilenym tokenem (auto_register_token), stejne
        # jako u agentu: NOVY host se zaregistruje a dostane vlastni token
        # (issued_token v odpovedi); pro uz registrovany host sdileny token
        # neplati, jakmile se ohlasil vlastnim — jinak by se kdokoli se sdilenym
        # tokenem mohl vydavat za existujici management uzel.
        vydany = None
        sdileny = str(getattr(config, 'AUTO_REGISTER_TOKEN', '') or '')
        if token and sdileny and hmac.compare_digest(str(token), sdileny):
            if not _platny_host(host):
                return jsonify({'status': 'unauthorized'}), 401
            radek = state.agent_token_row(host)
            if radek is None:
                vydany = secrets.token_hex(32)
                state.register_new_agent(host, vydany, category='overwatch')
                utils.log_message('[overwatch] %s automaticky zaregistrovan' % host)
            elif radek[1]:
                utils.log_message('[overwatch] sdileny token pro %s, ktery uz ma vlastni — odmitnuto' % host)
                return jsonify({'status': 'unauthorized'}), 401
            else:
                vydany = radek[0]
        elif not token or not state.verify_agent_token(host, token):
            utils.log_message('[overwatch] neautorizovane hlaseni od %s' % host)
            return jsonify({'status': 'unauthorized'}), 401
        else:
            state.mark_token_issued(host)

        cluster = _bezpecny_prvek(body.get('cluster'), 64)
        pas = _cisty_text(body.get('pas'), 16) or 'rychly'

        uzly = body.get('uzly')
        if uzly is not None and not isinstance(uzly, list):
            return jsonify({'status': 'error', 'error': 'uzly musi byt seznam'}), 400
        nalezy = body.get('nalezy')
        if nalezy is not None and not isinstance(nalezy, list):
            return jsonify({'status': 'error', 'error': 'nalezy musi byt seznam'}), 400

        # 1) Inventar uzlu
        zapsano = 0
        if uzly:
            if not cluster:
                return jsonify({'status': 'error',
                                'error': 'uzly bez clusteru nelze ulozit'}), 400
            zapsano = state_overwatch.save_nodes(cluster, uzly[:MAX_UZLU],
                                                reported_by=host)

        # 2) Nalezy jako issues
        nyni = datetime.now(timezone.utc).isoformat()
        soucasne = set()
        zalozeno = 0
        for n in (nalezy or [])[:MAX_NALEZU]:
            if not isinstance(n, dict):
                continue
            klic_nalezu = _bezpecny_prvek(n.get('klic'), 160)
            if not klic_nalezu:
                continue
            zavaznost = _cisty_text(n.get('zavaznost'), 16)
            if zavaznost not in ZAVAZNOSTI:
                zavaznost = 'warning'
            zprava = _cisty_text(n.get('zprava'), 2000)

            issue_key = 'OVERWATCH|%s|%s' % (cluster or host, klic_nalezu)
            soucasne.add(issue_key)

            # Prvni cast klice je oblast, ta slouzi jako plugin_name — podle
            # nej se prirazuje kanal (utils.channel_for_plugin).
            oblast = klic_nalezu.split(':')[0] or 'overwatch'
            kanal = utils.channel_for_plugin('overwatch_%s' % oblast)

            state.save_problem(issue_key, {
                'status': 'active',
                'channel_type': kanal,
                'host': host,
                'last_line': zprava,
                'plugin_name': 'overwatch_%s' % oblast,
                'db_severity': zavaznost,
                'last_seen': nyni,
                'missing_count': 0,
            })
            zalozeno += 1

        # 3) Co prestalo byt hlaseno, je vyreseno — ale jen v oblastech,
        #    ktere tohle hlaseni vyhodnocovalo. Jinak by rychly pas uzaviral
        #    nalezy pomaleho jen proto, ze o nich nemluvil.
        oblasti = body.get('oblasti')
        uzavreno = 0
        if isinstance(oblasti, list) and oblasti:
            cistene = [_bezpecny_prvek(o, 64) for o in oblasti if o]
            for klic in state_overwatch.active_finding_keys(cluster or host, cistene):
                if klic not in soucasne:
                    state.resolve_problem(klic, reason='overwatch_recovered')
                    uzavreno += 1

        return jsonify({
            'status': 'ok',
            **({'issued_token': vydany} if vydany else {}),
            'uzlu': zapsano,
            'nalezu': zalozeno,
            'uzavreno': uzavreno,
            'pas': pas,
        })

    # --- Cteni pro UI ---------------------------------------------------
    # Inventar je prehled infrastruktury, ne bezpecnostni udaj, takze ho
    # smi cist kazdy prihlaseny vcetne ctenare.

    @bp.route('/api/overwatch/summary', methods=['GET'])
    @requires_auth
    def overwatch_summary():
        return jsonify(state_overwatch.summary())

    @bp.route('/api/overwatch/reporters', methods=['GET'])
    @requires_auth
    def overwatch_reporters():
        return jsonify({'reporters': state_overwatch.reporters()})

    @bp.route('/api/overwatch/detail', methods=['GET'])
    @requires_auth
    def overwatch_detail():
        host = _bezpecny_prvek(request.args.get('host'), 128)
        if not host:
            return jsonify({'error': 'missing host'}), 400
        lang = 'en' if (request.args.get('lang') or 'cs') == 'en' else 'cs'
        return jsonify(state_overwatch.detail(host, getattr(g, 'user_role', ''), lang))

    @bp.route('/api/overwatch/nodes', methods=['GET'])
    @requires_auth
    def overwatch_nodes():
        cluster = _bezpecny_prvek(request.args.get('cluster'), 64)
        jen_vadne = request.args.get('jen_vadne') in ('1', 'true', 'yes')
        limit = int_param(request.args.get('limit'), 2000, 1, 20000)
        uzly = state_overwatch.nodes(cluster=cluster, jen_vadne=jen_vadne, limit=limit)
        return jsonify({'count': len(uzly), 'nodes': uzly,
                        'cluster': cluster, 'jen_vadne': jen_vadne})

    return bp
