"""AI daily digest, structured AI output (JSON) and the infra joke generator of ChatService."""
import collections
import logging
from datetime import datetime
from datetime import timezone
import html
import json
import re
from . import ai_guard
from . import state
from .chat_shared import AIResult

logger = logging.getLogger("sentinel.chat")


class DigestMixin:
    """Methods of ChatService: digest group (moved unchanged)."""

    @staticmethod
    def _ai_reply_ok(text: str) -> bool:
        """507: True if this is a usable AI answer, not an error message.

        Primarily reads the flag from AIResult; the prefix check stays as a safeguard
        for answers that might take a path that does not return AIResult.
        """
        if isinstance(text, AIResult) and not text.ok:
            return False
        t = (text or "").strip()
        return bool(t) and not t.startswith("Chyba spojení s AI") and not t.startswith("AI Error")

    def _generate_ai_daily_digest(self):
        """431: AI summary of the last 24 h — stores it in kv_settings and notifies."""
        try:
            active = state.get_active_issues()
            agents = state.get_all_agents()
            offline = [a['hostname'] for a in agents
                       if a.get('status') != 'ONLINE' and not a.get('ignore_offline')]
            # Resolved within 24 h from issue_history
            with state.db_lock:
                conn = state._get_conn()
                try:
                    resolved = conn.execute(
                        "SELECT plugin_name, host, resolve_reason, COUNT(*) FROM issue_history "
                        "WHERE resolved_at > datetime('now', '-1 day') "
                        "GROUP BY plugin_name, host ORDER BY COUNT(*) DESC LIMIT 15"
                    ).fetchall()
                    resolved_total = conn.execute(
                        "SELECT COUNT(*) FROM issue_history WHERE resolved_at > datetime('now', '-1 day')"
                    ).fetchone()[0]
                finally:
                    conn.close()

            lines = [f"Aktivních issues: {len(active)}"]
            for i in active[:15]:
                lines.append(f"- [{i.get('severity') or '?'}] {i.get('plugin_name','?')} "
                             f"na {i.get('host','?')}: {(i.get('last_line') or '')[:100]}")
            lines.append(f"Vyřešeno za 24h: {resolved_total}")
            for pl, host, reason, cnt in resolved[:10]:
                lines.append(f"- {pl} na {host} ({cnt}×, {reason or 'manual'})")
            if offline:
                lines.append("Offline agenti: " + ", ".join(offline[:10]))

            prompt = (
                "Jsi Sentinel, monitorovací systém. Napiš stručný denní přehled česky "
                "(max 6 vět): co je nejdůležitější, co se vyřešilo, na co se zaměřit. "
                "Bez úvodních frází, rovnou k věci.\n\nData:\n"
                # 543: issue messages are log lines
                + ai_guard.untrusted("\n".join(lines), "přehled issues")
            )
            digest = (self.execute_ollama(prompt, num_ctx=2048, max_tokens=350) or "").strip()
            if not self._ai_reply_ok(digest):
                logger.warning(f"AI digest skipped — AI error: {digest[:120]}")
                return
            state.set_setting('ai_daily_digest', json.dumps({
                "date": datetime.now().strftime('%Y-%m-%d %H:%M'),
                "text": digest,
            }, ensure_ascii=False))
            self._send_notification("ai_daily_digest", "report", "sentinel",
                                    f"🤖 AI denní přehled\n{digest}", kind="report:ai_digest")
            logger.info("AI daily digest generated")
        except Exception as e:
            logger.error(f"_generate_ai_daily_digest: {e}")

    _joke_recent_hosts = collections.deque(maxlen=5)

    _JOKE_TEMPLATES = {
        'cs': {
            'issue': [
                "Klep klep.\n— Kdo je?\n— {host}.\n— {host} kdo?\n— {host}, ten co má {plugin} v prdeli už {age}.",
                "Klep klep.\n— Kdo je?\n— {plugin}.\n— {plugin} kdo?\n— {plugin} na {host}. Pořád. Furt. Dokola.",
                "Klep klep.\n— Kdo je?\n— Monitoring.\n— Monitoring kdo?\n— Monitoring, co ti hlásí že {host} má problém s {plugin}. Překvapení.",
                "Klep klep.\n— Kdo je?\n— Alert.\n— Alert kdo?\n— Alert číslo {count} dnes. {host}. {plugin}. Zvykej si.",
                "Klep klep.\n— Kdo je?\n— On-call.\n— On-call kdo?\n— On-call, co kvůli {host} a {plugin} dnes zas nespí.",
                "Klep klep.\n— Kdo je?\n— {host}.\n— {host} kdo?\n— {host}, tvůj oblíbený server. Ten s {plugin}. Zase.",
                "Dnešní předpověď počasí: {host} — zataženo, {plugin} mimo provoz, šance na opravu 20 %.",
                "Motivační citát dne: Nevzdávej se. {host} to taky neudělal, a podívej kde je teď.",
                "{host} má {plugin} rozbité už {age}. Grafana to ví. Ty to víš. Všichni to ví. Nikdo nic nedělá.",
                "Funguje to? Ne. Opraví se to? Možná. Kdy? {host} odpoví jakmile bude mít chuť.",
                "Stav infrastruktury: {count} alertů. Nálada týmu: nekomentujeme.",
                "Dobrá zpráva: monitoring funguje. Špatná zpráva: {host} s {plugin} rozhodně ne.",
                "{host} slaví {age} bez {plugin}. Pošleme dort?",
                "Horoskop pro {host}: Dnes není vhodný den pro {plugin}. Vlastně žádný den není.",
                "Horoskop pro správce: Hvězdy říkají, že {host} tě dnes zklamal. Hvězdy mají pravdu.",
                "TICKET #∞ — {host}: {plugin} nefunguje {age}. Priorita: kritická. Status: neřeší se.",
                "Vážený zákazníku, váš server {host} eviduje problém s {plugin} od {age}. Omlouváme se za komplikace. Váš tým ops.",
                "Pokud {host} spadne do lesa a nikdo ho nevidí, pád stejně zaloguje. A {plugin} to hlásí {age}.",
                "Co dřív? {host} nebo {plugin}? Dnes ani jedno nefunguje, takže to je jedno.",
            ],
            'ok': [
                "Klep klep.\n— Kdo je?\n— Infrastruktura.\n— Infrastruktura kdo?\n— Infrastruktura, co dnes nic nehlásí. Pravděpodobně rozbitý monitoring.",
                "Klep klep.\n— Kdo je?\n— Silence.\n— Silence kdo?\n— Silence v alertech. Buď vše funguje, nebo je monitoring taky offline.",
                "Klep klep.\n— Kdo je?\n— Klid.\n— Klid kdo?\n— Klid před bouří. Všechny servery zelené. Zálohuji teď.",
                "Všechny servery jsou zelené. Tato zpráva se automaticky smaže, až to přestane platit.",
                "Žádné aktivní alerty. Buď je vše v pořádku, nebo je monitoring konečně taky rozbité.",
                "Infrastruktura funguje. Zapište si datum — tohle se nestává často.",
                "Dnes žádné problémy. Zítra bude hůř, ale to řešíme zítra.",
                "Nula alertů. Tým ops si dává kafe. Vychutnávejte tento vzácný okamžik.",
            ],
        },
        'en': {
            'issue': [
                "Knock knock.\n— Who's there?\n— {host}.\n— {host} who?\n— {host}, the one with {plugin} broken for {age} now.",
                "Knock knock.\n— Who's there?\n— {plugin}.\n— {plugin} who?\n— {plugin} on {host}. Still. Always. Forever.",
                "Knock knock.\n— Who's there?\n— Monitoring.\n— Monitoring who?\n— Monitoring, telling you {host} has a problem with {plugin}. Surprise.",
                "Knock knock.\n— Who's there?\n— Alert.\n— Alert who?\n— Alert #{count} today. {host}. {plugin}. Get used to it.",
                "Knock knock.\n— Who's there?\n— On-call.\n— On-call who?\n— On-call, who can't sleep tonight because of {host} and {plugin}.",
                "Knock knock.\n— Who's there?\n— {host}.\n— {host} who?\n— {host}, your favorite server. The one with {plugin}. Again.",
                "Today's weather forecast: {host} — overcast, {plugin} offline, 20% chance of fix.",
                "Motivational quote of the day: Never give up. {host} didn't either, and look where that got it.",
                "{host} has had {plugin} broken for {age}. Grafana knows. You know. Everyone knows. Nobody does anything.",
                "Is it working? No. Will it be fixed? Maybe. When? {host} will reply when it feels like it.",
                "Infrastructure status: {count} alerts. Team morale: no comment.",
                "Good news: monitoring works. Bad news: {host} with {plugin} definitely doesn't.",
                "{host} celebrates {age} without {plugin}. Should we send a cake?",
                "Horoscope for {host}: Today is not a good day for {plugin}. Actually, no day is.",
                "Horoscope for the sysadmin: The stars say {host} disappointed you today. The stars are right.",
                "TICKET #∞ — {host}: {plugin} down for {age}. Priority: critical. Status: unresolved.",
                "Dear customer, your server {host} has been experiencing issues with {plugin} for {age}. We apologize for the inconvenience. Your ops team.",
                "If {host} crashes in the forest and no one sees it, the crash still gets logged. And {plugin} reports it for {age}.",
                "Which came first: {host} or {plugin}? Neither works today, so it doesn't matter.",
            ],
            'ok': [
                "Knock knock.\n— Who's there?\n— Infrastructure.\n— Infrastructure who?\n— Infrastructure that has nothing to report today. Probably broken monitoring.",
                "Knock knock.\n— Who's there?\n— Silence.\n— Silence who?\n— Silence in the alerts. Either everything works, or monitoring is offline too.",
                "Knock knock.\n— Who's there?\n— Calm.\n— Calm who?\n— The calm before the storm. All servers green. Backing up now.",
                "All servers are green. This message will self-destruct once that changes.",
                "Zero active alerts. Either everything is fine, or monitoring finally broke too.",
                "Infrastructure is working. Write down the date — this doesn't happen often.",
                "No issues today. Tomorrow will be worse, but we'll deal with that tomorrow.",
                "Zero alerts. Ops team is having coffee. Enjoy this rare moment.",
            ],
        },
    }

    _JOKE_SKIP_PLUGINS = {'detector_who', 'detector_icinga', 'agent_security_vulnerability_scan', 'agent_security_root_monitor'}

    # ── 506: Structured output from AI ──────────────────────────────────────

    @staticmethod
    def extract_json(raw: str, expect: str = 'object'):
        """Extract JSON from an AI answer. Returns the decoded object or None.

        Models like to wrap JSON in ```json blocks or add a sentence before/after.
        The project had three different regexes, each broken differently — worst of all
        `\\{[^{}]+\\}`, which cut the JSON in half on a nested object ({"a":{"b":1}}).
        Here the braces are paired, so nesting passes.
        """
        if not raw:
            return None
        text = re.sub(r'```(?:json)?', '', str(raw)).strip()
        # fast path — the whole answer is valid JSON
        try:
            return json.loads(text)
        except (ValueError, TypeError):
            pass
        open_ch, close_ch = ('[', ']') if expect == 'array' else ('{', '}')
        start = text.find(open_ch)
        if start < 0:
            return None
        depth, in_str, esc = 0, False, False
        for i in range(start, len(text)):
            c = text[i]
            if esc:
                esc = False
                continue
            if c == '\\':
                esc = True
                continue
            if c == '"':
                in_str = not in_str
                continue
            if in_str:
                continue
            if c == open_ch:
                depth += 1
            elif c == close_ch:
                depth -= 1
                if depth == 0:
                    candidate = text[start:i + 1]
                    try:
                        return json.loads(candidate)
                    except (ValueError, TypeError):
                        return DigestMixin._loads_repaired(candidate)
        return None

    @staticmethod
    def _loads_repaired(candidate: str):
        """Last attempt at JSON the model broke with an invalid escape sequence.

        Typically it writes a shell regex into a string — `"grep -i 'a\\|b'"`. JSON knows
        only \\" \\\\ \\/ \\b \\f \\n \\r \\t and \\uXXXX, so `\\|` is invalid and
        json.loads fails; the fix suggestion is then shown to the user as raw text
        with the command "N/A". We double a lone backslash and try again.
        """
        try:
            return json.loads(re.sub(r'\\(?!["\\/bfnrtu])', r'\\\\', candidate))
        except (ValueError, TypeError):
            return None

    def ask_json(self, prompt: str, required_keys=None, expect: str = 'object',
                 num_ctx: int = 2048, max_tokens: int = 500, retry: bool = True,
                 task: str = None, use_cache: bool = True):
        """506: Ask the AI and return PARSED JSON, not text to decipher.

        Returns (ok, data, raw):
            ok=True  → data is a dict/list with all required_keys
            ok=False → data is None, raw carries the original answer for log/diagnostics

        On an invalid answer it repeats the question once with a correction — small models
        (qwen2.5-coder:1.5b) often add an explanatory sentence the first time.
        """
        # 525: do not recompute the same question within a few minutes — on RPi5
        # every question costs tens of seconds. The cache is enabled only where the caller
        # passes `task`, so unrelated questions are not shared.
        from . import ai_runtime as _rt
        cache_task = task or ''
        if use_cache and cache_task:
            cached = _rt.cache_get(cache_task, prompt)
            if cached is not None:
                data = self.extract_json(cached, expect=expect)
                if data is not None:
                    missing = [k for k in (required_keys or []) if k not in data] \
                        if isinstance(data, dict) else []
                    if not missing:
                        return True, data, str(cached)

        attempt_prompt = prompt
        raw = ""
        for attempt in (1, 2):
            raw = self.execute_ollama(attempt_prompt, num_ctx=num_ctx, max_tokens=max_tokens)
            if not self._ai_reply_ok(raw):
                return False, None, str(raw)        # AI unavailable — a retry makes no sense
            data = self.extract_json(raw, expect=expect)
            if data is not None:
                missing = [k for k in (required_keys or []) if k not in data] \
                    if isinstance(data, dict) else []
                if not missing:
                    if use_cache and cache_task:
                        # 518: a contradiction is not overwritten silently — it is a sign that
                        # the model cannot be relied on in this matter.
                        conflict = _rt.cache_put(cache_task, prompt, str(raw))
                        if conflict:
                            logger.warning(f"[518] inconsistent answer ({cache_task}): "
                                           f"{conflict['note']}")
                    return True, data, str(raw)
                logger.debug(f"ask_json: missing keys {missing} (attempt {attempt})")
            if not retry or attempt == 2:
                break
            attempt_prompt = (
                f"{prompt}\n\n"
                f"POZOR: předchozí odpověď nebyla validní JSON"
                f"{' nebo chyběly klíče ' + ', '.join(required_keys) if required_keys else ''}. "
                f"Odpověz POUZE JSON, bez markdown bloků a bez jakéhokoli textu okolo."
            )
        return False, None, str(raw)

    def pick_infra_joke(self, lang: str = 'cs', source: str = 'manual') -> str:
        """Shared generator of a sarcastic joke (logo double-click and the hourly job).

        Returns an html-escaped joke and stores it in infra_jokes (max 50 entries)."""
        import random as _r
        tpl = self._JOKE_TEMPLATES.get(lang, self._JOKE_TEMPLATES['cs'])
        active = state.get_active_issues()
        if active:
            candidates = [i for i in active if i.get('plugin_name') not in self._JOKE_SKIP_PLUGINS]
            if not candidates:
                candidates = active
            # skip hosts from the last 5 jokes
            fresh = [i for i in candidates if i.get('host') not in self._joke_recent_hosts]
            pool = (fresh if fresh else candidates)[:50]
            _r.shuffle(pool)
            issue = pool[0]
            self._joke_recent_hosts.append(issue.get('host', ''))
            # host/plugin come from agent reports — escape them (the joke log renders innerHTML)
            host = html.escape(issue.get('host') or 'server')
            plugin = html.escape(issue.get('plugin_name') or 'monitoring')
            try:
                fs = issue.get('first_seen') or ''
                dt = datetime.fromisoformat(fs.replace('Z', '+00:00'))
                age_sec = int((datetime.now(timezone.utc) - dt).total_seconds())
            except Exception:
                age_sec = 0
            age = f"{age_sec // 3600}h" if age_sec >= 3600 else f"{max(1, age_sec // 60)}min"
            joke = _r.choice(tpl['issue']).format(host=host, plugin=plugin, age=age, count=len(active))
        else:
            joke = _r.choice(tpl['ok'])

        with state.db_lock:
            conn = state._get_conn()
            try:
                conn.execute("INSERT INTO infra_jokes (joke, source) VALUES (?, ?)", (joke, source))
                conn.execute("DELETE FROM infra_jokes WHERE id NOT IN (SELECT id FROM infra_jokes ORDER BY id DESC LIMIT 50)")
                conn.commit()
            finally:
                conn.close()
        return joke

    def _generate_hourly_joke(self):
        """Hourly sarcastic joke — scheduler hook."""
        try:
            self.pick_infra_joke(lang='cs', source='hourly')
        except Exception as e:
            logger.debug(f"_generate_hourly_joke: {e}")
