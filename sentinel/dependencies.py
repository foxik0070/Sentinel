"""
451: Topological correlation — are outages related?
458: Blast radius — who else the problem will hit.
504: Impact simulation — what happens if I shut this machine down.

HONESTLY ABOUT THE DATA: there is no CDP/LLDP adjacency in this installation
(topology is empty, agents have no groups, nobody set `depends_on`). Building
on it would mean writing code against non-existent data.

Dependencies are therefore INFERRED from what we actually have, and each one
reports where it comes from and how strong it is:

  kernel    — LXC containers share the hypervisor kernel, so an identical version
              means "runs on the same machine". A strong, verifiable signal.
  co-failure — hosts that repeatedly fail in the same minute probably share
              something. Statistics, not proof.
  subnet    — a common segment. A weak signal, easily coincidental.

An inferred dependency is NOT a fact. That is why `confidence` is returned
everywhere and the wording says "probably", not "certainly".

The "note" texts are shown in the UI and stay Czech here (UI text).
"""
import logging
from collections import Counter, defaultdict

logger = logging.getLogger(__name__)

# How many times two hosts must fail together before we take it as a signal.
MIN_COFAILURES = 5

# Co-failure granularity. A minute is a compromise: a shorter window misses a
# cascade that spreads over a few seconds, a longer one glues random coincidences.
COFAIL_GRANULARITY = 16      # length of the ISO string up to minutes


def infer_from_kernel(facts) -> list:
    """451: Containers on a shared hypervisor.

    LXC shares the host kernel, so an identical kernel version on machines with
    different distributions is a reliable sign that they run on the same hardware.
    When that machine goes down, they all go down at once.
    """
    by_kernel = defaultdict(list)
    for host, f in (facts or {}).items():
        if not isinstance(f, dict):
            continue
        k = str(f.get('kernel') or '').strip()
        if k:
            by_kernel[k].append(host)

    out = []
    for kernel, hosts in by_kernel.items():
        if len(hosts) < 2:
            continue
        # The hypervisor is recognised by having a different distribution than
        # the rest — containers tend to be the same, the host does not. When it
        # cannot be determined, we don't; the group alone is useful without a named parent.
        distros = {h: str((facts[h] or {}).get('os') or '') for h in hosts}
        counts = Counter(distros.values())
        parent = None
        if len(counts) > 1:
            rare = counts.most_common()[-1][0]
            candidates = [h for h, d in distros.items() if d == rare]
            if len(candidates) == 1:
                parent = candidates[0]
        out.append({
            "kind": "shared_kernel", "kernel": kernel,
            "hosts": sorted(hosts), "parent": parent,
            "confidence": 85 if parent else 70,
            "note": (f"{len(hosts)} strojů sdílí jádro {kernel}"
                     + (f" — pravděpodobně kontejnery na {parent}."
                        if parent else " — pravděpodobně běží na jednom hostiteli.")),
        })
    return out


def infer_from_cofailure(history, min_events: int = MIN_COFAILURES) -> list:
    """451: Hosts that repeatedly fail at the same time.

    Co-failure is not proof of dependency — it may be a common cause elsewhere
    (power outage, network). But that is exactly the information we want.
    """
    by_slot = defaultdict(set)
    total_by_host = Counter()
    for h in history or []:
        if not isinstance(h, dict):
            continue
        host, fs = h.get('host'), str(h.get('first_seen') or '')
        if host and fs:
            by_slot[fs[:COFAIL_GRANULARITY]].add(host)
            total_by_host[host] += 1

    pairs = Counter()
    for hosts in by_slot.values():
        hs = sorted(hosts)
        for i in range(len(hs)):
            for j in range(i + 1, len(hs)):
                pairs[(hs[i], hs[j])] += 1

    out = []
    for (a, b), n in pairs.items():
        if n < min_events:
            continue
        # Ratio relative to how often the less frequent one fails — otherwise a
        # noisy host would look dependent on everything.
        base = min(total_by_host[a], total_by_host[b]) or 1
        ratio = n / base
        out.append({
            "kind": "co_failure", "hosts": [a, b], "events": n,
            "ratio": round(ratio, 2),
            "confidence": min(80, int(ratio * 100)),
            "note": (f"{a} a {b} spadly společně {n}× "
                     f"({ratio:.0%} výskytů toho méně častého) — pravděpodobně "
                     f"sdílejí příčinu, ne že by jeden závisel na druhém."),
        })
    return sorted(out, key=lambda x: -x['confidence'])


def build_graph(kernel_links=None, cofailure_links=None) -> dict:
    """Merges inferred links into one graph with source and confidence."""
    neighbors = defaultdict(dict)

    for link in kernel_links or []:
        hosts = link.get('hosts') or []
        for a in hosts:
            for b in hosts:
                if a == b:
                    continue
                prev = neighbors[a].get(b)
                if not prev or prev['confidence'] < link['confidence']:
                    neighbors[a][b] = {"via": "shared_kernel",
                                       "confidence": link['confidence'],
                                       "parent": link.get('parent')}

    for link in cofailure_links or []:
        a, b = (link.get('hosts') or [None, None])[:2]
        if not a or not b:
            continue
        for x, y in ((a, b), (b, a)):
            prev = neighbors[x].get(y)
            if not prev or prev['confidence'] < link['confidence']:
                neighbors[x][y] = {"via": "co_failure",
                                   "confidence": link['confidence']}
    return {h: dict(v) for h, v in neighbors.items()}


def blast_radius(host: str, graph, min_confidence: int = 50) -> dict:
    """458: Who else the problem will probably hit.

    Returns only links above the confidence threshold — a "maybe related to
    everything" list would be useless.
    """
    linked = (graph or {}).get(host, {})
    affected = [{"host": h, **info} for h, info in linked.items()
                if info.get('confidence', 0) >= min_confidence]
    affected.sort(key=lambda x: -x['confidence'])

    parents = {i.get('parent') for i in affected if i.get('parent')}
    return {
        "host": host,
        "affected": affected,
        "count": len(affected),
        "runs_on": sorted(p for p in parents if p and p != host) or None,
        "note": (f"Problém na {host} se pravděpodobně dotkne {len(affected)} "
                 f"dalších strojů." if affected else
                 f"Podle dostupných dat nemá {host} známé vazby — ale to "
                 f"neznamená, že žádné nemá."),
    }


def simulate_shutdown(host: str, graph, agents=None, min_confidence: int = 50) -> dict:
    """504: What happens if I shut this machine down.

    Distinguishes two different impacts:
      - machines that RUN on it (shared kernel) → will certainly go down
      - machines only related to it             → uncertain impact
    """
    linked = (graph or {}).get(host, {})
    certain, likely = [], []
    for h, info in linked.items():
        if info.get('confidence', 0) < min_confidence:
            continue
        # A container on this host goes down with it. The opposite does not hold —
        # shutting down a container does not bring down the hypervisor.
        if info.get('via') == 'shared_kernel' and info.get('parent') == host:
            certain.append(h)
        else:
            likely.append({"host": h, "confidence": info['confidence'],
                           "via": info.get('via')})

    online = {a.get('hostname') for a in (agents or [])
              if isinstance(a, dict) and a.get('status') == 'ONLINE'}
    return {
        "host": host,
        "will_go_down": sorted(certain),
        "may_be_affected": sorted(likely, key=lambda x: -x['confidence']),
        "online_now": sorted(h for h in certain if h in online),
        "severity": ('high' if certain else ('medium' if likely else 'low')),
        "note": (f"Vypnutím {host} spadne {len(certain)} strojů, které na něm "
                 f"běží." if certain else
                 (f"Vypnutí {host} se může dotknout {len(likely)} strojů, "
                  f"ale jistotu nemáme." if likely else
                  f"Podle dostupných dat vypnutí {host} nic dalšího neshodí.")),
    }
