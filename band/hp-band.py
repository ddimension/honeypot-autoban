#!/usr/bin/env python3
"""hp-band - central honeypot ban service.

Takes hits from the sensors, checks them against the allowlist, keeps the ban
list (IPv4 /32, IPv6 in steps /64 -> /56 -> /48, never across own networks) with
timeouts that grow on repetition, and hands it out: the enforcers fetch
/banned.nft and are held there until it changes (long polling), and a command per
edge can push each ban. Standard library only.

Configuration (environment):
  HP_BAND_TOKEN     shared token of sensors, enforcers and this service (required)
  HP_STATE          state file (JSON), default band_state.json
  HP_ALLOWLIST      allowlist file, default allowlist.conf
  HP_EDGES          edges file for pushing, default edges.conf
  HP_TTL            duration of a first ban in seconds (default 86400)
  HP_TTL_MAX        upper limit when it grows (default 2592000 = 30 days)
  HP_LISTEN         host:port (default 0.0.0.0:8080)
  HP_PUSH           1 = run the edge commands on each ban (default 0)
  HP_RULES          rules file for counted events, default hp-band.rules
  HP_RULE_BANS_MAX  bans by rules per hour, above that only logged (default 50)
  HP_OK_DAYS        a source with a good login is spared by the rules this long (default 7)

/hit comes from a decoy port and bans at once. /event has a "kind" (a failed login,
an unknown web host), is counted and bans when a rule says so.
"hp-band unban ADDRESS" on the same host lifts a ban.

Endpoints: POST /hit, POST /event, POST /unban (only from this host), GET /banned.nft, GET /list (all with the header
X-HP-Token), GET /metrics and GET /healthz (open).

/banned.nft has an ETag. A request with "If-None-Match: <etag>" and "X-HP-Wait:
<seconds>" (at most 50) is answered when the list changes, or with 304 after that time.
"""
import hmac, ipaddress, json, os, re, signal, subprocess, sys, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

STATE = os.environ.get("HP_STATE", "band_state.json")
ALLOWLIST = os.environ.get("HP_ALLOWLIST", "allowlist.conf")
EDGES = os.environ.get("HP_EDGES", "edges.conf")
TOKEN = os.environ.get("HP_BAND_TOKEN", "")
RULES = os.environ.get("HP_RULES", "hp-band.rules")
RULE_BANS_MAX = int(os.environ.get("HP_RULE_BANS_MAX", "50"))
OK_TTL = int(os.environ.get("HP_OK_DAYS", "7")) * 86400

# --- Prometheus counters (kept in the state file across restarts) ---
from collections import defaultdict
metrics = {
    "bans": defaultdict(int),          # (ver, site) -> int
    "bans_by_port": defaultdict(int),  # (ver, site, dport) -> int
    "allow_skips": defaultdict(int),   # (ver, site) -> int
    "hits": defaultdict(int),          # (ver, site, dport) -> int
    "rule_events": defaultdict(int),   # (kind, site, service) -> int
    "rule_matches": defaultdict(int),  # (kind, count, limit, result) -> int
    "bad_token": 0,
    "bad_ip": 0,
}
TTL = int(os.environ.get("HP_TTL", "86400"))
TTL_MAX = int(os.environ.get("HP_TTL_MAX", str(30 * 86400)))
PUSH = os.environ.get("HP_PUSH", "0") == "1"
GROW_AFTER = 3600   # a ban doubles at most once in this time, not per connection of a scan

_lock = threading.Lock()
_changed = threading.Condition(_lock)   # the ban list has a new version
WAIT_MAX = 50           # below the usual 60 s idle timeout of proxies
EXTEND_MIN = 60         # an extension by less than this is not worth a new version
_boot = os.urandom(6).hex()
_version = 0
_waiting = 0
# state["v4"/"v6"] = { key: {"expiry": ts, "ttl": cur_ttl, "hits": n, "first": ts} }
# state["local"] = { "site|reporter": {"expiry": ts, "nets": [...]} }: own networks that
# the sensors report (dynamic uplinks, delegated prefixes). Never banned.
# The file also has "metrics": { name: count or [[label, ..., count], ...] }.
# state["ok"] = { key: expiry }: sources with a good login, spared by the rules.
state = {"v4": {}, "v6": {}, "local": {}, "ok": {}}
events = {}         # (rule number, key) -> [(ts, id), ...], only in memory
EVENT_KEYS_MAX = 20000
EVENTS_MAX = 1000   # per rule and source, also the highest limit of a rule
rule_bans = []      # times of the bans by rules in the last hour
LOCAL_TTL = 86400
BODY_MAX = 65536
# IPv6 starts with a /64 and widens when enough different subnets are banned at the
# same time (address rotation): (new prefix, subnet prefix, subnets needed)
V6_WIDEN = ((56, 64, 2), (48, 56, 3))
LOCAL_MAX = 64                      # networks per reporter
LOCAL_MIN_PREFIX = {4: 16, 6: 32}   # anything larger is refused

def log(obj):
    obj["ts"] = time.strftime("%Y-%m-%dT%H:%M:%S%z")
    sys.stdout.write(json.dumps(obj, separators=(",", ":")) + "\n")
    sys.stdout.flush()

def load_allowlist():
    nets = []
    try:
        for line in open(ALLOWLIST, encoding="utf-8"):
            line = line.split("#", 1)[0].strip()
            if line:
                nets.append(ipaddress.ip_network(line, strict=False))
    except FileNotFoundError:
        log({"event": "allowlist_missing", "path": ALLOWLIST})
    return nets

def load_edges():
    edges = []
    try:
        for line in open(EDGES, encoding="utf-8"):
            line = line.split("#", 1)[0].strip()
            if "=" in line:
                name, tmpl = line.split("=", 1)
                edges.append((name.strip(), tmpl.strip()))
    except FileNotFoundError:
        pass
    return edges

def seconds(s):
    m = re.fullmatch(r"([0-9]{1,8})([smhd]?)", s)
    if not m or not int(m[1]):
        raise ValueError(f"no duration: {s}")
    return int(m[1]) * {"": 1, "s": 1, "m": 60, "h": 3600, "d": 86400}[m[2]]

def load_rules():
    """[(kind, count, limit, window, ban, mode), ...]. A line that is wrong stops the start:
    it would be a protection that is silently missing."""
    rules = []
    try:
        lines = open(RULES, encoding="utf-8").read().splitlines()
    except FileNotFoundError:
        return rules
    for no, line in enumerate(lines, 1):
        f = line.split("#", 1)[0].split()
        if not f:
            continue
        try:
            kind, count, limit, window, length, mode = f
            limit = int(limit)
            if (not re.fullmatch("[a-z0-9-]{1,32}", kind) or kind == "auth-ok" or not 0 < limit <= EVENTS_MAX
                    or count not in ("events", "distinct") or mode not in ("observe", "ban")):
                raise ValueError("see the comments in the file")
            rules.append((kind, count, limit, seconds(window), seconds(length), mode))
        except ValueError as e:
            sys.exit(f"{RULES}, line {no}: {e}")
    return rules

ALLOW = load_allowlist()
RULE_LIST = load_rules()
EDGE_LIST = load_edges()

def load_state():
    global state
    try:
        state = json.load(open(STATE, encoding="utf-8"))
        state.setdefault("v4", {}); state.setdefault("v6", {})
        state.setdefault("local", {}); state.setdefault("ok", {})
    except FileNotFoundError:
        return
    try:
        load_metrics(state.pop("metrics", {}))
    except (AttributeError, KeyError, TypeError, ValueError) as e:
        log({"event": "metrics_ignored", "error": str(e)})   # counters start at 0, bans stay

def dump_metrics():
    return {k: v if isinstance(v, int) else [[*labels, n] for labels, n in list(v.items())]
            for k, v in metrics.items()}

def load_metrics(saved):
    for k in metrics.keys() & saved.keys():
        if isinstance(metrics[k], int):
            metrics[k] = int(saved[k])
        else:
            metrics[k].update({tuple(map(str, labels)): int(n) for *labels, n in saved[k]})
    # up to 1.2.0 an event had no service
    for k in [k for k in metrics["rule_events"] if len(k) == 2]:
        metrics["rule_events"][(*k, "")] += metrics["rule_events"].pop(k)

def etag():
    return f"{_boot}-{_version}"

def list_changed():
    """Wake the waiting enforcers. Call with _lock held."""
    global _version
    _version += 1
    _changed.notify_all()

def banned_nft(have, wait):
    """(etag, list) as soon as the version differs from `have`, (etag, None) if it is
    still the same after `wait` seconds."""
    global _waiting
    with _changed:
        if have == etag() and wait > 0:
            _waiting += 1
            try:
                _changed.wait_for(lambda: have != etag(), wait)
            finally:
                _waiting -= 1
        return etag(), None if have == etag() else render_nft()

def save_state():
    tmp = STATE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump({**state, "metrics": dump_metrics()}, f)
    os.replace(tmp, STATE)

def parse(kind, s):
    """ipaddress object of the string `s`. Refuses integers and IPv6 scope ids ("%..."):
    their text is free, and it would end up in the ban list and in the push commands."""
    if not isinstance(s, str) or "%" in s:
        raise ValueError("no plain address")
    return kind(s, strict=False) if kind is ipaddress.ip_network else kind(s)

def allowed(ip):
    a = ipaddress.ip_address(ip)
    return any(a in n for n in ALLOW + LOCAL)

def key_for(ip):
    """Key of the ban: IPv4 the address; IPv6 the range around it that is banned already,
    else its /64 (only /128 if own networks are in there). Call with _lock held."""
    a = ipaddress.ip_address(ip)
    if a.version == 4:
        return "v4", str(a)
    for k in state["v6"]:
        if a in ipaddress.ip_network(k):
            return "v6", k
    net = ipaddress.ip_network(f"{a}/64", strict=False)
    return "v6", f"{a}/128" if overlaps_own(net) else str(net)

def widen(key):
    """Widen the IPv6 ban `key` if neighbouring subnets are banned too. Returns the key
    that is valid then; the subnets are merged into it."""
    for plen, sub, need in V6_WIDEN:
        net = ipaddress.ip_network(key)
        if net.prefixlen <= plen:
            continue
        wide = net.supernet(new_prefix=plen)
        inside = [k for k in state["v6"] if ipaddress.ip_network(k).subnet_of(wide)]
        subs = {ipaddress.ip_network(f"{k.split('/')[0]}/{sub}", strict=False) for k in inside}
        if len(subs) < need or overlaps_own(wide):
            continue
        recs = [state["v6"].pop(k) for k in inside]
        ttl = max(r["ttl"] for r in recs)
        key = str(wide)
        state["v6"][key] = {"expiry": int(time.time()) + ttl, "ttl": ttl,
                            "hits": sum(r["hits"] for r in recs), "first": min(r["first"] for r in recs),
                            "grown": max(r.get("grown", r["first"]) for r in recs)}
        log({"event": "widen", "key": key, "subnets": len(subs)})
    return key

def overlaps_own(net):
    return any(net.version == n.version and net.overlaps(n) for n in ALLOW + LOCAL)

LOCAL = []

def refresh_local():
    """Rebuild LOCAL and lift bans on own networks. Call with _lock held."""
    global LOCAL
    LOCAL = [ipaddress.ip_network(n) for r in state["local"].values() for n in r["nets"]]
    for ver in ("v4", "v6"):
        for k in [k for k in state[ver] if overlaps_own(ipaddress.ip_network(k))]:
            del state[ver][k]
            log({"event": "unban_own", "key": k})
            list_changed()

def set_local(site, peer, nets):
    good, bad = [], []
    for n in nets[:LOCAL_MAX]:
        try:
            net = parse(ipaddress.ip_network, n)
            ok = net.prefixlen >= LOCAL_MIN_PREFIX[net.version]
        except (ValueError, TypeError):
            ok = False
        if ok:
            good.append(str(net))
        else:
            bad.append(str(n)[:50])
    good = sorted(set(good))
    key = f"{site}|{peer}"
    with _lock:
        old = state["local"].get(key, {}).get("nets")
        state["local"][key] = {"expiry": int(time.time()) + LOCAL_TTL, "nets": good}
        refresh_local()
        save_state()
    if old != good or bad:
        log({"event": "local_nets", "site": site, "peer": peer, "nets": good, "rejected": bad})
    return {"status": "ok", "accepted": len(good), "rejected": len(bad)}

def push_edges(ver, key, ttl, setname):
    if not PUSH:
        return
    for name, tmpl in EDGE_LIST:
        cmd = tmpl.format(ip=key, ver=ver, timeout=ttl, set=setname)
        try:
            r = subprocess.run(["/bin/sh", "-c", cmd], capture_output=True, text=True, timeout=20)
            if r.returncode != 0:
                log({"event": "push_error", "edge": name, "rc": r.returncode, "err": r.stderr.strip()[:200]})
        except Exception as e:
            log({"event": "push_error", "edge": name, "error": str(e)})

def unban(ip):
    """Lift every ban that covers the address and forget its events."""
    addr = parse(ipaddress.ip_address, ip)
    ver, gone = f"v{addr.version}", []
    with _lock:
        for k in [k for k in state[ver] if addr in ipaddress.ip_network(k)]:
            del state[ver][k]
            gone.append(k)
        for e in [e for e in events if addr in ipaddress.ip_network(e[1])]:
            del events[e]
        if gone:
            list_changed()
            save_state()
    log({"event": "unban", "src_ip": str(addr), "keys": gone})
    return {"status": "ok", "unbanned": gone}

def event(ip, kind, site, ident="", count=1, ts=None, service=""):
    """Count an event of a service and ban the source if a rule is met."""
    try:
        ip = str(parse(ipaddress.ip_address, ip))
    except ValueError:
        metrics["bad_ip"] += 1
        return {"status": "bad_ip"}
    now = int(time.time())
    metrics["rule_events"][(kind, site, service)] += 1
    if allowed(ip):
        return {"status": "allowlisted"}
    # The time of the log line counts: a backlog after an outage is no burst.
    ts = min(ts, now) if type(ts) is int else now
    count = min(max(count, 1), EVENTS_MAX) if type(count) is int else 1
    length = 0
    with _lock:
        _, key = key_for(ip)
        if kind == "auth-ok":
            if ts + OK_TTL > state["ok"].get(key, 0):
                state["ok"][key] = ts + OK_TTL     # saved by expire_loop
            return {"status": "ok"}
        spared = state["ok"].get(key, 0) > now
        for no, (k, what, limit, window, ttl, mode) in enumerate(RULE_LIST):
            if k != kind or ts <= now - window:
                continue
            old = [e for e in events.pop((no, key), []) if e[0] > now - window]
            if what == "distinct":
                old = [e for e in old if e[1] != ident]
                new = [(ts, ident)]
            else:
                new = [(ts, "")] * count
            seen = (old + new)[-EVENTS_MAX:]
            if len(seen) < limit:
                while len(events) >= EVENT_KEYS_MAX:
                    del events[next(iter(events))]     # the one without news for the longest time
                events[(no, key)] = seen
                continue
            rule_bans[:] = [t for t in rule_bans if t > now - 3600]
            result = ("spared" if spared else "observe" if mode == "observe" else
                      "brake" if len(rule_bans) >= RULE_BANS_MAX else "ban")
            metrics["rule_matches"][(kind, what, str(limit), result)] += 1
            log({"event": "rule", "result": result, "key": key, "kind": kind, "count": what,
                 "limit": limit, "window": window, "site": site, "service": service})
            if result == "ban":
                rule_bans.append(now)
                length = max(length, ttl)
    return ban(ip, None, site, length) if length else {"status": "counted"}

def ban(ip, dport=None, site=None, first_ttl=TTL):
    try:
        addr = parse(ipaddress.ip_address, ip)
        ver, ip = f"v{addr.version}", str(addr)
    except ValueError:
        metrics["bad_ip"] += 1
        return {"status": "bad_ip"}
    metrics["hits"][(ver, site or "unknown", str(dport or 0))] += 1
    if allowed(ip):
        metrics["allow_skips"][(ver, site or "unknown")] += 1
        log({"event": "allow_skip", "src_ip": ip, "dport": dport, "site": site})
        return {"status": "allowlisted"}
    now = int(time.time())
    with _lock:
        ver, key = key_for(ip)
        rec = state[ver].get(key)
        if rec:
            old = rec.get("ttl", TTL)
            ttl = max(old, first_ttl)       # a short ban by a rule, then a decoy port
            if now - rec.get("grown", rec.get("first", 0)) >= GROW_AFTER:  # came back: ban longer
                ttl = min(ttl * 2, TTL_MAX)
                rec["grown"] = now
            rec.update(ttl=ttl, hits=rec.get("hits", 1) + 1)
            changed = ttl != old or now + ttl - rec["expiry"] >= EXTEND_MIN
            if changed:
                rec["expiry"] = now + ttl
        else:
            ttl, changed = first_ttl, True
            if ver == "v6":  # merges a single /128 of the same /64
                net = ipaddress.ip_network(key)
                for k in [k for k in state[ver] if ipaddress.ip_network(k).subnet_of(net)]:
                    del state[ver][k]
            state[ver][key] = {"expiry": now + ttl, "ttl": ttl, "hits": 1, "first": now, "grown": now}
        if ver == "v6":
            wide = widen(key)
            changed = changed or wide != key
            key = wide
            ttl = state[ver][key]["ttl"]
        if changed:
            list_changed()
        metrics["bans"][(ver, site or "unknown")] += 1
        metrics["bans_by_port"][(ver, site or "unknown", str(dport or 0))] += 1
        save_state()
    push_edges(ver, key, ttl, "honeypot_banned" if ver == "v4" else "honeypot_banned6")
    log({"event": "ban", "key": key, "ver": ver, "ttl": ttl, "dport": dport, "site": site})
    return {"status": "banned", "key": key, "ttl": ttl}

def render_metrics():
    """Prometheus text format (OpenMetrics compatible)."""
    now = int(time.time())
    lines = []
    def add(name, help_text, metric_type, samples):
        lines.append(f"# HELP {name} {help_text}")
        lines.append(f"# TYPE {name} {metric_type}")
        lines.extend(samples)
    # Totals
    add("hp_band_hits_total", "Hits received (before the allowlist)", "counter",
        [f'hp_band_hits_total{{ver="{v}",site="{s}",dport="{p}"}} {n}'
         for (v, s, p), n in sorted(metrics["hits"].items())])
    add("hp_band_bans_total", "Bans (hits after the allowlist)", "counter",
        [f'hp_band_bans_total{{ver="{v}",site="{s}"}} {n}'
         for (v, s), n in sorted(metrics["bans"].items())])
    add("hp_band_bans_by_port_total", "Bans per decoy port", "counter",
        [f'hp_band_bans_by_port_total{{ver="{v}",site="{s}",dport="{p}"}} {n}'
         for (v, s, p), n in sorted(metrics["bans_by_port"].items())])
    add("hp_band_allow_skips_total", "Hits ignored because of the allowlist or own networks", "counter",
        [f'hp_band_allow_skips_total{{ver="{v}",site="{s}"}} {n}'
         for (v, s), n in sorted(metrics["allow_skips"].items())])
    add("hp_band_rule_events_total", "Events reported by services", "counter",
        [f'hp_band_rule_events_total{{kind="{k}",site="{s}",service="{v}"}} {n}'
         for (k, s, v), n in sorted(metrics["rule_events"].items())])
    add("hp_band_rule_matches_total", "Rules met, by what followed", "counter",
        [f'hp_band_rule_matches_total{{kind="{k}",count="{c}",limit="{m}",result="{r}"}} {n}'
         for (k, c, m, r), n in sorted(metrics["rule_matches"].items())])
    lines.append("# HELP hp_band_bad_requests_total Invalid hits")
    lines.append("# TYPE hp_band_bad_requests_total counter")
    lines.append(f'hp_band_bad_requests_total{{reason="bad_token"}} {metrics["bad_token"]}')
    lines.append(f'hp_band_bad_requests_total{{reason="bad_ip"}} {metrics["bad_ip"]}')
    # Gauges from the state
    with _lock:
        v4 = len(state.get("v4", {}))
        v6 = len(state.get("v6", {}))
        total_hits4 = sum(r.get("hits", 0) for r in state.get("v4", {}).values())
        total_hits6 = sum(r.get("hits", 0) for r in state.get("v6", {}).values())
    lines.append("# HELP hp_band_banned_current Entries in the ban list")
    lines.append("# TYPE hp_band_banned_current gauge")
    lines.append(f'hp_band_banned_current{{ver="v4"}} {v4}')
    lines.append(f'hp_band_banned_current{{ver="v6"}} {v6}')
    lines.append("# HELP hp_band_cumulative_hits_in_state Hits of the entries in the ban list")
    lines.append("# TYPE hp_band_cumulative_hits_in_state gauge")
    lines.append(f'hp_band_cumulative_hits_in_state{{ver="v4"}} {total_hits4}')
    lines.append(f'hp_band_cumulative_hits_in_state{{ver="v6"}} {total_hits6}')
    lines.append("# HELP hp_band_allowlist_nets Networks in the allowlist")
    lines.append("# TYPE hp_band_allowlist_nets gauge")
    lines.append(f'hp_band_allowlist_nets {len(ALLOW)}')
    lines.append("# HELP hp_band_local_nets Own networks reported by sensors")
    lines.append("# TYPE hp_band_local_nets gauge")
    lines.append(f'hp_band_local_nets {len(LOCAL)}')
    lines.append("# HELP hp_band_waiting_enforcers Enforcers held until the ban list changes")
    lines.append("# TYPE hp_band_waiting_enforcers gauge")
    lines.append(f'hp_band_waiting_enforcers {_waiting}')
    lines.append(f"# EOF")
    return "\n".join(lines) + "\n"

def expire_loop():
    saved = dump_metrics()
    while True:
        time.sleep(60)
        now = int(time.time())
        with _lock:
            changed = False
            for ver in ("v4", "v6"):
                for k in [k for k, r in state[ver].items() if r["expiry"] <= now]:
                    del state[ver][k]; changed = True
            for k in [k for k, r in state["local"].items() if r["expiry"] <= now]:
                del state["local"][k]; changed = True
                refresh_local()
            for k in [k for k, t in state["ok"].items() if t <= now]:
                del state["ok"][k]
            for e in [e for e, seen in events.items() if max(seen)[0] <= now - RULE_LIST[e[0]][3]]:
                del events[e]
            if changed or dump_metrics() != saved:   # hits that banned nobody count too
                save_state()
                saved = dump_metrics()

def render_nft():
    """The whole ban list as an nft script for the table `inet honeypot`."""
    now = int(time.time())
    out = [
        "table inet honeypot {",
        "    set honeypot_banned  { type ipv4_addr; flags interval, timeout; auto-merge; }",
        "    set honeypot_banned6 { type ipv6_addr; flags interval, timeout; auto-merge; }",
        "}",
        "flush set inet honeypot honeypot_banned",
        "flush set inet honeypot honeypot_banned6",
    ]
    for ver, setname in (("v4", "honeypot_banned"), ("v6", "honeypot_banned6")):
        elems = []
        for k, r in state[ver].items():
            rem = r["expiry"] - now
            if rem > 0:
                elems.append(f"{k} timeout {rem}s")
        if elems:
            out.append(f"add element inet honeypot {setname} {{ {', '.join(elems)} }}")
    return "\n".join(out) + "\n"

class H(BaseHTTPRequestHandler):
    def _send(self, code, body=b"", ctype="text/plain", tag=None):
        try:
            self.send_response(code)
            if tag:
                self.send_header("ETag", f'"{tag}"')
            if code != 304:
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        except ConnectionError:
            pass  # gone while it waited

    def log_message(self, *a):
        pass  # we log JSON ourselves

    def do_GET(self):
        if self.path == "/healthz":
            return self._send(200, b"ok\n")
        # Open, so that Prometheus needs no token: only counters.
        if self.path == "/metrics":
            return self._send(200, render_metrics().encode(), "text/plain; version=0.0.4")
        if self.path in ("/list", "/list.json", "/banned.nft"):
            if not self._authorized():
                return self._send(403, b"forbidden\n")
            if self.path == "/banned.nft":
                wait = self.headers.get("X-HP-Wait", "0")
                wait = min(int(wait), WAIT_MAX) if re.fullmatch("[0-9]{1,4}", wait) else 0
                tag, nft = banned_nft(self.headers.get("If-None-Match", "").strip('" '), wait)
                if nft is None:
                    return self._send(304, tag=tag)
                return self._send(200, nft.encode(), tag=tag)
            with _lock:
                body = json.dumps(state).encode()
            return self._send(200, body, "application/json")
        return self._send(404, b"not found\n")

    def _authorized(self):
        return hmac.compare_digest(self.headers.get("X-HP-Token", "").encode(), TOKEN.encode())

    def _body(self):
        """Request body, also chunked."""
        if "chunked" not in self.headers.get("Transfer-Encoding", "").lower():
            n = int(self.headers.get("Content-Length", "0") or "0")
            if not 0 <= n <= BODY_MAX:
                raise ValueError("body size")
            return self.rfile.read(n)
        body = b""
        while True:
            n = int(self.rfile.readline(20).split(b";")[0], 16)
            if n < 0 or len(body) + n > BODY_MAX:
                raise ValueError("body size")
            if n == 0:
                self.rfile.readline(4)
                return body
            body += self.rfile.read(n)
            self.rfile.readline(4)

    def do_POST(self):
        if self.path not in ("/hit", "/event", "/unban"):
            return self._send(404, b"not found\n")
        if not self._authorized():
            metrics["bad_token"] += 1
            return self._send(403, b"forbidden\n")
        try:
            hit = json.loads(self._body() or b"{}")
        except ValueError:
            return self._send(400, b"bad json\n")
        if not isinstance(hit, dict):
            return self._send(400, b"bad json\n")
        # both become labels in /metrics
        site = re.sub(r"[^A-Za-z0-9_.:-]", "_", str(hit.get("site") or "unknown")[:64])
        dport = hit.get("dport")
        if type(dport) is not int or not 0 < dport < 65536:
            dport = 0
        if isinstance(hit.get("local_nets"), list):
            res = set_local(site, self.client_address[0], hit["local_nets"])
            return self._send(200, (json.dumps(res) + "\n").encode(), "application/json")
        if self.path == "/unban":
            # The sensors know the token too, but have no business here.
            if self.client_address[0] != self.connection.getsockname()[0]:
                return self._send(403, b"only from this host\n")
            try:
                res = unban(hit.get("src_ip"))
            except ValueError:
                return self._send(400, b"no address\n")
            return self._send(200, (json.dumps(res) + "\n").encode(), "application/json")
        ip = hit.get("src_ip")
        if not ip:
            return self._send(400, b"no src_ip\n")
        if self.path == "/event" or "kind" in hit:
            # never fall back to a ban at once
            kind = re.sub(r"[^a-z0-9-]", "_", str(hit.get("kind"))[:32])
            service = re.sub(r"[^a-z0-9-]", "_", str(hit.get("service") or "")[:32])
            res = event(ip, kind, site, str(hit.get("id") or "")[:64], hit.get("count", 1), hit.get("ts"), service)
        else:
            res = ban(ip, dport, site)
        return self._send(200, (json.dumps(res) + "\n").encode(), "application/json")

def unban_command(args):
    import urllib.error, urllib.request
    conf = dict(os.environ)
    try:
        for line in open(os.environ.get("HP_CONF", "/etc/hp-band.conf"), encoding="utf-8"):
            k, eq, v = line.strip().partition("=")
            if eq and not k.startswith("#"):
                conf.setdefault(k, v.strip("'\""))
    except OSError as e:
        if not TOKEN:
            sys.exit(f"hp-band: {e}")
    host, _, port = conf.get("HP_LISTEN", "0.0.0.0:8080").rpartition(":")
    host = "127.0.0.1" if host in ("", "0.0.0.0") else host
    for ip in args:
        req = urllib.request.Request(f"http://{host}:{port}/unban", json.dumps({"src_ip": ip}).encode(),
                                     {"X-HP-Token": conf.get("HP_BAND_TOKEN", "")})
        try:
            gone = json.load(urllib.request.urlopen(req, timeout=10))["unbanned"]
        except urllib.error.HTTPError as e:
            sys.exit(f"hp-band: {ip}: {e.read().decode().strip()}")
        except OSError as e:
            sys.exit(f"hp-band: {e}")
        print(f"{ip}: {'lifted ' + ', '.join(gone) if gone else 'was not banned'}")

def main():
    if len(sys.argv) > 2 and sys.argv[1] == "unban":
        return unban_command(sys.argv[2:])
    if len(sys.argv) > 1:
        sys.exit("usage: hp-band [unban ADDRESS...]")
    if not TOKEN:
        sys.exit("HP_BAND_TOKEN is not set")
    load_state()
    with _lock:
        refresh_local()
    host, _, port = os.environ.get("HP_LISTEN", "0.0.0.0:8080").rpartition(":")
    threading.Thread(target=expire_loop, daemon=True).start()
    srv = ThreadingHTTPServer((host or "0.0.0.0", int(port)), H)
    log({"event": "start", "listen": f"{host}:{port}", "allow_nets": len(ALLOW),
         "edges": [n for n, _ in EDGE_LIST], "ttl": TTL, "push": PUSH, "rules": len(RULE_LIST)})
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        with _lock:
            save_state()

if __name__ == "__main__":
    main()
