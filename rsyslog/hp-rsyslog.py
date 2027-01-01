#!/usr/bin/env python3
"""hp-rsyslog - rsyslog output plugin (omprog) that reports attacks on real services.

rsyslog starts it and hands over the log lines of Traefik, Dovecot, Keycloak and sshd, one
JSON object per line: {"msg": "...", "app": "...", "ts": "<unix time>"}. Unknown web hosts and failed logins
go to hp-band, which counts them and decides (hp-band.rules). Standard library only.

It speaks omprog's confirmation protocol: "OK" when a line is done, anything else
makes rsyslog keep the line and repeat it, so nothing is lost while hp-band is down.

Configuration (/etc/hp-rsyslog.conf or HP_CONF; KEY=VALUE):
  HP_BAND_URL     e.g. http://ban.example.net:8080/event
  HP_BAND_TOKEN   shared token
  HP_SITE         name of this site
  HP_HOSTS        own web hosts, comma-separated, "*.example.net" covers all below it;
                  a missing route there is no attack
  HP_ZONES        own DNS zones, comma-separated: every name in them is an own host too,
                  any other name below them is unknown. Needs "dig" and a name server
                  that allows this machine to transfer the zone (AXFR)
  HP_DNS          these name servers, comma-separated, tried in this order
  HP_TRAPS        login names that never existed here, comma-separated. A failed login
                  with one is reported as auth-trap instead of auth-fail
"""
import hashlib, hmac, ipaddress, json, os, re, subprocess, sys, syslog, time
import urllib.error, urllib.request

def load_conf(path):
    conf = {}
    for line in open(path, encoding="utf-8"):
        k, eq, v = line.strip().partition("=")
        if eq and not k.startswith("#"):
            conf[k.strip()] = v.strip().strip("'\"")
    return conf

# Names, hosts and paths in a log line are written by the attacker. So the address is
# only taken from where the service puts it, never from the first thing that looks like one.
CLF = re.compile(r'([0-9a-fA-F.:]+) - .* 404 [0-9]+ "[^"]*" "[^"]*" [0-9]+ "-" "-" [0-9]+ms')
LOGIN = re.compile(r'(?:\w{3} [ 0-9]\d [\d:]{8} )?(?:imap|pop3|submission|managesieve)-login: Info: (.*)')
# the last one in the line; after it come only fields of Dovecot itself
RIP = re.compile(r'(.*)>, (?:method=[\w-]+, )?rip=([0-9a-fA-F.:]+), lip=[0-9a-fA-F.:]+(?:, [^<>]*)?(?:, session=<[^<>]*>)?')

# Dovecot with oauth2: a wrong password is an "error" there, so the login line only says
# "temporary failure", as it does when the identity provider is down. This line is exact.
REJECTED = re.compile(r'(?:\w{3} [ 0-9]\d [\d:]{8} )?auth\((.*),([0-9a-fA-F.:]+),sasl:[\w-]+\)<[^<>]*>: '
                      r'Error: oauth2: oauth2 failed: Password grant failed: Invalid user credentials')
KEYCLOAK = re.compile(r'[\d-]{10} [\d:,.]{8,12} WARN +\[org\.keycloak\.events\] \([^()]*\) type="LOGIN_ERROR", '
                      r'realmId="[^"]*", realmName="[^"]*", clientId="[^"]*", userId="[^"]*", ipAddress="([^"]*)", '
                      r'error="(?:invalid_user_credentials|user_not_found|user_disabled|user_temporarily_disabled)"(.*)')

# OpenSSH: the end of a connection that never got in. One line for each, with passwords
# or without; the name before the address is free text, so the last address counts.
SSH_END = re.compile(r'(?:Connection (?:closed|reset) by|Disconnected from|Disconnecting) (?:invalid|authenticating) user '
                     r'(.*) ([0-9a-fA-F.:]+) port [0-9]+(?:: Too many authentication failures)? \[preauth\]')
SSH_OK = re.compile(r'Accepted [\w/-]+ for (.*) from ([0-9a-fA-F.:]+) port [0-9]+ ssh2(?:: .*)?')

def ssh(msg):
    for pattern, kind in ((SSH_END, "auth-fail"), (SSH_OK, "auth-ok")):
        m = pattern.fullmatch(msg)
        if m:
            return m[2], kind, m[1].lower(), 1
    return None

def traefik(msg, own):
    if msg.startswith("{"):
        try:
            e = json.loads(msg)
        except ValueError:
            return None
        if e.get("RouterName") or e.get("DownstreamStatus") != 404 or "ClientAddr" not in e:
            return None
        host = str(e.get("RequestHost") or "").lower().rstrip(".")
        if own(host):
            return None
        return str(e["ClientAddr"]).rpartition(":")[0].strip("[]"), "http-host", host, 1
    m = CLF.fullmatch(msg)
    return (m[1], "http-noroute", "", 1) if m else None

def keycloak(msg):
    # Logins that another service passes on carry its internal address and are dropped later.
    m = KEYCLOAK.fullmatch(msg)
    if not m or "ipAddress=" in m[2]:
        return None
    return m[1], "auth-fail", (re.findall(r'username="([^"]*)"', m[2]) or [""])[-1].lower(), 1

def dovecot(msg):
    m = REJECTED.fullmatch(msg)
    if m:
        return m[2], "auth-fail", m[1].lower(), 1
    m = LOGIN.fullmatch(msg)
    if not m:
        return None
    what, sep, rest = m[1].partition("user=<")
    m = RIP.fullmatch(rest)
    if not sep or not m:
        return None
    user, ip = m[1].lower(), m[2]
    if what.startswith(("Login: ", "Logged in: ")):
        return ip, "auth-ok", user, 1
    # not: temporary failures, scans without a login, broken TLS
    n = re.search(r"\(auth failed, ([0-9]{1,6}) attempts", what)
    return (ip, "auth-fail", user, int(n[1])) if n and what.rstrip().endswith("(auth_failed):") else None

def split(msg, app=""):
    """(service, its message)"""
    if app.startswith("sshd"):      # sshd, sshd-session, sshd-auth
        return "ssh", msg.strip()
    app, _, rest = msg.replace("\ufeff", "").strip().partition(": ")
    return app, rest

def analyse(msg, own=lambda host: False, app=""):
    """(address, kind, name, count) or None"""
    app, rest = split(msg, app)
    hit = (traefik(rest, own) if app == "traefik" else dovecot(rest) if app == "dovecot" else
           keycloak(rest) if app == "keycloak" else ssh(rest) if app == "ssh" else None)
    if not hit:
        return None
    try:
        a = ipaddress.ip_address(hit[0])
    except ValueError:
        return None
    a = getattr(a, "ipv4_mapped", None) or a
    # health checks and the own networks
    return (str(a), *hit[1:]) if a.is_global else None

def own_hosts(spec):
    names = [h.strip().lower() for h in spec.split(",") if h.strip()]
    exact = {h for h in names if not h.startswith("*.")}
    below = tuple(h[1:] for h in names if h.startswith("*."))
    return lambda host: host in exact or (bool(below) and host.endswith(below))

class Zone:
    """The names of a DNS zone, read by a zone transfer when an unknown one turns up."""
    AGE = 60        # at most one transfer in so many seconds, whatever is asked for

    def __init__(self, zone, servers):
        self.zone, self.servers = zone, servers
        self.known, self.tried, self.failing = None, None, False

    def covers(self, host):
        return host == self.zone or host.endswith("." + self.zone)

    def transfer(self, server):
        out = subprocess.run(["dig", "+time=2", "+tries=1", "+noall", "+answer", "-t", "AXFR", "-q", self.zone,
                              "@" + server], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                             stderr=subprocess.DEVNULL, timeout=3).stdout.decode("ascii", "replace")
        rows = [f for f in (line.split(None, 4) for line in out.splitlines()) if len(f) == 5 and f[0][0] != ";"]
        # a complete transfer begins and ends with the SOA
        if len(rows) < 2 or rows[0][3] != "SOA" or rows[-1][3] != "SOA":
            raise ValueError("no complete transfer")
        return own_hosts(",".join(f[0].rstrip(".") for f in rows if f[3] in ("A", "AAAA", "CNAME", "HTTPS")))

    def load(self):
        why = "HP_DNS is empty"
        for server in self.servers:
            try:
                self.known = self.transfer(server)
            except (OSError, ValueError, subprocess.SubprocessError) as x:
                why = f"{server}: {x}"
                continue
            if self.failing:
                self.failing = False
                syslog.syslog(syslog.LOG_NOTICE, f"zone {self.zone} is back")
            return
        if not self.failing:
            self.failing = True
            syslog.syslog(syslog.LOG_ERR, f"zone {self.zone} not read, the last names stay valid: {why}")

    def own(self, host):
        if self.known and self.known(host):
            return True
        # Not there: perhaps it is new, so look again before calling it an attack.
        now = time.monotonic()
        if self.tried is None or now - self.tried >= self.AGE:
            self.load()
            self.tried = time.monotonic()
        # never read so far: nobody can say that a name is unknown
        return self.known is None or self.known(host)

def own_names(conf):
    hosts = own_hosts(conf.get("HP_HOSTS", ""))
    servers = [s.strip() for s in conf.get("HP_DNS", "").split(",") if s.strip()][:3]  # rsyslog waits 15 s
    zones = [Zone(z.strip().lower().rstrip("."), servers) for z in conf.get("HP_ZONES", "").split(",") if z.strip()]
    return lambda host: hosts(host) or any(z.own(host) for z in zones if z.covers(host))

class Reporter:
    def __init__(self, conf):
        self.url, self.token = conf["HP_BAND_URL"], conf["HP_BAND_TOKEN"]
        self.site, self.own = conf.get("HP_SITE", ""), own_names(conf)
        self.traps = {n.strip().lower() for n in conf.get("HP_TRAPS", "").split(",") if n.strip()}
        self.failing = False

    def line(self, line):
        """Handle one line of rsyslog, returns the answer."""
        try:
            e = json.loads(line)
            app = str(e.get("app", ""))
            hit = analyse(e["msg"], self.own, app)
            ts = int(e["ts"])
        except (ValueError, KeyError, TypeError, AttributeError):
            return "OK"     # will not get better by repeating it
        if not hit:
            return "OK"
        ip, kind, name, count = hit
        if kind == "auth-fail" and (name in self.traps or name.partition("@")[0] in self.traps):
            kind = "auth-trap"
        # hp-band only needs to tell the names apart, not to know them
        ident = hmac.new(self.token.encode(), name.encode(), hashlib.sha256).hexdigest()[:16]
        body = {"src_ip": ip, "site": self.site, "kind": kind, "id": ident, "count": count, "ts": ts,
                "service": split(e["msg"], app)[0]}
        req = urllib.request.Request(self.url, json.dumps(body).encode(), {"X-HP-Token": self.token})
        try:
            with urllib.request.urlopen(req, timeout=5) as r:
                r.read()
        except urllib.error.HTTPError as x:
            if x.code == 400:
                return "OK"
            return self.fail(f"hp-band answers {x.code}")
        except OSError as x:
            return self.fail(str(x))
        if self.failing:
            self.failing = False
            syslog.syslog(syslog.LOG_NOTICE, "hp-band is back")
        return "OK"

    def fail(self, why):
        if not self.failing:    # once, rsyslog repeats the line for a long time
            self.failing = True
            syslog.syslog(syslog.LOG_ERR, f"report failed, rsyslog will repeat it: {why}")
        return "Error: " + " ".join(why.split())

def main():
    syslog.openlog("hp-rsyslog", syslog.LOG_PID, syslog.LOG_DAEMON)
    try:
        rep = Reporter(load_conf(os.environ.get("HP_CONF", "/etc/hp-rsyslog.conf")))
        if not rep.url or not rep.token:
            raise KeyError("HP_BAND_URL or HP_BAND_TOKEN is empty")
        if not rep.url.endswith("/event"):      # /hit of an old hp-band bans at once
            raise KeyError("HP_BAND_URL must end in /event")
    except (OSError, KeyError) as e:
        syslog.syslog(syslog.LOG_ERR, f"configuration: {e}")
        sys.exit(f"hp-rsyslog: configuration: {e}")
    print("OK", flush=True)
    for line in sys.stdin.buffer:
        print(rep.line(line.decode("utf-8", "replace")), flush=True)

if __name__ == "__main__":
    main()
