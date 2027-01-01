# honeypot-autoban

Decoy ports that ban whoever touches them, on every firewall you have:

```
attacker ──► hp-sensor ──report──► hp-band ◄─follow── hp-enforcer ──► nftables
             (decoy ports)         (ban list)        (each firewall)
```

| Program | What it does |
|---|---|
| `hp-sensor` | listens on decoy TCP ports (IPv4 and IPv6), closes every connection at once and reports its source. C, needs only libcurl |
| `hp-band` | the central service: allowlist, ban list with growing timeouts, Prometheus metrics. Python, standard library only |
| `hp-rsyslog` | plugin for rsyslog: reports unknown web hosts (Traefik) and failed logins (Dovecot, Keycloak, OpenSSH) from the logs. Python, standard library only |
| `hp-enforcer` | follows the ban list (long polling: a new ban is in force about a second later) and drops the listed sources in its own table `inet honeypot` (prerouting, priority raw), so a reload of the firewall leaves it alone. Shell, needs `nft` and `curl` |

Sensor and enforcer run on OpenWrt and Debian, the service on Debian (or
anything with Python 3.9). Nothing runs until it is configured.

## OpenWrt

The packages are in [openwrt-addon-feed](https://github.com/ddimension/openwrt-addon-feed).

```sh
apk add hp-sensor hp-enforcer
uci set hp-sensor.main.site='site1'
uci set hp-sensor.main.url='http://ban.example.net:8080/hit'   # empty: syslog only
uci set hp-sensor.main.token='…'
uci set hp-sensor.main.enabled='1'
uci set hp-enforcer.main.url='http://ban.example.net:8080/banned.nft'
uci set hp-enforcer.main.token='…'
uci set hp-enforcer.main.action='count'   # trial run; 'drop' enforces
uci set hp-enforcer.main.enabled='1'
uci commit
/etc/init.d/hp-sensor restart; /etc/init.d/hp-enforcer restart
logread -e hp-; hp-enforcer status
```

## Debian

The packages are in the APT repository
[debian_repository](https://github.com/ddimension/debian_repository) (trixie):

```sh
apt install hp-sensor hp-enforcer     # and on one host: hp-band
editor /etc/hp-sensor.conf /etc/hp-enforcer.conf
systemctl enable --now hp-sensor hp-enforcer
journalctl -u hp-sensor -u hp-enforcer; hp-enforcer status
```

The keys have the same meaning as the UCI options below.

## From source

```sh
apt install gcc make pkg-config libcurl4-openssl-dev nftables curl
./configure          # --help lists the options, e.g. --disable-sensor, --enable-band
make && make install && systemctl daemon-reload
```

Existing configuration files are kept. Needs libcurl 7.85 and systemd 247 or
later; `--with-init=none` leaves the start to you. `container/Dockerfile` builds
the sensor as a static binary in an empty image.

## hp-band

```sh
editor /etc/hp-band.conf /etc/hp-band.allow     # token; own networks
systemctl enable --now hp-band
```

- A first hit bans for a day, coming back doubles that, at most once an hour,
  up to 30 days.
- IPv4 bans are single addresses. IPv6 starts with the /64, becomes the /56 when
  two of its /64 are banned at the same time, and the /48 with three of its /56.
- Networks in `hp-band.allow` and those the sensors report are never banned, also
  not as part of a wider range.
- `/hit`, `/event`, `/list` and `/banned.nft` need the token. `/metrics` and `/healthz` are
  open. The service speaks plain http: keep it in a trusted network or behind a
  reverse proxy with https.
- `contrib/grafana/honeypot.json` is a dashboard for the metrics.

### Events of real services

A POST to `/event` comes from a real service, for example through hp-rsyslog.
It bans nobody by itself: `hp-band.rules` says how many of them within which time
do. **All rules start with `observe`**: they only log what they would have done
(`"event":"rule"`) and count it (`hp_band_rule_matches_total`). `ban` enforces.

- Different login names from one source are an attack much sooner than one name
  again and again, which is usually a device with an old password.
- A source with a good login in the last 7 days is never banned by a rule.
- At most 50 bans per hour come from rules, the rest is only logged.
- `hp-band unban ADDRESS` lifts a ban, on the host of the service.

The report is `{"src_ip","site","kind","id","count","ts"}`: `id` tells names apart,
`ts` is the unix time of the event.

## hp-rsyslog

```sh
apt install hp-rsyslog
editor /etc/hp-rsyslog.conf
cp /usr/share/doc/hp-rsyslog/examples/10-hp-rsyslog.conf /etc/rsyslog.d/
editor /etc/rsyslog.d/…      # call the ruleset where the lines arrive, see the comments
rsyslogd -N1 && systemctl restart rsyslog
```

- It runs as rsyslog's `omprog` output and gets only the lines the ruleset selects.
  While hp-band is down, rsyslog keeps them in a queue of their own.
- Whoever can forge a log line can have an address banned. Accept these lines only
  from senders you trust, over TCP.
- Traefik: the JSON access log is best. The text log has no host name, so a wrong
  path on a real host looks the same (`http-noroute`).
- Own web hosts stand in `HP_HOSTS`, or the plugin reads them from your DNS zones
  (`HP_ZONES`, `HP_DNS`, needs `dig`): every name with an address is an own host, any
  other name below the zone is unknown. It looks again when an unknown name turns up,
  at most once a minute. The name server must allow the transfer, in BIND:
  `allow-transfer { 192.0.2.10; };`. Without a list it reports no name of that zone,
  and when a transfer fails, the last list stays valid. Delegated zones are not
  included, add them to `HP_ZONES` or `HP_HOSTS`.
- Dovecot: temporary failures and connections without a login do not count. With
  oauth2 (password grant) a wrong password is a temporary failure to Dovecot; there
  the line `Password grant failed: Invalid user credentials` counts instead.
- Keycloak: `LOGIN_ERROR` with a wrong name or password. Good logins are only logged
  at debug level, so they spare nobody here. Logins that another service passes on
  carry its internal address and are ignored.
- OpenSSH: each connection that ends before a login counts once, whether it tried a
  password or a key. A good login spares its address as usual. The machine has to
  forward its log over TCP, and the template must pass `app` (`programname`).
- `HP_TRAPS`: login names as bait. Many bots work through the same list of names and try
  each address only once or twice, which no limit catches. Names from your logs that never
  existed here are reported as `auth-trap`; the rule for it can ban at the first try.
- Private addresses are ignored. If you only see those, the service does not get
  the address of the client (proxy protocol, `externalTrafficPolicy: Local`).

## hp-sensor

- It **opens nothing in the firewall**. Allow the decoy ports from outside
  yourself, or redirect them to the sensor.
- Every connection counts as hostile. Do not use a port of a real service, and
  put your own networks on the ban service's allowlist first.
- A port that is already in use is logged as `bind_error` and skipped.
- On OpenWrt it runs jailed (`procd-ujail`) as user `hp-sensor`, on Debian as a
  dynamic user; both with `CAP_NET_BIND_SERVICE` only. Without ujail it is root.
- If the ban service is down, up to 256 reports wait and are repeated every 10
  seconds.
- A report is a POST of `{"src_ip","dport","site","ts"}` with the header
  `X-HP-Token`.

### A port that is taken on this device

Port 22 usually belongs to the device's own SSH server. Let the sensor listen
elsewhere (`PORT:LISTEN`) and redirect the port from outside; it still reports
port 22. On OpenWrt:

```sh
uci add_list hp-sensor.main.port='22:10022'
uci batch <<-EOT
	set firewall.hp_ssh=redirect
	set firewall.hp_ssh.name='honeypot-ssh'
	set firewall.hp_ssh.src='wan'
	set firewall.hp_ssh.family='any'
	set firewall.hp_ssh.proto='tcp'
	set firewall.hp_ssh.src_dport='22'
	set firewall.hp_ssh.dest_port='10022'
	set firewall.hp_ssh.target='DNAT'
EOT
uci commit
/etc/init.d/hp-sensor restart; /etc/init.d/firewall reload
```

On Debian `HP_PORTS=…,22:10022` and a rule like
`iifname "eth0" tcp dport 22 redirect to :10022` in a `nat` prerouting chain.

The redirect comes before the input rules, so **SSH from outside ends in the
honeypot, for administrators too**. Exclude their addresses in the rule.

### Own networks

With `report_local` (default on) the sensor tells the ban service which networks
are its own, at start, on every change and every 10 minutes:

- every IPv6 prefix delegated to this device, as a whole,
- the network of each interface; of an interface with a default route only the
  device's own address, because its neighbours are strangers,
- every `local_net`.

The new list replaces the old one. It is a POST to the same `url`:
`{"site":"…","local_nets":["…"]}`; a service that does not know it answers 400,
which is logged and does no harm. Without any port the sensor only reports its
networks, for a firewall whose decoy ports live on another host.

On OpenWrt netifd knows all this. On Debian `hp-local-nets.timer` looks every
minute; it finds delegated prefixes that systemd-networkd or dhcpcd hold with an
`unreachable` route of protocol `dhcp`, list others in `HP_LOCAL_NETS`.

## hp-enforcer

- `allow` holds sources that are never dropped here. Private ranges are preset;
  **add your own management networks** before you enforce.
- The answer is never run as an nft script. Only addresses with a timeout are
  taken from it, IPv4 /16 or longer and IPv6 /32 or longer. They must not
  overlap, or nftables refuses the list and the previous one stays.
- If the service is down, the last list stays and its entries time out.
- HA pair: run it on both nodes, each one follows the list for itself.
- It replaces any hand-made setup that uses the table `inet honeypot`. Remove
  that one first, or the two overwrite each other.

The answer must contain these lines (others are ignored):

```
flush set inet honeypot honeypot_banned
add element inet honeypot honeypot_banned { 192.0.2.1 timeout 3600s, … }
add element inet honeypot honeypot_banned6 { 2001:db8:1::/48 timeout 3600s, … }
```

## https

Both take an `https://` url and check certificate and host name, against the
system's CAs or, for a private CA, against `ca_file`. `no_validate` accepts any
certificate: the connection is then encrypted, but whoever sits in between can
read the token and forge the ban list. Prefer `ca_file`.

## UCI options and configuration keys

| UCI | Key | |
|---|---|---|
| `url` | `HP_BAND_URL` | |
| `token` | `HP_BAND_TOKEN` | |
| `ca_file` | `HP_CA_FILE` | |
| `no_validate` | `HP_NO_VALIDATE` | |
| `site`, `list port` | `HP_SITE`, `HP_PORTS` | sensor |
| `report_local`, `list local_net` | `HP_REPORT_LOCAL`, `HP_LOCAL_NETS` | sensor |
| `interval`, `action`, `list allow` | `HP_INTERVAL`, `HP_ACTION`, `HP_ALLOW` | enforcer |

The files hold the token and have mode 0600. On OpenWrt they are conffiles, so
sysupgrade keeps them.
