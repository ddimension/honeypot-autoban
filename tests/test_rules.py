#!/usr/bin/env python3
"""Checks of hp-band's rules for counted events and of the parser of hp-rsyslog."""
import importlib.util,json,os,subprocess,sys,tempfile,threading,time,urllib.error,urllib.request
sys.dont_write_bytecode=True
top=os.path.join(os.path.dirname(os.path.abspath(__file__)),"..")
d=tempfile.mkdtemp(); os.environ.update(HP_STATE=d+"/s",HP_ALLOWLIST=d+"/a",HP_EDGES=d+"/e",HP_RULES=d+"/r",HP_RULE_BANS_MAX="4")
open(d+"/a","w").write("192.0.2.0/24\n")
open(d+"/r","w").write("web events 3 24h 24h ban\nauth-fail distinct 3 1d 1d ban\nauth-fail events 20 1h 1h ban # x\nlook events 2 1h 1h observe\n")
def load(n,f):
    sp=importlib.util.spec_from_file_location(n,os.path.join(top,f)); m=importlib.util.module_from_spec(sp); sp.loader.exec_module(m); return m
def eq(a,c): assert a==c,(a,c)
b=load("b","band/hp-band.py"); logged=[]; b.log=logged.append
E=lambda ip,kind="web",ident="",**k: b.event(ip,kind,"s",ident,**k)["status"]
now=int(time.time())
# limit, own networks, IPv6 per /64
eq([E("198.51.100.1") for _ in range(3)],["counted","counted","banned"]); eq(b.state["v4"]["198.51.100.1"]["ttl"],86400)
eq([E("192.0.2.1") for _ in range(9)],["allowlisted"]*9)
eq([E("2001:db8::%d"%i) for i in range(3)][-1],"banned"); assert "2001:db8::/64" in b.state["v6"]
# the time of the log line counts; nonsense in the other fields does no harm
eq([E("198.51.100.2",ts=now-86401) for _ in range(9)],["counted"]*9); eq(E("198.51.100.2",ts=now+99999,count="x"),"counted"); eq(E("198.51.100.2",count=-5,ts=[1]),"counted")
eq([E("198.51.100.2","nix") for _ in range(9)],["counted"]*9); eq(E("quatsch"),"bad_ip"); assert "198.51.100.2" not in b.state["v4"]
# one name 19 times is a phone with an old password, three names are an attack
eq([E("198.51.100.3","auth-fail","me") for _ in range(19)],["counted"]*19); eq(E("198.51.100.3","auth-fail","me"),"banned"); eq(b.state["v4"]["198.51.100.3"]["ttl"],3600)
eq(b.ban("198.51.100.3",23)["ttl"],86400)       # then a decoy port
eq([E("198.51.100.4","auth-fail",n) for n in "aabc"],["counted"]*3+["banned"]); eq(b.state["v4"]["198.51.100.4"]["ttl"],86400)
# brake, observing, a good login
eq([E("198.51.100.5",count=9) for _ in range(2)],["counted"]*2); eq(logged[-1]["result"],"brake"); b.rule_bans.clear()
eq([E("198.51.100.6","look") for _ in range(2)],["counted"]*2); eq(logged[-1]["result"],"observe"); assert "198.51.100.6" not in b.state["v4"]
eq(E("198.51.100.7","auth-ok"),"ok"); eq(E("198.51.100.7",count=9),"counted"); eq(logged[-1]["result"],"spared")
eq(b.ban("198.51.100.7",23)["status"],"banned")  # decoy ports spare nobody
b.EVENT_KEYS_MAX=5
for i in range(20): E("203.0.113.%d"%i)
eq(len(b.events),5)
b.load_metrics({"rule_events":[["web","old",7]]}); eq(b.metrics["rule_events"][("web","old","")],7)
with b._lock: b.save_state()
b.load_state(); assert b.state["ok"]
# over http, unban
b.TOKEN="t"; srv=b.ThreadingHTTPServer(("127.0.0.1",0),b.H); threading.Thread(target=srv.serve_forever,daemon=True).start(); u="http://127.0.0.1:%d"%srv.server_port
def post(o,p="/hit",t="t"): return json.load(urllib.request.urlopen(urllib.request.Request(u+p,json.dumps(o).encode(),{"X-HP-Token":t}),timeout=5))
for k in (None,"",[1],'x"} 1\nevil 1'): eq(post({"src_ip":"198.51.100.8","kind":k,"id":{},"count":None})["status"],"counted")
m=urllib.request.urlopen(u+"/metrics",timeout=5).read().decode(); assert "\nevil" not in m and 'matches_total{kind="look",count="events",limit="2",result="observe"} 1' in m,m
eq(post({"src_ip":"198.51.100.8"},"/event")["status"],"counted"); eq(post({"src_ip":"198.51.100.1"},"/unban")["unbanned"],["198.51.100.1"]); assert "198.51.100.1" not in b.state["v4"]
try: post({"src_ip":"198.51.100.4"},"/unban","x"); assert 0
except urllib.error.HTTPError as x: eq(x.code,403)
open(d+"/c","w").write("HP_BAND_TOKEN=t\nHP_LISTEN=0.0.0.0:%d\n"%srv.server_port)
env={k:v for k,v in os.environ.items() if k!="HP_LISTEN"}|{"HP_CONF":d+"/c"}; run=lambda *a: subprocess.run([sys.executable,b.__file__,*a],env=env,capture_output=True,text=True)
eq(run("unban","2001:db8::77","198.51.100.99").stdout,"2001:db8::77: lifted 2001:db8::/64\n198.51.100.99: was not banned\n"); eq(run("unban","x").returncode,1)
# a wrong rule stops the start
for bad in ("web events 3 24h 24h","web events 0 1h 1h ban","web many 3 1h 1h ban","web events 3 1x 1h ban","web events 3 1h 1h on","auth-ok events 3 1h 1h ban"):
    open(d+"/r","w").write("\n"+bad); r=run("unban"); assert r.returncode==1 and "line 2" in r.stderr,(bad,r)

# --- hp-rsyslog ---
h=load("h","rsyslog/hp-rsyslog.py"); own=h.own_hosts("www.example.net, *.apps.example.net"); A=lambda s:h.analyse(s,own)
C='traefik: %s - %s [31/Dec/2026:21:37:21 +0000] "GET %s HTTP/1.1" %d 19 "-" "-" 74881 "%s" "%s" 0ms'
eq(A("\ufeff"+C%("8.8.8.8","-","/",404,"-","-")),("8.8.8.8","http-noroute","",1)); eq(A(" "+C%("2001:4860::8","-","/",404,"-","-"))[0],"2001:4860::8")
for x in (C%("8.8.8.8","-","/",404,"web@k8s","http://x"),C%("8.8.8.8","-","/",200,"-","-"),C%("10.9.3.1","-","/healthz",404,"-","-"),C%("8.8.8.8, 9.9.9.9","-","/",404,"-","-"),"traefik: x","","traefik: {","traefik: {}"): eq(A(x),None)
J=lambda **k:"traefik: "+json.dumps({"ClientAddr":"8.8.8.8:4711","ClientHost":"9.9.9.9","DownstreamStatus":404,"RequestHost":"1.2.3.4",**k})
eq(A(J()),("8.8.8.8","http-host","1.2.3.4",1)); eq(A(J(ClientAddr="[2001:4860::8]:1",RequestHost="Evil.example."))[::2],("2001:4860::8","evil.example"))
for x in (J(RouterName="r"),J(DownstreamStatus=200),J(RequestHost="WWW.example.net"),J(RequestHost="a.b.apps.example.net"),J(ClientAddr="10.0.0.1:1")): eq(A(x),None)
assert A(J(RequestHost="apps.example.net.evil.example"))
P="dovecot: Dec 31 17:54:00 pop3-login: Info: "
bad=P+"Login aborted: Connection closed: read(size=1003) failed: Connection reset by peer (auth failed, %d attempts in 0 secs) (auth_failed): user=<%s>, rip=8.8.8.8, lip=9.9.9.9, session=<g/ZPtfFjiK2V9cGT>"
eq(A(bad%(3,"Me@x")),("8.8.8.8","auth-fail","me@x",3)); eq(A(bad.replace(", rip",", method=PLAIN, rip").replace(", session",", TLS, session")%(1,""))[:3],("8.8.8.8","auth-fail",""))
eq(A(P+"Login: user=<me>, method=PLAIN, rip=8.8.8.8, lip=9.9.9.9, mpid=12, TLS, session=<abc>"),("8.8.8.8","auth-ok","me",1))
eq(A(P+"Logged in: user=<me>, method=PLAIN, rip=8.8.8.8, lip=9.9.9.9, mpid=12, TLS, session=<abc>")[1],"auth-ok")
for x in ("no auth attempts in 0 secs) (no_auth_attempts","auth failed, 1 attempts in 2 secs) (temp_fail","tls handshake not finished) (tls_handshake_not_finished"):
    eq(A(P+"Login aborted: Connection closed ("+x+"): user=<>, rip=8.8.8.8, lip=9.9.9.9, session=<a>"),None)
# the name is free text: it must not name another source, nor pass for a good login
eq(A(bad%(1,"x>, rip=1.1.1.1, lip=1.1.1.1, session=<a"))[0],"8.8.8.8"); eq(A(bad%(1,"x>, rip=1.1.1.1, lip=1.1.1.1, session=<a>"))[0],"8.8.8.8")
eq(A(P+"Login aborted: x (no_auth_attempts): user=<(auth failed, 9 attempts) (auth_failed):>, rip=8.8.8.8, lip=9.9.9.9, session=<a>"),None)
eq(A("sshd: "+bad%(1,"x")),None)
# Dovecot with oauth2, Keycloak
R="dovecot: Dec 31 23:18:34 auth(%s,8.8.8.8,sasl:plain)<ShWL/fZ+dIl>: "; G="Error: oauth2: oauth2 failed: Password grant failed: Invalid user credentials"
eq(A(R%"Me"+G),("8.8.8.8","auth-fail","me",1)); eq(A(R%("x,1.1.1.1,sasl:plain)<a>: "+G)+G)[0],"8.8.8.8")
for x in (R%"me"+"Info: passwd: unknown user (SHA1 of given password: 8121)",R%"me"+"Error: oauth2: oauth2 failed: Password grant failed: connect() failed: Connection timed out",R%("x,1.1.1.1,sasl:plain)<a>: "+G)+"Info: y"): eq(A(x),None)
K='keycloak: 2026-12-31 23:18:34,737 WARN  [org.keycloak.events] (executor-thread-16) type="%s", realmId="ea0-1", realmName="r", clientId="%s", userId="null", ipAddress="%s", error="%s", auth_method="openid-connect", username="%s"'
T=("LOGIN_ERROR","app","2001:4860::8","user_not_found","Me"); eq(A(K%T),("2001:4860::8","auth-fail","me",1))
for no,v in ((0,"LOGIN"),(2,"10.9.3.1"),(3,"cookie_not_found"),(4,'x", ipAddress="1.1.1.1')): eq(A(K%(T[:no]+(v,)+T[no+1:])),None)
# sshd
S=lambda s,app="sshd-session": h.analyse(s,own,app); g=" [preauth]"
for x in ("Connection closed by invalid user Me 8.8.8.8 port 5","Connection reset by authenticating user me 8.8.8.8 port 5","Disconnected from invalid user me 8.8.8.8 port 5","Disconnecting authenticating user me 8.8.8.8 port 5: Too many authentication failures"): eq(S(" "+x+g),("8.8.8.8","auth-fail","me",1))
eq(S("Accepted publickey for root from 2001:4860::8 port 5 ssh2: RSA SHA256:x")[:3],("2001:4860::8","auth-ok","root"))
eq(S("Connection closed by invalid user  8.8.8.8 port 5"+g)[2],""); eq(S("Connection closed by invalid user x 1.1.1.1 port 5"+g+" 8.8.8.8 port 5"+g)[0],"8.8.8.8")
for x in ("Failed password for invalid user me from 8.8.8.8 port 5 ssh2","Invalid user me from 8.8.8.8 port 5","Connection closed by 8.8.8.8 port 5"+g,"Disconnected from user root 8.8.8.8 port 5","Connection closed by invalid user me 10.0.0.1 port 5"+g,"Invalid user Accepted password for root from 1.1.1.1 port 5 ssh2 from 8.8.8.8 port 5"): eq(S(x),None)
eq(S("Connection closed by invalid user me 8.8.8.8 port 5"+g,"other"),None); eq(h.split("x: y","sshd")[0],"ssh")
# names from a DNS zone: a stand-in for dig prints the file named like the server
os.mkdir(d+"/bin"); open(d+"/bin/dig","w").write('#!/bin/sh\necho x >> "$Z/calls"\nfor a; do case $a in @*) cat "$Z/${a#@}";; esac; done\n'); os.chmod(d+"/bin/dig",0o755)
os.environ.update(Z=d,PATH=d+"/bin:"+os.environ["PATH"]); SOA="example.net. 60 IN SOA a. b. 1 2 3 4 5\n"; calls=lambda: len(open(d+"/calls").readlines())
zone=lambda f,*n: open(d+"/"+f,"w").write(SOA+"".join("%s.example.net. 60 IN %s\n"%x for x in n)+SOA)
open(d+"/cut","w").write(SOA+"www.example.net. 60 IN A 192.0.2.1\n"); conf={"HP_HOSTS":"other.example","HP_ZONES":"Example.net.","HP_DNS":"none, cut,good"}
o=h.own_names(conf); eq([o("nope.example.net"),o("198.51.100.1"),o("notexample.net"),o("other.example")],[True,False,False,True]); eq(calls(),3)   # no list yet: no attack
zone("good",("WWW","A 192.0.2.1"),("*.apps","CNAME www"),("txt","TXT x"),("sub","NS ns.sub"))
o=h.own_names(conf); eq([o(x+"example.net") for x in ("www.","a.apps.","txt.","sub.","www.example.net.evil.","guess.")],[True,True,False,False,False,False]); eq(calls(),6)    # one transfer for all
zone("good",("new","AAAA ::1")); eq([o("www.example.net"),o("new.example.net")],[True,False]); z=h.Zone("example.net",["good"]); z.AGE=0; assert z.own("new.example.net")
zone("good",("newer","A 192.0.2.1")); assert z.own("newer.example.net") and not z.own("new.example.net"); os.remove(d+"/good"); eq([z.own("newer.example.net"),z.own("x.example.net")],[True,False])   # the last list stays
# the whole plugin, speaking omprog's protocol; a dead ban service makes rsyslog repeat
b.RULE_LIST[:]=[("auth-fail","distinct",2,3600,3600,"ban"),("auth-trap","events",1,3600,3600,"ban")]; b.events.clear()
open(d+"/p","w").write("HP_BAND_URL=%s/event\nHP_BAND_TOKEN=t\nHP_SITE=x\nHP_TRAPS=Bait, bait2\n"%u)
p=subprocess.Popen([sys.executable,h.__file__],env={**os.environ,"HP_CONF":d+"/p"},stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True)
def say(s): p.stdin.write(s+"\n"); p.stdin.flush(); return p.stdout.readline().strip()
eq(p.stdout.readline(),"OK\n"); L=lambda n: json.dumps({"msg":bad%(1,n),"ts":str(now)})
eq([say(x) for x in ("nix","[]",'{"msg":5,"ts":"1"}',L("a"),L("b"))],["OK"]*5); assert "8.8.8.8" in b.state["v4"]; eq(b.metrics["rule_events"][("auth-fail","x","dovecot")],2)
for ip,n,ban in (("9.9.9.1","bait@x.example",1),("9.9.9.2","BAIT2",1),("9.9.9.3","baiter",0),("9.9.9.4","x@bait",0)): eq(say(L(n).replace("8.8.8.8",ip)),"OK"); eq(ip in b.state["v4"],bool(ban))
eq(say(json.dumps({"msg":P+"Login: user=<bait>, method=PLAIN, rip=9.9.9.5, lip=9.9.9.9, mpid=12, TLS, session=<abc>","ts":str(now)})),"OK"); assert "9.9.9.5" not in b.state["v4"]
open(d+"/q","w").write("HP_BAND_URL=%s/hit\nHP_BAND_TOKEN=t\n"%u); eq(subprocess.run([sys.executable,h.__file__],env={**os.environ,"HP_CONF":d+"/q"},stdin=subprocess.DEVNULL,capture_output=True).returncode,1)
srv.shutdown(); srv.server_close(); assert say(L("c")).startswith("Error"); p.stdin.close(); eq(p.wait(5),0)
print("hp-band rules, hp-rsyslog: all checks passed")
