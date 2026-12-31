#!/usr/bin/env python3
"""Checks of hp-band's ban logic: IPv6 widening, own networks, allowlist."""
import importlib.util,os,sys,tempfile,ipaddress
d=tempfile.mkdtemp(); os.environ.update(HP_STATE=d+"/s",HP_ALLOWLIST=d+"/a",HP_EDGES=d+"/e",HP_PUSH="0"); open(d+"/a","w").write("2001:db8:a:100::/64\n10.0.0.0/8\n")
sys.dont_write_bytecode=True
sp=importlib.util.spec_from_file_location("b",os.path.join(os.path.dirname(os.path.abspath(__file__)),"..","band","hp-band.py")); b=importlib.util.module_from_spec(sp); sp.loader.exec_module(b)
def eq(a,c): assert a==c,(a,c)
K=lambda ip:b.ban(ip).get("key"); v6=lambda:sorted(b.state["v6"])
eq(K("2001:db8:1:2::3"),"2001:db8:1:2::/64"); eq(K("2001:db8:1:2::4"),"2001:db8:1:2::/64"); eq(b.state["v6"]["2001:db8:1:2::/64"]["hits"],2)
eq(K("2001:db8:1:3::3"),"2001:db8:1::/56"); eq(v6(),["2001:db8:1::/56"])
eq(K("2001:db8:1:4::3"),"2001:db8:1::/56")
eq(K("2001:db8:1:100::3"),"2001:db8:1:100::/64"); eq(len(v6()),2)
eq(K("2001:db8:1:200::3"),"2001:db8:1::/48"); eq(v6(),["2001:db8:1::/48"]); eq(b.state["v6"]["2001:db8:1::/48"]["hits"],6)
# own networks: static /64 blocks /56 and /48, and its neighbours stay /64
b.state["v6"].clear()
for i in (0x101,0x102,0x103): eq(K("2001:db8:a:%x::1"%i),"2001:db8:a:%x::/64"%i)
eq(K("2001:db8:a:200::1"),"2001:db8:a:200::/64"); eq(K("2001:db8:a:201::1"),"2001:db8:a:200::/56"); K("2001:db8:a:300::1")
eq(len(v6()),5); eq(b.ban("2001:db8:a:100::9")["status"],"allowlisted")
# reported own nets
b.state["v6"].clear(); b.ban("198.51.100.7"); K("2001:db8:5:1::1"); K("2001:db8:5:2::1")
x=b.set_local("kal","10.0.0.1",["198.51.100.7/32","2001:db8:5:20::1/60","2001:db8:6:1::7/128","0.0.0.0/0","::/0","x",5,None]); eq((x["accepted"],x["rejected"]),(3,5))
eq(v6(),[]); assert "198.51.100.7" not in b.state["v4"]
K("2001:db8:5:1::1"); eq(K("2001:db8:5:2::1"),"2001:db8:5:2::/64")
eq(b.ban("2001:db8:5:2f::1")["status"],"allowlisted"); eq(K("2001:db8:6:1::8"),"2001:db8:6:1::8/128")
# own net gone: /128 merges into the /64
b.set_local("kal","10.0.0.1",[]); eq(K("2001:db8:6:1::9"),"2001:db8:6:1::/64"); assert "2001:db8:6:1::8/128" not in v6()
# old state with a /48 keeps working
b.state["v6"]={"2001:db8:9::/48":{"expiry":9999999999,"ttl":86400,"hits":1,"first":1}}; eq(K("2001:db8:9:7::1"),"2001:db8:9::/48")
nets=[ipaddress.ip_network(k) for k in v6()]; assert not any(x.overlaps(y) for i,x in enumerate(nets) for y in nets[:i])
assert "/48 timeout" in b.render_nft(); eq(b.ban("quatsch")["status"],"bad_ip")
# free text in an address must not reach the list or a push command
b.PUSH=True; b.EDGE_LIST=[("t","echo {ip} >"+d+"/pushed")]
b.set_local("kal","10.0.0.1",["2001:db8:5:1::7/128","2001:db8:5:3::1%x/128"]); eq(len(b.LOCAL),1)
for x in ("2001:db8:5:1::9%$(touch "+d+"/pwned)","fe80::1%eth0",5,["1.2.3.4"],{},None): eq(b.ban(x)["status"],"bad_ip")
assert not os.path.exists(d+"/pwned") and not os.path.exists(d+"/pushed")
eq(b.ban("2001:db8:5:1::9")["key"],"2001:db8:5:1::9/128"); eq(open(d+"/pushed").read(),"2001:db8:5:1::9/128\n"); b.PUSH=False
# a scan does not lengthen its ban, coming back later does
for i in range(9): eq(b.ban("198.51.100.50")["ttl"],b.TTL)
r=b.state["v4"]["198.51.100.50"]; r["grown"]-=3600
eq(b.ban("198.51.100.50")["ttl"],2*b.TTL); eq(b.ban("198.51.100.50")["ttl"],2*b.TTL)
del r["grown"]; r["first"]-=9999; r["ttl"]=b.TTL_MAX; eq(b.ban("198.51.100.50")["ttl"],b.TTL_MAX)
# over http: odd site and port values
import threading,urllib.request,json as j
b.TOKEN="t"; srv=b.ThreadingHTTPServer(("127.0.0.1",0),b.H); threading.Thread(target=srv.serve_forever,daemon=True).start(); u="http://127.0.0.1:%d"%srv.server_port
def post(o): return j.load(urllib.request.urlopen(urllib.request.Request(u+"/hit",j.dumps(o).encode(),{"X-HP-Token":"t"}),timeout=5))
eq(post({"src_ip":"198.51.100.60","site":'a"} 1\nevil 1',"dport":"x\"y"})["status"],"banned"); eq(post({"src_ip":"198.51.100.61","site":["l"],"dport":[1]})["status"],"banned")
m=urllib.request.urlopen(u+"/metrics",timeout=5).read().decode(); assert "\nevil" not in m and 'site="a___1_evil_1",dport="0"' in m,m
# long polling
import time,urllib.error
def get(tag="",wait="0"):
    t=time.time()
    try: r=urllib.request.urlopen(urllib.request.Request(u+"/banned.nft",headers={"X-HP-Token":"t","If-None-Match":'"%s"'%tag,"X-HP-Wait":wait}),timeout=9); c=200
    except urllib.error.HTTPError as x: r=x; c=x.code
    return c,(r.headers["ETag"] or "").strip('"'),r.read().decode(),time.time()-t
c,tag,l,_=get(); eq(c,200); assert "198.51.100.60 timeout" in l
c,t2,l,dt=get(tag); eq((c,t2,l),(304,tag,"")); assert dt<.5
c,_,_,dt=get(tag,"1"); eq(c,304); assert .9<dt<2,dt
eq(get("other-1","5")[0],200); eq(get(tag,"-5")[0],304); eq(get(tag,"x")[0],304)
def later(f,want):
    threading.Timer(.5,f).start(); g=get(tag,"3"); assert (g[0]==200)==want and (.4<g[3]<1.5 or not want),g; return g
assert "198.51.100.70 timeout" in later(lambda:b.ban("198.51.100.70"),True)[2]; tag=b.etag()
later(lambda:b.ban("198.51.100.70"),False)                     # the same source again: no new list
b.state["v4"]["198.51.100.70"]["expiry"]-=61; later(lambda:b.ban("198.51.100.70"),True); tag=b.etag()
assert "198.51.100.70" not in later(lambda:b.set_local("kal","10.0.0.1",["198.51.100.70/32"]),True)[2]; eq(b._waiting,0)
srv.shutdown()

# counters survive a restart, a broken copy of them does not cost the bans
with b._lock: b.save_state()
before,bans=b.render_metrics(),dict(b.state["v4"]); assert 'dport="0"' in before and bans
def reload():
    for k,v in b.metrics.items():
        if isinstance(v,int): b.metrics[k]=0
        else: v.clear()
    b.load_state()
reload(); eq(b.render_metrics(),before); eq(b.state["v4"],bans); assert "metrics" not in b.state
for bad in ([],{"bans":5},{"hits":[["v4","x",None]]}):
    s=j.load(open(b.STATE)); s["metrics"]=bad; j.dump(s,open(b.STATE,"w")); reload(); eq(b.state["v4"],bans)
s.pop("metrics"); j.dump(s,open(b.STATE,"w")); reload(); eq(b.state["v4"],bans)
# the same with a real process: SIGTERM saves a hit that banned nobody
import subprocess,socket
with socket.socket() as q: q.bind(("127.0.0.1",0)); port=q.getsockname()[1]
u="http://127.0.0.1:%d"%port
def run(f):
    p=subprocess.Popen([sys.executable,b.__file__],env={**os.environ,"HP_BAND_TOKEN":"t","HP_LISTEN":"127.0.0.1:%d"%port,"HP_STATE":d+"/s2"},stdout=subprocess.DEVNULL)
    try:
        for _ in range(100):
            try: urllib.request.urlopen(u+"/healthz",timeout=5); break
            except OSError: time.sleep(.05)
        f()
    finally: p.terminate()
    eq(p.wait(5),0)
run(lambda: eq(post({"src_ip":"10.1.1.1","site":"s","dport":23})["status"],"allowlisted"))
def check():
    m=urllib.request.urlopen(u+"/metrics",timeout=5).read().decode()
    assert 'hp_band_allow_skips_total{ver="v4",site="s"} 1' in m and 'hits_total{ver="v4",site="s",dport="23"} 1' in m,m
run(check)
print("hp-band: all checks passed")
