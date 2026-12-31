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
print("hp-band: all checks passed")
