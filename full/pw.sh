pw-dump | python3 -c '
import json,sys
o=json.load(sys.stdin); c={x["id"]:x["info"]["props"] for x in o if x["type"].endswith(":Client") and x.get("info")}
for x in o:
    i=x.get("info") or {}; p=i.get("props") or {}
    if x["type"].endswith(":Node") and ("ideo" in p.get("media.class","") or "ideo" in p.get("media.type","")):
        q=c.get(int(p.get("client.id",-1)),{}); print("node",x["id"],i.get("state"),{k:p.get(k) for k in p if k.split(".")[0] in("media","node","stream","application","device")}); print("   client",{k:q.get(k) for k in ("pipewire.sec.pid","application.name","application.process.binary","application.process.id","pipewire.access","pipewire.access.portal.app_id")})
    if x["type"].endswith(":Link"): print("link",i.get("output-node-id"),"->",i.get("input-node-id"),i.get("state"))'
for p in $(pw-dump | jq -r '.[]|select(.type|endswith(":Client"))|.info.props["pipewire.sec.pid"]//empty' | sort -u); do echo "  pid $p $(readlink /proc/$p/exe) $(tr '\0' ' ' < /proc/$p/cmdline | cut -c1-120)"; done
