#!/usr/bin/env python3
"""Warrant - personal agent for Fly.io Hack-mas 2026. Stdlib only.
Runs locally and on a Fly Sprite. GitHub Sprites connector is discovered with
`sprite-env connectors find github`; calls go to gateway_base_url with no
Authorization header, so the key never enters the Sprite. Outside a Sprite
the connector is labelled unavailable-local. Mutations need owner token
(or explicit local-demo mode). Nothing external is sent/submitted/paid."""
import hashlib, hmac, html, http.client, ipaddress, json, math, os, re, socket, ssl, subprocess, threading, time, urllib.error, urllib.request
from datetime import datetime, timezone, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

ROOT = Path(__file__).parent
DATA = Path(os.environ.get("PROOFELF_DATA", ROOT / "data" / "state.json"))
PORT = int(os.environ.get("PORT", "8080"))
OWNER_TOKEN = os.environ.get("PROOFELF_OWNER_TOKEN", "")
LOCAL_DEMO = os.environ.get("PROOFELF_LOCAL_DEMO") == "1"
LOCK = threading.RLock()
FAILED = {}  # per-IP lockout; one attacker cannot lock out owner globally

SEED = {"commitments": [
  {"id":"hackmas","title":"Fly.io Hack-mas submission","deadline":"2027-01-01T14:00:00+07:00","prize":2500,"effort_h":6,"cost":0,"evidence":"https://fly.io/hackmas/","status":"approved"},
  {"id":"nebius","title":"Nebius AI Builder Hackathon","deadline":"2027-03-12T02:00:00+07:00","prize":20000,"effort_h":40,"cost":0,"evidence":"https://nebiusaibuilderhackathon.devpost.com/","status":"open"},
  {"id":"trap","title":"$100k memecoin launchpad (deposit required)","deadline":"2027-01-05T00:00:00+07:00","prize":100000,"effort_h":2,"cost":50,"evidence":"","status":"open"}],
 "weights":{"urgency":1.0,"prize":1.0,"efficiency":1.0},"audit":[],"approvals":[]}

def _valid_state(s):
    if not (isinstance(s,dict) and isinstance(s.get("commitments"),list) and isinstance(s.get("weights"),dict) and isinstance(s.get("audit"),list)): return False
    if not isinstance(s.get("approvals",[]),list) or not isinstance(s.get("github_sync",{}),dict): return False
    if len(s.get("approvals",[]))>1000 or len(s["audit"])>5000: return False
    if not all(isinstance(a,dict) and isinstance(a.get("id"),str) and a.get("decision") in ("approve","skip","reopen","done") and isinstance(a.get("ts"),str) for a in s.get("approvals",[])): return False
    if not all(k in s["weights"] and isinstance(s["weights"][k],(int,float)) and not isinstance(s["weights"][k],bool) and math.isfinite(s["weights"][k]) and 0.1<=s["weights"][k]<=2 for k in ("urgency","prize","efficiency")): return False
    if len({c.get("id") for c in s["commitments"] if isinstance(c,dict)})!=len(s["commitments"]): return False
    for c in s["commitments"]:
        if not isinstance(c,dict) or not all(k in c for k in ("id","title","deadline","prize","effort_h","cost","evidence","status")): return False
        if not all(isinstance(c[k],str) for k in ("id","title","deadline","evidence","status")) or c["status"] not in ("open","approved","skipped","done"): return False
        if len(c["title"])>200 or len(c["evidence"])>500 or len(c["id"])>80: return False
        if "source" in c and not isinstance(c["source"],dict): return False
        if "evidence_verified" in c and c["evidence_verified"] is not None and not isinstance(c["evidence_verified"],dict): return False
        try:
            if datetime.fromisoformat(c["deadline"]).tzinfo is None: return False
            if not all(isinstance(c[k],(int,float)) and not isinstance(c[k],bool) and math.isfinite(float(c[k])) for k in ("prize","effort_h","cost")): return False
            if not (0<=float(c["prize"])<=10_000_000 and 0.25<=float(c["effort_h"])<=1000 and 0<=float(c["cost"])<=1_000_000): return False
        except Exception: return False
    if len(s["commitments"])>200: return False
    return all(isinstance(a,dict) and all(isinstance(a.get(k),str) and len(a[k])<=300 for k in ("ts","event","hash")) for a in s["audit"])

def load():
    with LOCK:
        if DATA.exists():
            try:
                s = json.loads(DATA.read_text())
                if _valid_state(s):
                    s.setdefault("approvals",[]); s.setdefault("github_sync",{})
                    for c in s["commitments"]:
                        if c["id"]=="hackmas" and c["deadline"]>"2027-01-01T14:00:00+07:00": c["deadline"]="2027-01-01T14:00:00+07:00"
                    return s
            except Exception:
                pass
            # Quarantine, never overwrite an earlier quarantine: corrupt state
            # may hold the only copy of private commitments.
            stamp=datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S")
            dest=DATA.with_name(DATA.stem+f".corrupt-{stamp}.json"); n=2
            while dest.exists(): dest=DATA.with_name(DATA.stem+f".corrupt-{stamp}-{n}.json"); n+=1
            DATA.replace(dest)
        s = json.loads(json.dumps(SEED)); _save(s); return s

def _save(s):
    DATA.parent.mkdir(parents=True, exist_ok=True)
    tmp = DATA.with_name(DATA.name+f".tmp-{os.getpid()}-{threading.get_ident()}")
    fd=os.open(tmp,os.O_WRONLY|os.O_CREAT|os.O_TRUNC,0o600)
    try:
        with os.fdopen(fd,"w") as f:
            f.write(json.dumps(s, indent=1)); f.flush(); os.fsync(f.fileno())
        os.replace(tmp,DATA)
        try: os.chmod(DATA,0o600)
        except OSError: pass
        dfd=os.open(DATA.parent,os.O_RDONLY)
        try: os.fsync(dfd)
        finally: os.close(dfd)
    finally:
        try: tmp.unlink()
        except OSError: pass
def save(s):
    with LOCK: _save(s)

def audit(s, event):
    prev = s["audit"][-1]["hash"] if s["audit"] else "0"*64
    ts = datetime.now(timezone.utc).isoformat()
    h = hashlib.sha256(f"{prev}|{ts}|{event}".encode()).hexdigest()
    s["audit"].append({"ts":ts,"event":event,"hash":h}); return h

def verify_audit(s):
    prev = "0"*64
    for a in s.get("audit", []):
        if not isinstance(a,dict) or not all(k in a for k in ("ts","event","hash")): return False
        if hashlib.sha256(f"{prev}|{a['ts']}|{a['event']}".encode()).hexdigest() != a["hash"]: return False
        prev = a["hash"]
    return True

def _evidence_form_valid(url):
    try:
        eu=urlparse(str(url or "")); port=eu.port
    except ValueError:
        return False
    return bool(eu.scheme=="https" and eu.hostname and "." in eu.hostname and not eu.username and not eu.password and not port and not eu.hostname.endswith((".example",".invalid",".local",".internal",".home",".corp")) and eu.hostname not in ("example.com","example.org","example.net","localhost") and not re.fullmatch(r"[0-9.]+",eu.hostname) and ":" not in eu.hostname)

def _evidence_verified(c):
    if not isinstance(c,dict): return False
    v=c.get("evidence_verified")
    if not (isinstance(v,dict) and v.get("url")==c.get("evidence") and v.get("status")==200 and re.fullmatch(r"[0-9a-f]{64}",str(v.get("sha256",""))) and isinstance(v.get("bytes"),int) and not isinstance(v.get("bytes"),bool) and 0<v["bytes"]<=65536 and isinstance(v.get("truncated"),bool)):
        return False
    if not all(isinstance(v.get(k,""),str) and len(v.get(k,""))<=300 for k in ("title","content_type","meta","heading")): return False
    if "keywords" in v and not (isinstance(v["keywords"],list) and len(v["keywords"])<=40 and all(isinstance(k,str) and len(k)<=40 for k in v["keywords"])): return False
    try:
        age=(datetime.now(timezone.utc)-datetime.fromisoformat(str(v.get("checked_at","")))).total_seconds()
    except Exception:
        return False
    return 0<=age<=7*86400

def evidence_relevance(c):
    """Receipt title vs commitment keywords. Existence != relevance: a live
    unrelated page must not look like proof. Returns matched/total keywords."""
    v=c.get("evidence_verified") if isinstance(c,dict) else None
    if not _evidence_verified(c): return None
    stop={"the","and","for","with","submission","hackathon","required","deposit","github","issue"}
    kw=list(dict.fromkeys(w for w in re.findall(r"[a-z0-9]{3,}",str(c.get("title","")).lower()) if w not in stop))
    title=str(v.get("title","")).lower()
    # Head fields (title/meta/h1) are strong signal; body keyword hits stored
    # at verify time are weaker and need breadth, so keyword stuffing one
    # repeated word cannot buy relevance.
    head=" ".join(str(v.get(k,"")).lower() for k in ("title","meta","heading"))
    body_kw={str(k).lower() for k in v.get("keywords",[])} if isinstance(v.get("keywords"),list) else set()
    if not kw: return {"matched":0,"total":0,"relevant":False}
    hits=[w for w in kw if re.search(r"\b"+re.escape(w)+r"\b",head)]
    body_hits=[w for w in kw if w in body_kw and w not in hits]
    host=(urlparse(str(c.get("evidence",""))).hostname or "").lower()
    domain_hit=any(tok and tok not in kw and re.search(r"\b"+re.escape(tok)+r"\b",head) for tok in re.split(r"[^a-z0-9]+",host) if len(tok)>=3 and tok not in ("www","com","org","net","dev","io"))
    # Generic shared words are not relevance ("Cooking Fly Hack recipes").
    compounds=re.findall(r"[a-z0-9]+-[a-z0-9]+",str(c.get("title","")).lower())
    compound_hit=any(cp in head for cp in compounds)
    strong=any(len(w)>=6 for w in hits)
    relevant=compound_hit or (len(hits)>=2 and (strong or domain_hit)) or (len(hits)==1 and len(kw)==1 and domain_hit) \
        or (len(hits)>=1 and len(body_hits)>=2) or len(body_hits)>=3
    return {"matched":len(hits)+len(body_hits),"head_matched":len(hits),"body_matched":len(body_hits),
            "total":len(kw),"relevant":relevant,"domain_hit":domain_hit,"keywords":hits+body_hits}

def _evidence_points(c_or_url):
    """Form alone earns 8/20. Full 20 only after owner-triggered content fetch
    stored a 200 + SHA-256 receipt for this exact URL. A plausible fake URL
    therefore cannot buy full evidence points."""
    url=c_or_url.get("evidence","") if isinstance(c_or_url,dict) else c_or_url
    if not _evidence_form_valid(url): return 0
    return (20 if (evidence_relevance(c_or_url) or {}).get("relevant") else 12) if _evidence_verified(c_or_url) else 8

def _public_ips(host):
    infos=socket.getaddrinfo(host,443,type=socket.SOCK_STREAM)
    ips=list(dict.fromkeys(i[4][0] for i in infos))
    if not ips or not all(ipaddress.ip_address(ip).is_global for ip in ips):
        raise ValueError("evidence host does not resolve to a public address")
    return ips

def _public_dns(host):
    try: return bool(_public_ips(host))
    except Exception: return False

def _fetch_evidence(url):
    """Pinned-IP fetch: resolve once, require every answer global, then
    connect to that exact IP with SNI + certificate check for the hostname.
    No second resolution, so DNS rebinding between check and connect has
    no window. No redirects; 64KiB cap."""
    u=urlparse(url); host=u.hostname
    ip=_public_ips(host)[0]
    ctx=ssl.create_default_context()
    raw=socket.create_connection((ip,443),timeout=10)
    try:
        tls=ctx.wrap_socket(raw,server_hostname=host)
        conn=http.client.HTTPSConnection(host,443,timeout=10,context=ctx)
        conn.sock=tls
        path=u.path or "/"
        if u.query: path+="?"+u.query
        conn.request("GET",path,headers={"host":host,"accept":"text/html,application/json,text/plain",
                                         "user-agent":"Warrant-evidence-check/1.0","connection":"close"})
        r=conn.getresponse(); body=r.read(65536)
        return r.status, body, r.getheader("content-type","").split(";")[0].strip()
    finally:
        try: raw.close()
        except OSError: pass

def verify_evidence(s,cid,fetcher=None):
    """Owner-triggered only (HTTP gate). No redirects, pinned public IP,
    64KiB cap, receipt = status+title/meta/h1/body-keywords+SHA-256.
    Content receipt proves the page existed with that hash, not that its
    claims are true — stated in the packet."""
    for c in s["commitments"]:
        if c["id"]!=cid: continue
        url=str(c.get("evidence",""))
        if not _evidence_form_valid(url): return {"ok":False,"error":"no valid public https evidence URL"}
        try: status,body,ctype=(fetcher or _fetch_evidence)(url)
        except Exception as e: return {"ok":False,"error":"evidence fetch failed","detail":type(e).__name__}
        if status!=200: return {"ok":False,"error":f"evidence returned HTTP {status}"}
        if not isinstance(body,(bytes,bytearray)) or not body: return {"ok":False,"error":"evidence body empty"}
        text=body[:65536].decode(errors="replace")
        clean=lambda x: html.unescape(re.sub(r"\s+"," ",re.sub(r"<[^>]+>"," ",x)).strip())[:200]
        m=re.search(r"<title[^>]*>(.*?)</title>",text,re.I|re.S)
        title=clean(m.group(1))[:160] if m else ""
        mm=re.search(r"<meta[^>]+(?:name|property)=['\"](?:description|og:description|og:title)['\"][^>]*content=['\"]([^'\"]*)['\"]",text,re.I) \
           or re.search(r"<meta[^>]+content=['\"]([^'\"]*)['\"][^>]*(?:name|property)=['\"](?:description|og:description|og:title)['\"]",text,re.I)
        meta=clean(mm.group(1)) if mm else ""
        mh=re.search(r"<h1[^>]*>(.*?)</h1>",text,re.I|re.S)
        heading=clean(mh.group(1)) if mh else ""
        visible=re.sub(r"<(script|style)[^>]*>.*?</\1>"," ",text,flags=re.I|re.S)
        visible=html.unescape(re.sub(r"<[^>]+>"," ",visible)).lower()
        stop={"the","and","for","with","submission","hackathon","required","deposit","github","issue"}
        kw=[w for w in dict.fromkeys(re.findall(r"[a-z0-9]{3,}",str(c.get("title","")).lower())) if w not in stop]
        keywords=[w for w in kw if re.search(r"\b"+re.escape(w)+r"\b",visible)][:40]
        c["evidence_verified"]={"url":url,"status":200,"sha256":hashlib.sha256(bytes(body)).hexdigest(),
          "bytes":len(body),"truncated":len(body)>=65536,"content_type":str(ctype)[:60],"title":title,
          "meta":meta,"heading":heading,"keywords":keywords,
          "checked_at":datetime.now(timezone.utc).isoformat()}
        audit(s,f"evidence verified {cid}")
        return {"ok":True,"id":cid,"title":title,"sha256":c["evidence_verified"]["sha256"],"bytes":len(body),"truncated":len(body)>=65536}
    return {"ok":False,"error":"unknown id"}

def score(c, w, now=None):
    now = now or datetime.now(timezone.utc)
    if float(c.get("cost",0)) > 0: return 5, "SKIP: deposit/paid entry (hard rule)"
    dl = datetime.fromisoformat(c["deadline"]); days = (dl-now).total_seconds()/86400
    if days < 0: return 0, "SKIP: deadline passed"
    urg = 30 if days <= 7 else 24 if days <= 14 else 14 if days <= 60 else 6
    prize = float(c.get("prize",0)); effort = max(float(c.get("effort_h",1)), 0.25)
    prz = 30 if prize>=10000 else 24 if prize>=1000 else 16 if prize>=100 else 6 if prize>0 else 0
    eff = min(20, prize/effort/50) if prize>0 else (10 if effort<=2 else 5 if effort<=8 else 2) if prize>0 else (10 if effort<=2 else 5 if effort<=8 else 2)
    ev = _evidence_points(c)
    wsum=max(w["urgency"]+w["prize"]+w["efficiency"],0.01)
    total = min(100, round((urg*w["urgency"] + prz*w["prize"] + eff*w["efficiency"])/wsum*3 + ev))
    raw=total
    if not _evidence_verified(c) or not (evidence_relevance(c) or {}).get("relevant"): total=min(total,64)  # unverified/irrelevant cannot reach DO
    verdict = "DO" if total>=65 else "CHECK" if total>=40 else "SKIP"
    cap=f" = {raw}, capped at 64 until evidence content is verified" if raw>total else ""
    return total, f"{verdict}: urgency {urg} + prize {prz} + efficiency {eff:.1f} + evidence-link {ev}{cap} (deadline in {days:.1f}d)"

def plan(s, now=None):
    now = now or datetime.now(timezone.utc)
    ranked = sorted(((score(c,s["weights"],now),c) for c in s["commitments"] if c["status"] in ("open","approved")), key=lambda x:-x[0][0])
    local=now.astimezone(timezone(timedelta(hours=7)))
    blocks, t = [], (9*60 if (local.hour,local.minute)>=(16,30) else max(9*60, local.hour*60+((local.minute//15)+1)*15))
    eligible=[]
    for (sc,why),c in ranked:
        if c["status"]!="approved" or float(c.get("cost",0))>0 or sc < 40 or not _evidence_points(c): continue
        days=(datetime.fromisoformat(c["deadline"])-now).total_seconds()/86400
        if days < 0: continue
        eligible.append((days,sc,why,c))
    urgent=any(days<=7 for days,_,_,_ in eligible)
    # Deadline order, not prize order. Far-future work gets no minutes today
    # while urgent work exists; it returns when nothing urgent competes.
    for days,sc,why,c in sorted(eligible,key=lambda x:(x[0],-x[1])):
        if t >= 17*60: continue
        if urgent and days > 21: continue
        effort=float(c["effort_h"])
        if days <= 2: dur=min(180,max(120,int(effort*30)))
        elif days <= 7: dur=min(120,max(90,int(effort*20)))
        elif days <= 21: dur=60
        else: dur=45
        dur=min(dur,17*60-t)
        if dur < 15: continue
        blocks.append({"id":c["id"],"start":f"{t//60:02d}:{t%60:02d}","mins":dur,"title":c["title"],"score":sc,"why":why,"evidence":c["evidence"],"deadline":c["deadline"]})
        t += dur + 15
    return ranked, blocks

def _features(c, w, now=None):
    sc,_=score(c,w,now)
    return {"score":sc,"band":"DO" if sc>=65 else "CHECK" if sc>=40 else "SKIP",
            "prize_band":"high" if float(c.get("prize",0))>=1000 else "some" if float(c.get("prize",0))>0 else "none",
            "effort_band":"heavy" if float(c.get("effort_h",1))>8 else "light",
            "evidence_pts":_evidence_points(c)}

def recall(s, c, now=None):
    """Cold-start recall: what the owner did with similar commitments before.
    Similarity = same verdict band + same prize band, from recorded decision
    features (survives restart in state). This item's own decisions excluded."""
    f=_features(c,s["weights"],now); sim=[]
    for a in s.get("approvals",[]):
        if a.get("id")==c["id"] or a.get("decision") not in ("approve","skip","done"): continue
        af=a.get("features") or {}
        if af.get("band")==f["band"] and af.get("prize_band")==f["prize_band"]: sim.append(a)
    counts={d:sum(1 for a in sim if a["decision"]==d) for d in ("approve","skip","done")}
    last=sim[-1] if sim else None
    if not sim: text="No similar past decision recorded yet."
    else: text=(f"Similar past calls ({f['band']}, prize {f['prize_band']}): "
                f"{counts['approve']} approved, {counts['skip']} skipped, {counts['done']} done; "
                f"last was {last['decision']} on {last['id']}.")
    return {"similar":len(sim),"counts":counts,"last":({"id":last["id"],"decision":last["decision"]} if last else None),"text":text}

def apply_decision(s, cid, d):
    if d not in ("approve","skip","reopen","done"): return False
    for c in s["commitments"]:
        if c["id"] == cid:
            if d=="approve" and (float(c.get("cost",0))>0 or datetime.fromisoformat(c["deadline"])<datetime.now(timezone.utc)): return False
            target={"approve":"approved","skip":"skipped","reopen":"open","done":"done"}[d]
            if c["status"]==target: return True  # idempotent: no spam learning/audit
            # Approve only queues. Never sends/submits/pays. Auth gate is in HTTP handler.
            first=not any(a.get("id")==cid for a in s.get("approvals",[]) if a.get("decision") in ("approve","skip"))
            s.setdefault("approvals",[]).append({"id":cid,"decision":d,"ts":datetime.now(timezone.utc).isoformat(),
                                                 "features":_features(c,s["weights"])})
            if d == "skip":
                c["status"]="skipped"
                if first and float(c.get("cost",0))<=0: s["weights"]["efficiency"]=round(min(1.5,s["weights"]["efficiency"]*1.05),3)
            elif d == "reopen": c["status"]="open"
            elif d == "done":
                c["status"]="done"
                # Finishing heavy work teaches urgency matters; bounded, once per item.
                if sum(1 for a in s["approvals"] if a.get("id")==cid and a.get("decision")=="done")==1:
                    s["weights"]["urgency"]=round(min(1.5,s["weights"]["urgency"]*1.02),3)
            else:
                c["status"]="approved"
                if first:
                    key="prize" if float(c.get("prize",0))>0 else "efficiency"
                    s["weights"][key]=round(min(1.5,s["weights"][key]*1.02),3)
            audit(s, f"decision {d} {cid}"); return True
    return False

def add_commitment(s, f):
    title = re.sub(r"[\r\n]+"," ",f.get("title",[""])[0]).strip()[:120]
    deadline = f.get("deadline",[""])[0].strip()
    evidence = f.get("evidence",[""])[0].strip()[:300]
    if not title: raise ValueError("title required")
    if len(s["commitments"])>=200: raise ValueError("queue full (200) — decide or remove items first")
    dt = datetime.fromisoformat(deadline)
    if dt.tzinfo is None: raise ValueError("deadline needs timezone")
    evidence=evidence.split("#")[0]
    if evidence and not _evidence_form_valid(evidence): raise ValueError("evidence must be a public https URL (form 8/20; owner Verify for content receipt)")
    if any(c["title"].lower()==title.lower() and c.get("evidence")==evidence and c["status"]!="done" for c in s["commitments"]):
        raise ValueError("duplicate commitment (same title + evidence) already in queue")
    prize=float(f.get("prize",["0"])[0] or 0); effort=float(f.get("effort_h",["1"])[0] or 1); cost=float(f.get("cost",["0"])[0] or 0)
    if not all(math.isfinite(x) for x in (prize,effort,cost)): raise ValueError("numbers must be finite")
    prize=min(max(prize,0),10_000_000); effort=min(max(effort,0.25),1000); cost=min(max(cost,0),1_000_000)
    cid = re.sub(r"[^a-z0-9]+","-",title.lower()).strip("-")[:40] or "item"
    base, n = cid, 2
    while any(c["id"]==cid for c in s["commitments"]): cid=f"{base}-{n}"; n+=1
    c={"id":cid,"title":title,"deadline":dt.isoformat(),"prize":prize,"effort_h":effort,"cost":cost,"evidence":evidence,"status":"open"}
    s["commitments"].append(c); audit(s,f"added {cid}"); return c

def connector(name):
    try:
        if name=="github" and os.environ.get("PROOFELF_GATEWAY_URL") and gateway_base():
            base=gateway_base()
            req = urllib.request.Request(base+"/user", headers={"accept":"application/json"})
            opener=urllib.request.build_opener(type("NR",(urllib.request.HTTPRedirectHandler,),{"redirect_request":lambda *a,**k: None}))
            with opener.open(req, timeout=10) as r:
                body = json.loads(r.read(65536) or b"{}")
                login=str(body.get("login","")) if isinstance(body,dict) else ""
                if not login: return {"connector":name,"match":"connected-unproven","live":False,"status":r.status,"next_step":"Gateway answered without a GitHub login; not claimed LIVE."}
                return {"connector":name,"match":"connected","status":r.status,"live":True,"proof":login[:2]+"***"}
        out = subprocess.run(["sprite-env","connectors","find",name],capture_output=True,text=True,timeout=10)
        if out.returncode != 0: return {"connector":name,"match":"unavailable-local","live":False,"next_step":"sprite-env connectors find failed; run it inside the Sprite.","detail":"discovery failed"}
        info = json.loads(out.stdout)
        if name=="github" and gateway_base():
            base=gateway_base(); path="/user"
            req = urllib.request.Request(base+path, headers={"accept":"application/json"})
            opener=urllib.request.build_opener(type("NR",(urllib.request.HTTPRedirectHandler,),{"redirect_request":lambda *a,**k: None}))
            with opener.open(req, timeout=10) as r:
                body = json.loads(r.read(65536) or b"{}")
                login=str(body.get("login","")) if isinstance(body,dict) else ""
                if not login: return {"connector":name,"match":"connected-unproven","live":False,"status":r.status,"next_step":"Gateway answered without a GitHub login; not claimed LIVE."}
                return {"connector":name,"match":"connected","status":r.status,"live":True,"proof":login[:2]+"***"}
        if info.get("match") == "connected":
            base = str(info["connector"]["gateway_base_url"]).rstrip("/")
            u = urlparse(base)
            if u.port or u.query or u.fragment or ".." in u.path or not re.fullmatch(r"/v1/gateway/[a-z0-9_-]+/[A-Za-z0-9_-]+",u.path) or not ((u.scheme=="https" and u.hostname=="api.sprites.dev") or (u.scheme=="http" and u.hostname=="sprite.internal")):
                return {"connector":name,"match":"rejected-gateway","live":False,"next_step":"Gateway host not recognised; not called."}
            path = "/user" if name=="github" else "/2.0/users/me"
            req = urllib.request.Request(base+path, headers={"accept":"application/json"})  # no Authorization by design
            opener=urllib.request.build_opener(type("NR",(urllib.request.HTTPRedirectHandler,),{"redirect_request":lambda *a,**k: None}))
            with opener.open(req, timeout=10) as r:
                body = json.loads(r.read(65536) or b"{}")
                login=str(body.get("login","")) if isinstance(body,dict) else ""
                if not login: return {"connector":name,"match":"connected-unproven","live":False,"status":r.status,"next_step":"Gateway answered without an account login; not claimed LIVE."}
                return {"connector":name,"match":"connected","status":r.status,"live":True,"proof":(login[:2]+"***")}
        return {"connector":name,"match":str(info.get("match","unknown"))[:40],"live":False,
                "next_step":str(info.get("next_step","connect in Fly dashboard, allow this Sprite"))[:200]}
    except urllib.error.HTTPError as e:
        return {"connector":name,"match":"connected-denied","live":False,"status":e.code,"next_step":"Gateway denied the call; check connector policy/scopes for this Sprite."}
    except Exception as e:
        return {"connector":name,"match":"unavailable-local","live":False,
                "next_step":"Run on a Fly Sprite with the connector allowed for this Sprite.","detail":type(e).__name__}

_conn_cache={}
def connectors():
    names=["github"]+(["box"] if os.environ.get("PROOFELF_BOX")=="1" else [])
    out=[]
    for n in names:
        hit=_conn_cache.get(n)
        if hit and time.time()-hit[0]<300: out.append(hit[1])
        else:
            r=connector(n); _conn_cache[n]=(time.time(),r); out.append(r)
    return out

def _valid_gateway(base):
    u=urlparse(base)
    return not (u.port or u.query or u.fragment or ".." in u.path or not re.fullmatch(r"/v1/gateway/[a-z0-9_-]+/[A-Za-z0-9_-]+",u.path) or not ((u.scheme=="https" and u.hostname=="api.sprites.dev") or (u.scheme=="http" and u.hostname=="sprite.internal")))

def gateway_base():
    env=os.environ.get("PROOFELF_GATEWAY_URL","").rstrip("/")
    if env: return env if _valid_gateway(env) else None
    try: out=subprocess.run(["sprite-env","connectors","find","github"],capture_output=True,text=True,timeout=10)
    except Exception: return None
    if out.returncode != 0: return None
    try: info=json.loads(out.stdout)
    except Exception: return None
    if info.get("match")!="connected": return None
    base=str(info["connector"]["gateway_base_url"]).rstrip("/"); u=urlparse(base)
    if u.port or u.query or u.fragment or ".." in u.path or not re.fullmatch(r"/v1/gateway/[a-z0-9_-]+/[A-Za-z0-9_-]+",u.path) or not ((u.scheme=="https" and u.hostname=="api.sprites.dev") or (u.scheme=="http" and u.hostname=="sprite.internal")): return None
    return base

def _issue_fields(it, now):
    labels=[str(l.get("name",""))[:40] for l in it.get("labels",[]) if isinstance(l,dict)][:10]
    effort, prize, assumed = 2.0, 0.0, []
    for lab in labels:
        m=re.fullmatch(r"(?:effort|estimate)[: ]([0-9]+(?:\.[0-9]+)?)h",lab.lower())
        if m: effort=min(max(float(m.group(1)),0.25),1000)
        m=re.fullmatch(r"prize[: ]\$?([0-9]+)",lab.lower())
        if m: prize=min(float(m.group(1)),10_000_000)
    if effort==2.0 and not any("effort" in l.lower() or "estimate" in l.lower() for l in labels): assumed.append("effort 2h assumed (no effort label)")
    dl_raw=(it.get("milestone") or {}).get("due_on") or it.get("due_on")
    dl=str(dl_raw or (now+timedelta(days=7)).isoformat()).replace("Z","+00:00")
    try:
        if datetime.fromisoformat(dl).tzinfo is None: raise ValueError
    except Exception:
        dl=(now+timedelta(days=7)).isoformat(); dl_raw=None
    if not dl_raw: assumed.append("deadline +7d assumed (no milestone)")
    return dl, effort, prize, labels, assumed

def import_issues(s, issues, now=None):
    """Connector is load-bearing: assigned GitHub issues become scored
    commitments. Re-import updates title/deadline/labels in place (owner
    status preserved) and closes items GitHub closed; it never duplicates."""
    now=now or datetime.now(timezone.utc); added=0; updated=0
    by_id={c["id"]:c for c in s["commitments"]}
    by_url={c.get("evidence"):c for c in s["commitments"]}
    for it in issues[:100]:
        if not isinstance(it,dict): continue
        url=str(it.get("html_url","")); title=re.sub(r"[\r\n]+"," ",str(it.get("title",""))).strip()[:120]
        if not title or "pull_request" in it or not re.fullmatch(r"https://github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+/issues/\d+",url): continue
        cid="gh-"+str(it.get("id") or hashlib.sha256(url.encode()).hexdigest()[:12])
        dl,effort,prize,labels,assumed=_issue_fields(it,now)
        m=re.fullmatch(r"https://github\.com/([^/]+)/([^/]+)/issues/(\d+)",url)
        source={"kind":"github-issue","repo":f"{m.group(1)}/{m.group(2)}","number":int(m.group(3)),
                "labels":labels,"assumed":assumed,"updated_at":str(it.get("updated_at",""))[:40]}
        existing=by_id.get(cid) or by_url.get(url)
        if existing is not None:
            changed=False
            for k,v in (("title","GitHub: "+title),("deadline",dl),("effort_h",effort),("prize",prize)):
                if existing.get(k)!=v: existing[k]=v; changed=True
            if existing.get("source")!=source: existing["source"]=source; changed=True
            if it.get("state")=="closed" and existing["status"] in ("open","approved"):
                existing["status"]="skipped"; changed=True
                audit(s,f"import closed upstream {existing['id']}")
            if changed: updated+=1
            continue
        if len(s["commitments"])>=200 or it.get("state")=="closed": continue  # closed history is not new work
        c={"id":cid,"title":"GitHub: "+title,"deadline":dl,"prize":prize,"effort_h":effort,"cost":0,
           "evidence":url,"status":"open","source":source}
        s["commitments"].append(c); by_id[cid]=c; by_url[url]=c; added+=1
    if added or updated: audit(s,f"imported {added} github issues via connector, updated {updated}")
    return added

def import_github(s, transport=None):
    """Assigned issues, paginated (max 5x20). transport injectable so the
    closed loop is mock-testable locally without claiming LIVE."""
    if transport is None:
        base=gateway_base()
        if not base: return {"ok":False,"error":"github connector not live; run inside Sprite with proofelf-* allowed"}
        transport=_gh_transport(base)
    issues=[]
    try:
        for page_no in range(1,6):
            _,batch=transport("GET",f"/issues?filter=assigned&state=all&per_page=20&page={page_no}")
            if not isinstance(batch,list): return {"ok":False,"error":"unexpected GitHub response"}
            issues+=batch
            if len(batch)<20: break
    except Exception as e: return {"ok":False,"error":"github import failed","detail":type(e).__name__}
    return {"ok":True,"added":import_issues(s,issues),"seen":len(issues)}

def import_ics(s, text, now=None):
    """Real calendar ingest: paste/export .ics text, VEVENTs become scored
    commitments (DTSTART=deadline, URL=evidence). Bounded, deduped by UID."""
    now=now or datetime.now(timezone.utc)
    if not isinstance(text,str) or len(text)>60000: raise ValueError("ics text too large")
    unfolded=re.sub(r"\r?\n[ \t]","",text)
    added=0; seen={c["id"] for c in s["commitments"]}
    for ev in re.findall(r"BEGIN:VEVENT(.*?)END:VEVENT",unfolded,re.S)[:50]:
        get=lambda k:(re.search(rf"^{k}(?:;[^:\r\n]*)?:(.*)$",ev,re.M) or [None,""])[1].strip()
        title=re.sub(r"[\r\n]+"," ",get("SUMMARY").replace("\\,",",").replace("\\;",";")).strip()[:120]
        raw=get("DTSTART"); url=get("URL")[:300]
        if not title or not raw: continue
        try:
            if re.fullmatch(r"\d{8}T\d{6}Z",raw): dt=datetime.strptime(raw,"%Y%m%dT%H%M%SZ").replace(tzinfo=timezone.utc)
            elif re.fullmatch(r"\d{8}",raw): dt=datetime.strptime(raw,"%Y%m%d").replace(hour=17,tzinfo=timezone(timedelta(hours=7)))
            else:
                dt=datetime.fromisoformat(raw.replace("Z","+00:00"))
                if dt.tzinfo is None: dt=dt.replace(tzinfo=timezone(timedelta(hours=7)))
        except Exception: continue
        uid=get("UID") or hashlib.sha256((title+raw).encode()).hexdigest()[:16]
        cid="ics-"+re.sub(r"[^A-Za-z0-9_-]+","-",uid)[:60]
        if cid in seen or len(s["commitments"])>=200: continue
        if url and not _evidence_form_valid(url): url=""
        s["commitments"].append({"id":cid,"title":title,"deadline":dt.isoformat(),"prize":0,"effort_h":1,
            "cost":0,"evidence":url,"status":"open","source":{"kind":"ics","assumed":["effort 1h assumed"]}})
        seen.add(cid); added+=1
    if added: audit(s,f"imported {added} calendar events")
    return added

def _gh_transport(base):
    opener=urllib.request.build_opener(type("NR",(urllib.request.HTTPRedirectHandler,),{"redirect_request":lambda *a,**k: None}))
    def call(method,path,payload=None):
        data=json.dumps(payload).encode() if payload is not None else None
        req=urllib.request.Request(base+path,data=data,headers={"content-type":"application/json","accept":"application/json"},method=method)
        with opener.open(req,timeout=15) as r:
            return r.status,json.loads(r.read(262144) or b"{}")
    return call

def publish_plan(s, transport=None):
    """File today's plan as one GitHub issue. Idempotent: an existing issue
    with today's exact title is updated and read back, never duplicated --
    including after a previous unverified attempt."""
    repo=os.environ.get("PROOFELF_GITHUB_REPO","")
    if not re.fullmatch(r"[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*/[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*",repo): return {"ok":False,"error":"set PROOFELF_GITHUB_REPO=owner/repo"}
    if transport is None:
        c=connector("github")
        if not c.get("live"): return {"ok":False,"error":"github connector not live","connector":c}
        base=gateway_base()
        if not base: return {"ok":False,"error":"gateway rejected"}
        transport=_gh_transport(base)
    today=datetime.now(timezone(timedelta(hours=7))).date().isoformat(); title="Warrant plan "+today
    _,blocks=plan(s)
    body="\n".join(f"- {b['start']} ({b['mins']}m) {b['title']} score {b['score']} evidence {b['evidence'] or 'NO EVIDENCE'}" for b in blocks) or "Nothing worth doing today."
    sync=s.setdefault("github_sync",{}); prev=sync.get("plan_issue") or {}
    num=prev.get("number") if prev.get("date")==today and prev.get("repo")==repo and isinstance(prev.get("number"),int) and not isinstance(prev.get("number"),bool) else None
    if not isinstance(num,int):
        for page_no in range(1,11):
            _,existing=transport("GET",f"/repos/{repo}/issues?state=all&per_page=100&page={page_no}")
            if not isinstance(existing,list): return {"ok":False,"error":"issue list failed; refusing to risk a duplicate"}
            if not existing: break
            for it in existing:
                if isinstance(it,dict) and it.get("title")==title and isinstance(it.get("number"),int) and "pull_request" not in it:
                    num=it["number"]; break
            if num is not None or len(existing)<100: break
    if isinstance(num,int):
        _,existing_issue=transport("GET",f"/repos/{repo}/issues/{num}")
        if not isinstance(existing_issue,dict) or existing_issue.get("title")!=title:
            return {"ok":False,"error":"stored plan issue identity mismatch; refusing to overwrite"}
        status,issue=transport("PATCH",f"/repos/{repo}/issues/{num}",{"body":body,"state":"open"})
        action="updated"
    else:
        status,issue=transport("POST",f"/repos/{repo}/issues",{"title":title,"body":body})
        num=issue.get("number") if isinstance(issue,dict) else None; action="created"
    readback=None
    if isinstance(num,int):
        try:
            _,got=transport("GET",f"/repos/{repo}/issues/{num}")
            readback={"number":got.get("number"),"state":got.get("state"),"title_matches":got.get("title")==title,"body_matches":got.get("body")==body}
        except Exception as e: readback={"error":type(e).__name__}
    ok=bool(readback and readback.get("number")==num and readback.get("title_matches") and readback.get("body_matches") and readback.get("state")=="open")
    sync["plan_issue"]={"date":today,"repo":repo,"number":num,"url":issue.get("html_url") if isinstance(issue,dict) else None,"verified":ok}
    audit(s,f"published github issue {'verified' if ok else 'unverified'} {num}"); save(s)
    return {"ok":ok,"action":action,"status":status,"issue":sync["plan_issue"]["url"],"readback":readback}

def sync_decision_issue(s, cid, transport=None):
    """Closed loop for imported issues: owner decision is written back to
    GitHub (skip closes as not planned; approve/reopen reopens) and read
    back. Repeating the same sync is a no-op once verified."""
    c=next((x for x in s["commitments"] if x["id"]==cid),None)
    if not c: return {"ok":False,"error":"unknown id"}
    if not any(a.get("id")==cid for a in s.get("approvals",[])): return {"ok":False,"error":"no owner decision recorded for this issue"}
    m=re.fullmatch(r"https://github\.com/([A-Za-z0-9_-]+)/([A-Za-z0-9_.-]+)/issues/(\d+)",str(c.get("evidence","")))
    if not m: return {"ok":False,"error":"not an imported GitHub issue"}
    repo=f"{m.group(1)}/{m.group(2)}"; num=int(m.group(3))
    want="closed" if c["status"] in ("skipped","done") else "open"
    sync=s.setdefault("github_sync",{}).setdefault("decisions",{})
    prev=sync.get(cid) or {}
    if transport is None:
        conn=connector("github")
        if not conn.get("live"): return {"ok":False,"error":"github connector not live","connector":conn}
        base=gateway_base()
        if not base: return {"ok":False,"error":"gateway rejected"}
        transport=_gh_transport(base)
    marker=f"<!-- warrant:{cid} -->"
    sc,_=score(c,s["weights"])
    comment=(f"{marker}\nWarrant decision: **{c['status']}** (score {sc}/100). "
             f"Evidence before hours — synced by owner action, read back for verification.")
    if prev.get("state")==want and prev.get("verified") and prev.get("number")==num and prev.get("status")==c["status"]:
        _,got=transport("GET",f"/repos/{repo}/issues/{num}")
        _,comments=transport("GET",f"/repos/{repo}/issues/{num}/comments?per_page=100")
        has=isinstance(comments,list) and any(marker in str(x.get("body","")) and c["status"] in str(x.get("body","")) for x in comments if isinstance(x,dict))
        if isinstance(got,dict) and got.get("state")==want and has:
            return {"ok":True,"action":"already-synced","state":want,"number":num,"comment":True}
    payload={"state":want}
    if want=="closed": payload["state_reason"]="completed" if c["status"]=="done" else "not_planned"
    transport("PATCH",f"/repos/{repo}/issues/{num}",payload)
    # One marker comment, updated in place on re-sync: visible closed loop,
    # never comment spam.
    _,comments=transport("GET",f"/repos/{repo}/issues/{num}/comments?per_page=100")
    existing=next((x for x in comments if isinstance(x,dict) and marker in str(x.get("body",""))),None) if isinstance(comments,list) else None
    if existing and isinstance(existing.get("id"),int):
        transport("PATCH",f"/repos/{repo}/issues/comments/{existing['id']}",{"body":comment})
    else:
        transport("POST",f"/repos/{repo}/issues/{num}/comments",{"body":comment})
    _,got=transport("GET",f"/repos/{repo}/issues/{num}")
    _,comments=transport("GET",f"/repos/{repo}/issues/{num}/comments?per_page=100")
    comment_ok=isinstance(comments,list) and sum(1 for x in comments if isinstance(x,dict) and marker in str(x.get("body","")))==1
    ok=isinstance(got,dict) and got.get("number")==num and got.get("state")==want and comment_ok
    sync[cid]={"state":want,"status":c["status"],"number":num,"repo":repo,"verified":ok}
    audit(s,f"synced github decision {cid}"); save(s)
    return {"ok":ok,"action":"synced","state":want,"number":num,"comment":comment_ok,
            "readback_state":got.get("state") if isinstance(got,dict) else None}

def sweater(seed):
    """Deterministic fair-isle sweater: body, sleeves, collar, patterned bands."""
    h = hashlib.sha256(seed.encode()).hexdigest()
    cols = ["#b3352b","#1e4d3a","#96690f","#31556e","#6e3a5c"]
    base = cols[int(h[0],16) % len(cols)]
    parts = [f'<svg width="280" height="200" viewBox="0 0 280 200" role="img" aria-label="ugly sweater knitted from agent memory">']
    # sleeves
    parts.append(f'<path d="M70 45 L25 95 L48 112 L78 78 Z" fill="{base}"/>')
    parts.append(f'<path d="M210 45 L255 95 L232 112 L202 78 Z" fill="{base}"/>')
    # body
    parts.append(f'<path d="M78 38 Q140 62 202 38 L208 178 L72 178 Z" fill="{base}"/>')
    # collar
    parts.append('<path d="M108 40 Q140 60 172 40 L166 30 Q140 46 114 30 Z" fill="#fdfaf2"/>')
    # patterned bands from hash
    for band in range(4):
        y = 74 + band*26
        for i in range(12):
            c = cols[int(h[(band*12+i) % 64],16) % len(cols)]
            x = 82 + i*10
            if (band + i) % 2 == 0:
                parts.append(f'<path d="M{x} {y+8} l5-8 l5 8 l-5 8 Z" fill="{c}"/>')
            else:
                parts.append(f'<rect x="{x}" y="{y}" width="9" height="9" fill="{c}"/>')
    # hem + cuffs
    parts.append('<rect x="72" y="168" width="136" height="10" fill="#fdfaf2"/>')
    parts.append('<path d="M25 95 L48 112 L42 122 L20 104 Z" fill="#fdfaf2"/>')
    parts.append('<path d="M255 95 L232 112 L238 122 L260 104 Z" fill="#fdfaf2"/>')
    parts.append('</svg>')
    return "".join(parts)


LOGO = """<svg class=logo viewBox='0 0 64 64' aria-hidden=true focusable=false><circle cx='32' cy='32' r='30' fill='#bc2415'/><path d='M14 20l7 24 6-15 5 12 5-12 6 15 7-24' fill='none' stroke='#faf9f5' stroke-width='6' stroke-linecap='square' stroke-linejoin='miter'/></svg>"""

CSS = """
:root{--ink:#131311;--paper:#faf9f5;--mut:#6d6c66;--line:#dcd9d0;--seal:#bc2415;--green:#17603c;--amber:#8a5a05;--focus:#175cd3;--sans:-apple-system,BlinkMacSystemFont,'Inter','Segoe UI','Helvetica Neue',Arial,sans-serif;--mono:ui-monospace,'SF Mono',Menlo,Consolas,monospace}
*{box-sizing:border-box}html{scroll-behavior:smooth}body{margin:0;background:var(--paper);color:var(--ink);font:15px/1.55 var(--sans);-webkit-font-smoothing:antialiased;text-rendering:optimizeLegibility}
::selection{background:var(--seal);color:#fff}
.skiplink{position:absolute;left:-9999px}.skiplink:focus{left:12px;top:12px;background:#fff;padding:10px 14px;z-index:30}
a{color:var(--ink);font-weight:650;text-decoration-color:var(--seal);text-underline-offset:3px}a:hover{color:var(--seal)}
:focus-visible{outline:2px solid var(--focus);outline-offset:3px}
.topbar{border-bottom:1px solid var(--ink);position:sticky;top:0;z-index:20;background:var(--paper)}
.topbar-in{max-width:1180px;margin:0 auto;padding:14px 28px;display:flex;align-items:center;gap:12px;flex-wrap:wrap}
.logo{width:34px;height:34px;flex:none}.wordmark{font:800 20px/1 var(--sans);letter-spacing:-.04em}
.wordmark small{display:block;font:700 8px var(--mono);letter-spacing:.28em;text-transform:uppercase;color:var(--mut);margin-top:4px}
.topbar nav{display:flex;gap:26px;margin-left:auto}.topbar nav a{text-decoration:none;font-size:13.5px;font-weight:600;padding:8px 0;min-height:44px;display:flex;align-items:center;border-bottom:2px solid transparent}
.topbar nav a:hover{border-bottom-color:var(--seal);color:var(--ink)}
.badge{font:800 10px var(--mono);letter-spacing:.14em;text-transform:uppercase;color:var(--seal)}
.badge:before{content:"● ";font-size:8px}
section[id],h2[id]{scroll-margin-top:90px}main{max-width:1180px;margin:0 auto;padding:0 28px 90px}
.dateline{font:700 11px var(--mono);letter-spacing:.16em;text-transform:uppercase;color:var(--mut);margin:0;padding:18px 0 0}
.decision{display:grid;grid-template-columns:1fr auto;gap:40px;align-items:end;padding:56px 0 44px;border-bottom:3px solid var(--ink)}
.decision h1{margin:0;font:800 clamp(44px,7vw,92px)/.98 var(--sans);letter-spacing:-.05em;max-width:13ch;text-wrap:balance}
.decision h1:before{content:"THE DECISION";display:block;font:800 11px var(--mono);letter-spacing:.3em;color:var(--seal);margin-bottom:22px}
.decision-sub{margin:26px 0 0;font-size:17px;color:#3d3d38;max-width:56ch}
.hero-verdict{text-align:right;line-height:.85}
.hero-verdict b{display:block;font:800 clamp(110px,16vw,210px)/.85 var(--sans);letter-spacing:-.06em;font-variant-numeric:tabular-nums}
.hero-verdict span{display:block;margin-top:14px;font:900 15px var(--mono);letter-spacing:.34em;color:var(--seal)}
.hero-verdict small{display:block;margin-top:8px;font:700 10px var(--mono);letter-spacing:.18em;text-transform:uppercase;color:var(--mut)}
.sr-only{position:absolute;left:-9999px}
.lede{margin:0;color:#3d3d38;font-size:16px;max-width:52ch}
.msg{border-left:3px solid var(--seal);padding:6px 0 6px 16px;margin:24px 0 0;font-weight:600;max-width:72ch}
.meta{margin:12px 0 0;color:var(--mut);font-size:13px}
.planstrip{padding:34px 0 8px;border-bottom:1px solid var(--line)}
.planstrip h2{margin:0;font:800 11px var(--mono);letter-spacing:.26em;text-transform:uppercase;display:flex;justify-content:space-between;gap:14px;flex-wrap:wrap}
.planstrip h2 span:last-child{color:var(--mut);letter-spacing:.08em}
.plan{list-style:none;padding:0;margin:10px 0 0}.plan li{display:grid;grid-template-columns:110px 1fr;gap:28px;align-items:baseline;padding:20px 0;border-top:1px solid var(--line)}
.plan li>div{min-width:0;overflow-wrap:anywhere}.plan b{font-size:24px;letter-spacing:-.03em}
.plan time{font:800 24px var(--mono);color:var(--seal);letter-spacing:-.04em}.plan small{display:block;color:var(--mut);margin-top:3px;font:700 11px var(--mono);letter-spacing:.1em;text-transform:uppercase}
.state{font:800 10px var(--mono);letter-spacing:.12em;white-space:nowrap;color:var(--green);margin-left:10px}
h2.sec{font:800 clamp(34px,4.5vw,54px)/1 var(--sans);letter-spacing:-.045em;margin:72px 0 14px}
.sub{color:var(--mut);margin:0 0 22px;max-width:72ch}
.card{display:grid;grid-template-columns:170px 1fr 170px;gap:36px;border-top:2px solid var(--ink);padding:34px 0 38px}
.card.care{border-top-color:var(--line)}.card.skip{border-top-color:var(--line);color:#55534c}
.score b{font:800 76px/.9 var(--sans);letter-spacing:-.055em;font-variant-numeric:tabular-nums}.score small{color:var(--mut);font:700 12px var(--mono)}
.verdict{display:block;margin-top:12px;font:900 12px var(--mono);letter-spacing:.3em;color:var(--green)}
.care .verdict{color:var(--amber)}.skip .verdict{color:var(--seal)}
.bars{margin-top:24px;display:grid;gap:9px}.brow{display:grid;grid-template-columns:58px 1fr 24px;gap:8px;align-items:center;font:700 10px var(--mono);text-transform:uppercase;letter-spacing:.08em;color:var(--mut)}
.bar{display:block;height:3px;background:var(--line)}.bar i{display:block;height:100%;background:var(--ink);transition:width .7s cubic-bezier(.2,.7,.2,1)}
.skip .bar i{background:var(--seal)}
.card h3{margin:0 0 10px;font:800 30px/1.08 var(--sans);letter-spacing:-.035em;text-wrap:balance}.why{margin:0;color:#3d3d38;font-size:16px;max-width:62ch}.card .meta{margin:12px 0 0;font:700 11px var(--mono);letter-spacing:.06em;text-transform:uppercase}
.flags{margin:12px 0 0;padding:0;list-style:none;display:flex;gap:14px;flex-wrap:wrap}.flags li{color:var(--seal);font:800 11px var(--mono);letter-spacing:.1em;text-transform:uppercase}
.next{margin:16px 0 0;font-size:16px}.next b{font:900 10px var(--mono);letter-spacing:.22em;text-transform:uppercase;color:var(--seal);margin-right:10px}
.noproof{color:var(--seal);font-weight:800}.unc{margin:8px 0 0;color:var(--mut);font-size:13.5px;max-width:68ch}
.packet{margin-top:16px;border-top:1px solid var(--line);font-size:13.5px}.packet summary{cursor:pointer;padding:12px 0;min-height:44px;font:900 10px var(--mono);letter-spacing:.18em;text-transform:uppercase}
.packet summary:hover{color:var(--seal)}.packet ul{margin:4px 0;padding-left:17px}.packet li{margin:4px 0}
.decide{display:flex;flex-direction:column;gap:8px;align-self:start}
.decide label,.addform label,.sandbox label{font:800 10px var(--mono);letter-spacing:.16em;text-transform:uppercase;color:var(--mut);display:grid;gap:4px}
input,button,textarea,select{min-height:48px;font:inherit;border:0;border-bottom:2px solid var(--ink);border-radius:0;background:transparent;color:var(--ink);padding:10px 2px;width:100%}
input:focus,textarea:focus,select:focus{border-bottom-color:var(--seal);outline:none}
button{cursor:pointer;font-weight:700;border:1.5px solid var(--ink);border-radius:999px;padding:10px 18px;transition:background .15s ease,color .15s ease}button:hover{background:var(--ink);color:var(--paper)}
button.ok{background:var(--ink);color:var(--paper)}button.ok:hover{background:var(--seal);border-color:var(--seal)}
.grid{display:grid;grid-template-columns:1fr 1fr;gap:0 56px;margin-top:8px}
.panel{border-top:2px solid var(--ink);padding:30px 0 36px;margin-top:56px}
.panel h2{margin:0 0 16px;font:800 26px var(--sans);letter-spacing:-.035em}
.panel ul{margin:0;padding:0;list-style:none}.panel li{margin:0;padding:9px 0;border-top:1px solid var(--line)}
.addform{display:grid;grid-template-columns:1fr 1fr;gap:16px 24px}.addform .wide{grid-column:1/-1}
.dot{display:inline-block;width:8px;height:8px;border-radius:50%;margin-right:9px}.dot.on{background:var(--green)}.dot.off{background:var(--seal)}
.inline{display:inline-flex;flex-wrap:wrap;gap:8px;vertical-align:middle;align-items:center}.inline input{width:150px;border-bottom:1.5px solid var(--line);min-height:44px}.inline button{width:auto;padding:6px 16px;min-height:44px}
.sweater{display:inline-block;max-width:100%}.sweater svg{max-width:100%;height:auto;width:220px}
footer{border-top:3px solid var(--ink);margin-top:64px;padding-top:20px;color:var(--mut);font-size:13px;display:flex;gap:26px;flex-wrap:wrap}
.printurl{display:none}
.sandbox form{display:grid;grid-template-columns:repeat(3,1fr);gap:16px 24px}.sandbox .wide{grid-column:1/-1}
.sandbox-out{margin-top:30px;background:var(--ink);color:var(--paper);padding:34px;display:flex;gap:28px;align-items:baseline;flex-wrap:wrap}
.sandbox-out b{font:800 84px/.9 var(--sans);letter-spacing:-.055em}.sandbox-out .verdict{color:#ff8a76;margin-top:0}
.sandbox-out p{margin:0;color:#cfcdc4;max-width:56ch}
.live-note{margin-top:20px;border-left:3px solid var(--seal);padding:4px 0 4px 16px;font-size:13.5px;color:#3d3d38;max-width:76ch}
.filters{display:flex;gap:22px;flex-wrap:wrap;margin:0 0 8px;align-items:center}
.filters button{width:auto;min-height:44px;padding:6px 2px;border:0;border-bottom:2px solid transparent;border-radius:0;background:transparent;font:800 12px var(--mono);letter-spacing:.14em}
.filters button:hover{color:var(--seal);background:transparent}
.filters button[aria-pressed=true]{border-bottom-color:var(--seal);color:var(--seal)}
.filters input{width:auto;flex:1;min-width:180px;min-height:44px}
.card[hidden]{display:none}
@keyframes rise{from{opacity:0;transform:translateY(14px)}to{opacity:1;transform:none}}
.decision{animation:rise .55s cubic-bezier(.2,.7,.2,1) both}.card{animation:rise .5s cubic-bezier(.2,.7,.2,1) both}
.msg{animation:rise .35s ease both}.tick{font:800 13px var(--mono);color:var(--seal)}
@media(max-width:900px){.grid{grid-template-columns:1fr}.card{grid-template-columns:130px 1fr;gap:26px}.decide{grid-column:1/-1;flex-direction:row;flex-wrap:wrap}.decide button{width:auto;flex:1}.sandbox form{grid-template-columns:1fr 1fr}.decision{grid-template-columns:1fr}.hero-verdict{text-align:left}}
@media(max-width:560px){main{padding:0 18px 64px}.topbar-in{padding:12px 18px}.addform,.sandbox form{grid-template-columns:1fr}.card{grid-template-columns:1fr;padding:26px 0}.score{display:flex;align-items:baseline;gap:12px;flex-wrap:wrap}.score b{font-size:58px}.verdict{margin-top:0}.bars{flex:1;min-width:170px;margin-top:0}.topbar{position:static}.topbar nav{order:3;width:100%;margin-left:0}.plan li{grid-template-columns:82px 1fr;gap:16px}.plan time{font-size:19px}.plan b{font-size:20px}section[id],h2[id]{scroll-margin-top:16px}}
@media(prefers-reduced-motion:reduce){html{scroll-behavior:auto}*{animation:none!important;transition:none!important}}
@media print{.topbar,.decide,.addform,.inline,.filters,.sandbox{display:none}main{padding:0}.printurl{display:inline;font-size:11px;word-break:break-all}.card{break-inside:avoid}.bar i{width:var(--w)!important}}
"""

def breakdown(c, w, now=None):
    """Score components, consistent with score(). Display + audit aid."""
    now = now or datetime.now(timezone.utc)
    if float(c.get("cost",0)) > 0:
        return {"urgency":0,"prize":0,"efficiency":0,"evidence":0,"total":5,"verdict":"SKIP","days":None}
    dl = datetime.fromisoformat(c["deadline"]); days = (dl-now).total_seconds()/86400
    if days < 0:
        return {"urgency":0,"prize":0,"efficiency":0,"evidence":0,"total":0,"verdict":"SKIP","days":days}
    urg = 30 if days <= 7 else 24 if days <= 14 else 14 if days <= 60 else 6
    prize = float(c.get("prize",0)); effort = max(float(c.get("effort_h",1)), 0.25)
    prz = 30 if prize>=10000 else 24 if prize>=1000 else 16 if prize>=100 else 6 if prize>0 else 0
    eff = min(20, prize/effort/50) if prize>0 else (10 if effort<=2 else 5 if effort<=8 else 2) if prize>0 else (10 if effort<=2 else 5 if effort<=8 else 2)
    ev = _evidence_points(c)
    total, _ = score(c, w, now)
    return {"urgency":urg,"prize":prz,"efficiency":round(eff,1),"evidence":ev,"total":total,
            "verdict":"DO" if total>=65 else "CHECK" if total>=40 else "SKIP","days":round(days,1)}

def _countdown(c, now=None):
    now = now or datetime.now(timezone.utc)
    secs = (datetime.fromisoformat(c["deadline"]) - now).total_seconds()
    if secs < 0: return "overdue"
    d, rem = divmod(int(secs), 86400); h = rem // 3600
    return f"{d}d {h}h left" if d else f"{h}h left"

def feasibility(c, now=None):
    """Minutes/day needed to finish effort before deadline. >240 = unrealistic
    alongside anything else; the plan must say so instead of silently queuing."""
    now=now or datetime.now(timezone.utc)
    days=(datetime.fromisoformat(c["deadline"])-now).total_seconds()/86400
    if days<=0: return {"days_left":round(days,1),"mins_per_day":None,"feasible":False}
    mpd=float(c.get("effort_h",1))*60/max(days,0.25)
    return {"days_left":round(days,1),"mins_per_day":round(mpd),"feasible":mpd<=240}

def _flags(c, now=None):
    out = []
    if float(c.get("cost",0)) > 0: out.append("paid entry")
    if not _evidence_points(c): out.append("no evidence")
    if _countdown(c, now) == "overdue": out.append("overdue")
    elif (datetime.fromisoformat(c["deadline"]) - (now or datetime.now(timezone.utc))).days <= 2: out.append("due ≤2d")
    f=feasibility(c,now)
    if f["mins_per_day"] and f["mins_per_day"]>240 and c.get("status")!="done": out.append(f"needs {f['mins_per_day']}m/day")
    return out

def _next(c, sc):
    if c.get("status")=="done": return "Done. Recorded for recall; reopen only if it comes back."
    if c.get("status")=="approved": return "In plan. Verify evidence to lift the cap." if sc<65 else "In plan. Work the block, then mark Done."
    if float(c.get("cost",0)) > 0: return "Skip it. Deposit traps never enter the plan."
    if sc >= 65: return "Approve to lock it into today's plan."
    if sc >= 40: return "Check the evidence link, then decide."
    return "Skip unless something material changes."

# Status is never colour alone: every state carries a symbol + word token
# (Primer/WCAG 1.4.1 pattern, adapted to Warrant's vocabulary vocabulary).
STATUS_TOKENS = {
 "DO": ("✓", "DO — worth doing"), "CHECK": ("!", "CHECK — verify first"),
 "SKIP": ("×", "SKIP — do not do"), "queued": ("◷", "QUEUED — in plan"),
 "awaiting-approval": ("?", "AWAITING APPROVAL — owner decides"),
 "blocked": ("⊘", "BLOCKED — hard rule"), "deferred": ("→", "DEFERRED — not today"),
 "skipped": ("×", "SKIPPED — owner said no"), "needs-evidence": ("§", "NEEDS EVIDENCE — no proof"),
 "done": ("✓", "DONE — finished, out of plan"),
}
def _token(code):
    sym, label = STATUS_TOKENS[code]; return {"code":code,"symbol":sym,"label":label}

def proof_packet(s, c, now=None):
    """One auditable packet per task: claim, evidence, uncertainty, gate, audit.
    Evidence link FORM is checked; its content is NOT verified — said out loud."""
    now = now or datetime.now(timezone.utc)
    sc, why = score(c, s["weights"], now); bd = breakdown(c, s["weights"], now)
    ev_url = str(c.get("evidence","")); ev_pts = bd["evidence"]
    unc = []
    if _evidence_verified(c):
        unc.append("Evidence content fetched once by owner action; receipt proves existence+hash, not that page claims are true.")
        _rel=evidence_relevance(c)
        if _rel and not _rel["relevant"]: unc.append(f"Evidence relevance weak: {_rel['matched']}/{_rel['total']} title keywords match receipt title/URL.")
    elif ev_pts: unc.append("Evidence link form is valid (8/20); content was not fetched or verified yet — owner Verify earns the other 12.")
    else: unc.append("No usable evidence link — claim is unproven.")
    unc.append("Receipt is unsigned state: anyone who can write the state file can forge a well-formed, fresh, relevant receipt and earn full evidence points. It is not independent attestation; the trust boundary is who can write state.")
    unc.append("Prize and effort are self-reported inputs, not independently checked.")
    if c["id"].startswith("gh-"): unc.append("Imported issue: deadline (+7d) and effort (2h) are assumptions when GitHub gives no milestone or estimate.")
    if c["id"] == "hackmas": unc.append("Fly deadline wording is ambiguous; plan uses the safe 1 Jan 2027 14:00 WIB target.")
    if float(c.get("cost",0)) > 0: unc.append("Cost is taken at face value; any paid entry hard-SKIPs regardless of prize.")
    events = [a for a in s.get("audit",[]) if re.search(r"(?:^| )"+re.escape(c["id"])+r"$", a.get("event",""))]
    return {"id":c["id"],"title":c["title"],"score":sc,"verdict":_token(bd["verdict"]),
      "why":why,"breakdown":{k:bd[k] for k in ("urgency","prize","efficiency","evidence")},
      "deadline":c["deadline"],"countdown":_countdown(c,now),"status":c["status"],
      "evidence":{"url":ev_url or None,"form_valid":bool(ev_pts),"content_verified":_evidence_verified(c),
                  "receipt":c.get("evidence_verified") if _evidence_verified(c) else None,"points":ev_pts,"relevance":evidence_relevance(c)},
      "uncertainty":unc,"risk_flags":_flags(c,now),"feasibility":feasibility(c,now),"recall":recall(s,c,now),
      "approval_gate":{"owner_token_required":not LOCAL_DEMO,
                       "local_demo_bypass":LOCAL_DEMO,
                       "approve_effect":"marks approved; enters plan only if eligible (score>=40, evidence, no cost)",
                       "external_action":"approve itself sends nothing; separate owner Publish action can file a GitHub issue via connector"},
      "audit":{"chain_valid":verify_audit(s),"caveat":"internal consistency only; empty/truncated/rewritten chain also validates — not tamper-proof","events_for_task":len(events),
               "last_event":events[-1]["event"] if events else None},
      "next_step":_next(c,sc)}

def plan_states(s, now=None):
    """Explicit plan state per task, tokenised (symbol+word, not colour alone)."""
    now = now or datetime.now(timezone.utc)
    _, blocks = plan(s, now); in_plan = {b["id"] for b in blocks}; out = []
    for c in s["commitments"]:
        sc, _ = score(c, s["weights"], now)
        if c["status"] == "done": state = "done"
        elif c["status"] == "skipped": state = "skipped"
        elif float(c.get("cost",0)) > 0 or _countdown(c,now) == "overdue": state = "blocked"
        elif not _evidence_points(c): state = "needs-evidence"
        elif c["id"] in in_plan: state = "queued"
        elif c["status"] == "open" and sc >= 40: state = "awaiting-approval"
        else: state = "deferred"
        out.append({"id":c["id"],"title":c["title"],"state":_token(state),"score":sc})
    return out

def agent_brief(s, now=None):
    """Deterministic agent loop, recomputed on every read — no model, no
    hidden state: today's decision, nearest deadline, evidence receipts
    older than 24h that need re-verifying, and paid-entry traps refused.
    It recommends; only the owner approves, sends, or pays."""
    now = now or datetime.now(timezone.utc)
    ranked, blocks = plan(s, now)
    today = None
    if blocks:
        b = blocks[0]
        today = {"id":b["id"],"title":b["title"],"start":b["start"],"mins":b["mins"],
                 "score":b["score"],"deadline":b["deadline"],
                 "action":f"Work {b['title']} at {b['start']} for {b['mins']} min, then mark Done."}
    elif ranked:
        (sc, _), c = ranked[0]
        today = {"id":c["id"],"title":c["title"],"start":None,"mins":0,"score":sc,
                 "deadline":c["deadline"],"action":_next(c, sc)}
    live = [c for c in s["commitments"] if c["status"] in ("open","approved")
            and float(c.get("cost",0)) <= 0]
    nearest = None
    if live:
        c = min(live, key=lambda x: x["deadline"])
        nearest = {"id":c["id"],"title":c["title"],"deadline":c["deadline"],
                   "countdown":_countdown(c, now),
                   "days_left":round((datetime.fromisoformat(c["deadline"])-now).total_seconds()/86400,1)}
    stale = []
    for c in s["commitments"]:
        v = c.get("evidence_verified")
        if c["status"] in ("done","skipped") or not isinstance(v, dict): continue
        try: age_h = (now - datetime.fromisoformat(str(v.get("checked_at","")))).total_seconds()/3600
        except Exception: continue
        if age_h > 24:
            stale.append({"id":c["id"],"title":c["title"],"checked_at":v.get("checked_at"),
                          "age_hours":round(age_h,1),
                          "action":"Re-verify evidence: receipt is over 24h old."})
    traps = [{"id":c["id"],"title":c["title"],"cost":float(c.get("cost",0)),
              "score":score(c, s["weights"], now)[0],
              "action":"Refused: paid entry is a hard SKIP, whatever the prize."}
             for c in s["commitments"] if float(c.get("cost",0)) > 0]
    actions = ([today["action"]] if today else ["Nothing worth doing today. Rest."]) \
        + [x["action"] + f" ({x['title']})" for x in stale]
    return {"generated_at":now.isoformat(),"method":"deterministic rules, recomputed per read; not AI, no model call",
            "today_decision":today,"nearest_deadline":nearest,
            "stale_evidence":stale,"traps_rejected":traps,"next_actions":actions}

def plan_ics(s, now=None):
    """Calendar export of today's plan blocks (WIB). Real output, not a badge."""
    _,blocks=plan(s,now); loc=(now or datetime.now(timezone.utc)).astimezone(timezone(timedelta(hours=7))); day=loc.date()+(timedelta(days=1) if (loc.hour,loc.minute)>=(16,30) else timedelta(0))
    out=["BEGIN:VCALENDAR","VERSION:2.0","PRODID:-//Warrant//Hack-mas//EN"]
    for b in blocks:
        hh,mm=map(int,b["start"].split(":")); st=datetime(day.year,day.month,day.day,hh,mm,tzinfo=timezone(timedelta(hours=7)))
        en=st+timedelta(minutes=b["mins"]); f=lambda d:d.astimezone(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        out+=["BEGIN:VEVENT",f"UID:{b['id']}-{day.isoformat()}@warrant",f"DTSTAMP:{f(datetime.now(timezone.utc))}",f"DTSTART:{f(st)}",f"DTEND:{f(en)}",
              "SUMMARY:"+re.sub(r"[,;\\\r\n]"," ",b["title"])[:100],f"DESCRIPTION:Score {b['score']} evidence {b['evidence']}","END:VEVENT"]
    out.append("END:VCALENDAR"); return "\r\n".join(out)+"\r\n"

def evidence_report(s, now=None):
    """Judge-checkable claims in one curl. Honest false where unproven."""
    now=now or datetime.now(timezone.utc); conn=connectors(); ranked,blocks=plan(s,now)
    return {"agent":"Warrant","generated_at":now.isoformat(),"live_on_sprite":False,"live_on_sprite_note":"not self-provable from inside; judge checks sprites.app URL + connector proof together",
      "claims":[
        {"claim":"runs on Fly Sprite","proven":False,"evidence":"cannot self-prove; public sprites.app URL is the proof, connector alone is not"},
        {"claim":"uses >=1 Sprites connector, key off Sprite","proven":any(c.get("live") for c in conn),"evidence":conn},
        {"claim":"paid-entry trap auto-SKIP","proven":bool([c for c in s["commitments"] if float(c.get("cost",0))>0]) and all(score(c,s["weights"],now)[0]<=10 for c in s["commitments"] if float(c.get("cost",0))>0),"evidence":[{"id":c["id"],"score":score(c,s["weights"],now)[0]} for c in s["commitments"] if float(c.get("cost",0))>0]},
        {"claim":"audit hash-chain intact","proven":bool(s["audit"]) and verify_audit(s),"evidence":{"events":len(s["audit"]),"caveat":"internal consistency only, not tamper-proof"}},
        {"claim":"evidence content verified","proven":any(_evidence_verified(c) for c in s["commitments"]),"evidence":"receipt = page existed+SHA-256, not claim truth/relevance; unsigned state, forgeable by anyone who can write the state file"}],
      "plan":blocks,"proof_packets":[proof_packet(s,c,now) for c in s["commitments"]],
      "hackmas_primary":{"source":"https://fly.io/hackmas/","prizes_usd":{"grand":2500,"second":1500,"sweater":1000,"box_partner":1500},
        "deadline_wording":"before midnight PST on Friday, January 1, 2027 (ambiguous start/end)",
        "safe_submit_before":"2027-01-01T15:00:00+07:00","cost":"Rp0 only inside $1 welcome credit, no card; $5/mo needs card"}}

def mirror_snapshot(s, now=None):
    """Static fallback mirror payload (GitHub Pages/README). Not the agent runtime."""
    r=evidence_report(s,now); r["mirror"]={"purpose":"read-only fallback if Sprite sleeps/credit ends","runtime":False,
      "note":"Mirror does not satisfy Sprite+connector rule; live Sprite URL remains primary demo."}
    return r

SEED_IDS={c["id"] for c in SEED["commitments"]}
def public_state(s):
    """What an unauthenticated visitor sees: the labelled demo seed only.
    Imported/added commitments, their audit events and learned weights stay
    private. Seed decisions remain visible so the demo loop is checkable."""
    src=json.loads(json.dumps(s)); out={k:src[k] for k in ("commitments","weights","audit","approvals") if k in src}
    out["commitments"]=[c for c in out["commitments"] if c["id"] in SEED_IDS]
    out["audit"]=[a for a in out.get("audit",[]) if any(a.get("event","").endswith(" "+i) for i in SEED_IDS)]
    out["approvals"]=[a for a in out.get("approvals",[]) if a.get("id") in SEED_IDS]
    out["weights"]={"urgency":1.0,"prize":1.0,"efficiency":1.0}
    out.pop("github_sync",None)
    prev="0"*64
    for a in out["audit"]:
        a["hash"]=hashlib.sha256(f"{prev}|{a['ts']}|{a['event']}".encode()).hexdigest(); prev=a["hash"]
    out["audit_view"]="seed-only, rechained for display; private events withheld"
    return out

def agent_brief_panel(s):
    """Rendered agent loop. Same data as /api/brief agent_brief."""
    e = html.escape; ab = agent_brief(s); t, n = ab["today_decision"], ab["nearest_deadline"]
    rows = [f"<li><b>Today:</b> {e(t['action']) if t else 'Nothing worth doing. Rest.'}</li>"]
    if n: rows.append(f"<li><b>Nearest deadline:</b> {e(n['title'])} · {e(n['countdown'])} · {e(n['deadline'][:16].replace('T',' '))}</li>")
    for x in ab["stale_evidence"]:
        rows.append(f"<li><b>Stale evidence:</b> {e(x['title'])} — receipt {x['age_hours']}h old, re-verify before trusting the score.</li>")
    if not ab["stale_evidence"]: rows.append("<li><b>Evidence:</b> no receipt older than 24h.</li>")
    for x in ab["traps_rejected"]:
        rows.append(f"<li><b>Trap refused:</b> {e(x['title'])} — paid entry, score {x['score']}, never enters the plan.</li>")
    return ("<section class=panel aria-label='agent brief'><h2>Agent brief</h2>"
            "<p class=sub>Recomputed on every read by deterministic rules — not AI, no model call. "
            "It recommends; only the owner approves, sends, or pays.</p><ul>" + "".join(rows) + "</ul></section>")

def page(s, msg="", owner=False):
    can_mutate = LOCAL_DEMO or owner  # visitor unauth: read-only, unlock is the only mutation-adjacent form
    ranked, blocks = plan(s); conn = connectors(); e = html.escape
    now_local = datetime.now(timezone(timedelta(hours=7)))
    def card(rc):
        (sc, why), c = rc
        bd = breakdown(c, s["weights"])
        tone = "do" if sc >= 65 else "care" if sc >= 40 else "skip"
        proof = f"<a href=\"{e(c['evidence'],quote=True)}\" rel=noopener>evidence ↗</a><span class=printurl> ({e(c['evidence'])})</span>" if c['evidence'].startswith('https://') else "<span class=noproof>no proof</span>"
        bars = "".join(
            f"<div class=brow>{name}<span class=bar role=img aria-label='{name} {val:g} of {maxv}'><i style='--w:{min(100,round(val/maxv*100))}%;width:{min(100,round(val/maxv*100))}%'></i></span>{val:g}</div>"
            for name, val, maxv in (("urgency",bd["urgency"],30),("prize",bd["prize"],30),("effort",bd["efficiency"],20),("evidence",bd["evidence"],20)))
        flags = "".join(f"<li>{e(f)}</li>" for f in _flags(c))
        pk = proof_packet(s, c); vt = pk["verdict"]
        unc = "".join(f"<li>{e(u)}</li>" for u in pk["uncertainty"])
        packet = f"""<details class=packet><summary>Evidence record — evidence, uncertainty, gate, audit</summary>
        <ul><li>Evidence: {proof} · link form {'valid' if pk['evidence']['form_valid'] else 'invalid'} · content verified: <b>{'yes — ' + e(str((pk['evidence']['receipt'] or {}).get('title') or 'receipt stored')) if pk['evidence']['content_verified'] else 'no (8/20 until owner Verify)'}</b></li>
        <li>Approval gate: {'local-demo bypass ON (loopback only)' if LOCAL_DEMO else 'owner token required'}; Approve marks approved, plan entry only if eligible. Separate Publish action can file a GitHub issue.</li>
        <li>Audit: hash chain {'intact' if pk['audit']['chain_valid'] else 'BROKEN'} · {pk['audit']['events_for_task']} event(s) for this task</li></ul>
        <p class=unc><b>Uncertainty, stated plainly</b></p><ul>{unc}</ul></details>"""
        decide_form = f"""<form method=post action=/decide class=decide><input type=hidden name=id value="{e(c['id'],quote=True)}">
        {'' if float(c.get('cost',0))>0 or c['status']=='approved' else f'<button class=ok name=d value=approve aria-label="Approve {e(c["title"],quote=True)}">Approve</button>'}{f'<button class=ok name=d value=done aria-label="Mark done {e(c["title"],quote=True)}">Done</button>' if c['status']=='approved' else ''}<button name=d value=skip aria-label="Skip {e(c['title'],quote=True)}">Skip</button>{f'<button formaction=/sync-decision>Sync to GitHub</button>' if c['id'].startswith('gh-') else ''}{f'<button formaction=/verify-evidence aria-label="Verify evidence content for {e(c["title"],quote=True)}">Verify evidence</button>' if c['evidence'].startswith('https://') else ''}</form>""" if can_mutate else ""
        return f"""<article class="card {tone}" data-verdict="{bd['verdict']}" data-title="{e(c['title'].lower(),quote=True)}" aria-label="{e(c['title'],quote=True)} scored {sc} of 100">
        <div class=score><b>{sc}</b><small>/100</small><br><span class=verdict>{vt['symbol']} {bd['verdict']}<span class=sr-only> — {e(vt['label'])}</span></span><div class=bars>{bars}</div></div>
        <div><h3>{e(c['title'])}</h3><p class=why>{e(why)}</p>
        <p class=meta>Deadline {e(c['deadline'][:16].replace('T',' '))} {e(c['deadline'][19:])} · <b>{e(_countdown(c))}</b> · status {e(c['status'])} · {proof}</p>
        {f'<ul class=flags>{flags}</ul>' if flags else ''}
        <p class=next><b>Next</b> {e(_next(c, sc))}</p><p class=unc><b>Uncertainty:</b> {e(pk['uncertainty'][0])}</p><p class=unc><b>Recall:</b> {e(pk['recall']['text'])}</p>{packet}</div>
        {decide_form}</article>"""
    cards = "".join(card(rc) for rc in ranked) or "<p>Nothing scored yet. Add a commitment below.</p>"
    states = {p["id"]: p["state"] for p in plan_states(s)}
    bl = "".join(f"<li><time>{b['start']}</time><div><b>{e(b['title'])}</b> <span class=state>{states.get(b['id'],_token('queued'))['symbol']} {e(states.get(b['id'],_token('queued'))['label'])}</span><small>{b['mins']} min · score {b['score']} · deadline {e(b['deadline'][:10])}</small></div></li>" for b in blocks)
    state_rows = "".join(f"<li><span class=state>{p['state']['symbol']} {e(p['state']['label'])}</span> {e(p['title'])} <small>score {p['score']}</small></li>" for p in plan_states(s))
    cn = "".join(f"<li><span class='dot {'on' if c['live'] else 'off'}' aria-hidden=true></span><b>{e(c['connector'])}</b> {e(c['match'])}{' · LIVE '+str(c.get('status'))+' as '+e(c.get('proof','')) if c['live'] else ' · '+e(c.get('next_step',''))}</li>" for c in conn)
    decided = "".join(f"<li>{e(c['title'])} <em>{e(c['status'])}</em>{f' <form method=post action=/decide class=inline><input type=hidden name=id value=\"{e(c['id'],quote=True)}\"><button name=d value=reopen>Reopen</button></form>' if can_mutate else ''}</li>" for c in s['commitments'] if c['status']!='open') or "<li>None yet.</li>"
    mem = "".join(f"<li><time>{e(a['ts'][:16].replace('T',' '))}</time> {e(a['event'])}</li>" for a in s['audit'][-8:][::-1]) or "<li>Nothing yet. Approve or Skip, restart me: I remember.</li>"
    gas_n = sum(1 for (sc,_),_c in ranked if sc >= 65)
    trap_n = sum(1 for c in s['commitments'] if float(c.get('cost',0)) > 0)
    live = any(c['live'] for c in conn)
    nxt = next((((sc, c) for (sc, _), c in ranked if c['status'] == 'open' and sc >= 40)), None)
    first = blocks[0] if blocks else None
    if can_mutate:
        add_section = f"""<section class=panel aria-label='add and decided'><h2>Add a commitment</h2>
<form method=post action=/add class=addform>
<label class=wide>Title<input name=title required maxlength=120 placeholder='What is due?'></label>
<label class=wide>Deadline with timezone<input name=deadline required placeholder='2027-01-01T14:00:00+07:00'></label>
<label>Prize USD<input name=prize type=number min=0 placeholder='0'></label>
<label>Effort hours<input name=effort_h type=number min=0.25 step=0.25 placeholder='1'></label>
<label>Cost USD<input name=cost type=number min=0 placeholder='0 — any cost auto-SKIPs'></label>
<label>Evidence https URL<input name=evidence placeholder='https://…'></label>
<button class='ok wide'>Add to queue</button></form>
<form method=post action=/import-ics class=addform style='margin-top:14px'><label class=wide>Import calendar (.ics paste)<textarea name=ics rows=3 maxlength=15000 placeholder='BEGIN:VCALENDAR…'></textarea></label><button class=wide>Import events</button></form>
<h2 style='margin-top:26px'>Decided</h2><ul>{decided}</ul></section>"""
        connector_actions = """<h2 style='margin-top:26px'>Connector does core work</h2>
<form method=post action=/import-github class=addform><button class=wide>Import my assigned GitHub issues</button></form>
<form method=post action=/publish class=addform style='margin-top:10px'><button class=wide>File today’s plan as GitHub issue</button></form>"""
    else:
        add_section = f"""<section class=panel aria-label='read-only demo and decided'><h2>Read-only demo</h2>
<p class=sub>Mutation controls are hidden for visitors. Unlock as owner at the top of the page to decide, add, import or publish.</p>
<h2 style='margin-top:26px'>Decided</h2><ul>{decided}</ul></section>"""
        connector_actions = "<p class=sub>Connector import and publish actions are owner-only and hidden in this read-only demo.</p>"
    head = f"""<!doctype html><html lang=en><meta charset=utf-8><meta name=viewport content='width=device-width,initial-scale=1'>
<meta name=description content='Warrant ranks your commitments by deadline, prize, effort and checked evidence, and refuses paid-entry traps. Evidence before hours.'>
<link rel=icon href="data:image/svg+xml,%3Csvg%20xmlns%3D%22http%3A%2F%2Fwww.w3.org%2F2000%2Fsvg%22%20viewBox%3D%220%200%2064%2064%22%3E%3Cpath%20d%3D%22M28.5%204.1%20Q32%202%2035.5%204.1%20Q38.9%206.1%2043%206.1%20Q47%206%2049%209.5%20Q51%2013%2054.5%2015%20Q58%2017%2057.9%2021%20Q57.9%2025.1%2059.9%2028.5%20Q62%2032%2059.9%2035.5%20Q57.9%2038.9%2057.9%2043%20Q58%2047%2054.5%2049%20Q51%2051%2049%2054.5%20Q47%2058%2043%2057.9%20Q38.9%2057.9%2035.5%2059.9%20Q32%2062%2028.5%2059.9%20Q25.1%2057.9%2021%2057.9%20Q17%2058%2015%2054.5%20Q13%2051%209.5%2049%20Q6%2047%206.1%2043%20Q6.1%2038.9%204.1%2035.5%20Q2%2032%204.1%2028.5%20Q6.1%2025.1%206.1%2021%20Q6%2017%209.5%2015%20Q13%2013%2015%209.5%20Q17%206%2021%206.1%20Q25.1%206.1%2028.5%204.1Z%22%20fill%3D%22%23b3351c%22%2F%3E%3Cpath%20d%3D%22M20%2033l8.5%209L45%2022%22%20fill%3D%22none%22%20stroke%3D%22%23f3ead8%22%20stroke-width%3D%229%22%20stroke-linecap%3D%22round%22%20stroke-linejoin%3D%22round%22%2F%3E%3C%2Fsvg%3E">
<title>Warrant — evidence before hours</title><style>"""
    body = f"""</style><noscript><style>.filters{{display:none}}</style></noscript><a class=skiplink href=#main>Skip to plan</a>
<header class=topbar><div class=topbar-in>{LOGO}<div class=wordmark>Warrant<small>evidence before hours</small></div>
<nav><a href=#plan>Plan</a><a href=#queue>Queue</a><a href=#memory>Memory</a></nav>{'' if can_mutate else '<form method=post action=/unlock class=inline><input type=password name=token placeholder="owner token" autocomplete=off aria-label="owner token to unlock"><button>Unlock</button></form>'}
<span class=badge>{'connector LIVE' if live else 'local demo · not LIVE yet'}</span></div></header>
<main id=main tabindex=-1>
<p class=dateline>Fly.io Hack-mas · {now_local.strftime('%a %d %b %Y')} WIB · demo seed labelled; private items hidden from visitors{' · read-only demo' if not can_mutate else ''}</p>
{'' if can_mutate else '<p class=msg role=note>Read-only demo — inspect the labelled seed, plan and evidence records. Unlock as owner at the top of the page to decide, add, import or publish.</p>'}
<section class=decision>
<div><h1>{'Do: ' + e(first['title']) if first else 'Nothing worth doing today.'}</h1>
<p class=decision-sub>{f"Next decision: <a href=#queue>{e(nxt[1]['title'])}</a> · {nxt[0]}/100 · {e(_countdown(nxt[1]))} · {e(_next(nxt[1], nxt[0]))}" if nxt else ('In plan. Nothing else waiting on a decision.' if first else 'Queue clear. Nothing waiting on you.')}</p>
</div>{f'<div class=hero-verdict aria-label="top score {ranked[0][0][0]} of 100, verdict {breakdown(ranked[0][1], s["weights"])["verdict"]}"><b>{ranked[0][0][0]}</b><span>{breakdown(ranked[0][1], s["weights"])["verdict"]}</span><small>evidence-checked score / 100</small></div>' if ranked else ''}
</section>
{f'<p class=msg role=status>{e(msg)}</p>' if msg else ''}
<section class=planstrip id=plan><h2><span>{'Tomorrow’s plan · from 09:00' if (now_local.hour,now_local.minute)>=(16,30) else 'Today’s plan'}</span><span>{len(blocks)} block(s) · evidence-checked first</span></h2>
<ul class=plan>{bl or '<li>Nothing worth doing. Rest.</li>'}</ul></section>
{agent_brief_panel(s)}

<h2 class=sec id=queue>The ledger</h2>
<div class=filters role=group aria-label='filter queue'><button type=button data-filter=ALL aria-pressed=true>All</button><button type=button data-filter=DO aria-pressed=false>✓ DO</button><button type=button data-filter=CHECK aria-pressed=false>! CHECK</button><button type=button data-filter=SKIP aria-pressed=false>× SKIP</button><input id=q type=search placeholder='Search queue…' aria-label='search queue'></div>
<p id=fcount role=status aria-live=polite>{len(ranked)} of {len(ranked)} shown</p><p class=sub>Ranked by urgency, prize, effort, and evidence. A link alone earns 8 of 20 evidence points; verified content earns the rest. Uncertainty is printed, not buried.</p>
{cards}
<p class=lede style='margin:18px 0 0'>Warrant ranks commitments by deadline, prize, effort and checked evidence. Anything that asks you to pay to enter is refused. Approving queues work; it never sends, submits or pays.</p>
<p class=meta>{sum(1 for c in s['commitments'] if c['status']=='open')} open · {trap_n} trap{'' if trap_n==1 else 's'} blocked · {len(s['audit'])} audit events · connector {'LIVE' if live else 'local, not LIVE'} · Hack-mas safe deadline <span class=tick id=tick data-deadline='2027-01-01T14:00:00+07:00'>{e(_countdown({'deadline':'2027-01-01T14:00:00+07:00'}))}</span> · <a href=/api/plan.ics>export plan .ics</a></p>


<section class='panel sandbox' id=sandbox aria-label='try your own commitment'><h2>Put your own on trial</h2>
<p class=sub>Runs entirely in your browser. Nothing is sent, saved, or mutated on the server — no token needed.</p>
<form id=sandbox-form>
<label class=wide>Title<input id=sb-title maxlength=120 placeholder='e.g. Ship the grant application'></label>
<label>Days to deadline<input id=sb-days type=number min=0 step=0.5 value=5></label>
<label>Prize USD<input id=sb-prize type=number min=0 value=2500></label>
<label>Effort hours<input id=sb-effort type=number min=0.25 step=0.25 value=6></label>
<label>Cost USD<input id=sb-cost type=number min=0 value=0></label>
<label>Evidence<select id=sb-evidence><option value=0>none</option><option value=8 selected>link only (8/20)</option><option value=20>content verified (20/20)</option></select></label>
<label>Weights<select id=sb-weights><option value=balanced selected>balanced</option><option value=urgency>deadline-first</option><option value=prize>prize-first</option></select></label>
</form>
<div class=sandbox-out role=status aria-live=polite><b id=sb-score>–</b><span class=verdict id=sb-verdict>CHECK</span><p id=sb-why>Adjust the fields — the score updates live, same rules as the queue above.</p></div>
<p class=live-note><b>About <code>live_on_sprite</code>:</b> <code>/api/evidence</code> reports <code>live_on_sprite: false</code> by design. The app cannot prove from inside that it runs on a Sprite, so it refuses to self-certify. The proof is external and checkable: this public <code>sprites.app</code> URL plus the GitHub connector returning LIVE 200 from inside the Sprite, shown above.</p>
</section>
<div class=grid>{add_section}
<section class=panel aria-label='connectors'><h2>Sprites connectors</h2>
<p class=sub>The key never enters the Sprite. Status is a read-only check, cached 300s. Outside a Sprite this honestly reads unavailable-local.</p><ul>{cn}</ul>
{connector_actions}</section></div>
<div class=grid><section class=panel id=memory aria-label='memory'><h2>Memory</h2>
<p>{len(s['audit'])} audited events shown · hash chain <b>{'intact' if verify_audit(s) else 'BROKEN'}</b>{' · seed-only view, private events withheld' if s.get('audit_view') else ''}<br>Decision weights — urgency {s['weights']['urgency']}, prize {s['weights']['prize']}, efficiency {s['weights']['efficiency']}</p><ul>{mem}</ul></section>
<section class=panel aria-label='sweater'><h2>Ugliest Sweater mode</h2>
<div class=sweater>{sweater(str(len(s['audit']))+json.dumps(s['weights'],sort_keys=True))}</div>
<p class=lede style='font-size:14px'>Knitted deterministically from memory + weights. Same state, same sweater.</p></section></div>
<footer><span>Warrant · Hack-mas 2026</span><a href=/api/brief>/api/brief</a><a href=/health>/health</a><span>Evidence before hours.</span></footer>
</main><script src=/app.js defer></script></html>"""
    return head + CSS + body



APP_JS = r"""
document.documentElement.classList.add('js');
// live countdown
const tick=document.getElementById('tick');
if(tick){ const dl=new Date(tick.dataset.deadline); const f=()=>{let s=Math.max(0,(dl-Date.now())/1000|0);
  const d=s/86400|0, h=s/3600%24|0;
  tick.textContent = dl<Date.now() ? 'overdue' : d ? d+'d '+String(h).padStart(2,'0')+'h left' : h+'h left';}; f(); setInterval(f,30000); }
// filter + search queue
const cards=[...document.querySelectorAll('.card')]; let filter='ALL';
function apply(){ const q=(document.getElementById('q').value||'').toLowerCase();
  let n=0; cards.forEach(c=>{c.hidden = !((filter==='ALL'||c.dataset.verdict===filter) && c.dataset.title.includes(q)); if(!c.hidden)n++;}); document.getElementById('fcount').textContent=n+' of '+cards.length+' shown'; }
document.querySelectorAll('[data-filter]').forEach(b=> b.onclick=()=>{ filter=b.dataset.filter;
  document.querySelectorAll('[data-filter]').forEach(x=>x.setAttribute('aria-pressed',String(x===b))); apply(); });
const q=document.getElementById('q'); if(q) q.oninput=apply;

// visitor sandbox: client-side only, mirrors score() rules, no server mutation
const sb=id=>document.getElementById(id);
function sbScore(){
  const days=parseFloat(sb('sb-days').value), prize=Math.max(0,parseFloat(sb('sb-prize').value)||0),
        effort=Math.max(0.25,parseFloat(sb('sb-effort').value)||1), cost=Math.max(0,parseFloat(sb('sb-cost').value)||0),
        ev=parseInt(sb('sb-evidence').value,10), mode=sb('sb-weights').value;
  const w=mode==='urgency'?[2,1,1]:mode==='prize'?[1,2,1]:[1,1,1];
  let total,why;
  if(cost>0){ total=5; why='SKIP: deposit/paid entry (hard rule). Any cost to enter is refused, whatever the prize.'; }
  else if(!(days>=0)){ total=0; why='SKIP: deadline passed.'; }
  else{
    const urg=days<=7?30:days<=14?24:days<=60?14:6;
    const prz=prize>=10000?30:prize>=1000?24:prize>=100?16:prize>0?6:0;
    const eff=prize>0?Math.min(20,prize/effort/50):(effort<=2?10:effort<=8?5:2);
    total=Math.min(100,Math.round((urg*w[0]+prz*w[1]+eff*w[2])/(w[0]+w[1]+w[2])*3+ev));
    const raw=total; if(ev<20) total=Math.min(total,64);
    why='urgency '+urg+' + prize '+prz+' + efficiency '+eff.toFixed(1)+' + evidence '+ev+(raw>total?' = '+raw+', capped at 64 until evidence content is verified':'')+' (deadline in '+days+'d)';
  }
  const verdict=total>=65?'DO':total>=40?'CHECK':'SKIP';
  sb('sb-score').textContent=total;
  const v=sb('sb-verdict'); v.textContent=verdict;
  v.style.background=verdict==='DO'?'var(--green)':verdict==='CHECK'?'var(--amber)':'var(--seal)';
  const t=sb('sb-title').value.trim();
  sb('sb-why').textContent=(t?t+': ':'')+why;
}
if(sb('sandbox-form')){ document.querySelectorAll('#sandbox-form input,#sandbox-form select').forEach(el=>el.addEventListener('input',sbScore)); sbScore(); }
"""


def _session_cookie(now=None):
    """Expiring HMAC session: a leaked cookie dies in 1h and reveals nothing
    about the token (not a bare hash of it)."""
    exp=int((now or time.time())+3600)
    sig=hmac.new(OWNER_TOKEN.encode(),f"warrant-owner:{exp}".encode(),hashlib.sha256).hexdigest()
    return f"{exp}.{sig}"
def _session_ok(cookie, now=None):
    if len(OWNER_TOKEN)<16 or not cookie or "." not in str(cookie): return False
    exp,_,sig=str(cookie).partition(".")
    try: exp_i=int(exp)
    except ValueError: return False
    if exp_i<=(now or time.time()) or exp_i>(now or time.time())+3660: return False
    want=hmac.new(OWNER_TOKEN.encode(),f"warrant-owner:{exp_i}".encode(),hashlib.sha256).hexdigest()
    return hmac.compare_digest(sig,want)
def authorised(q, ip="", cookie=""):
    if LOCAL_DEMO or _session_ok(cookie): return True
    if len(FAILED)>1000:  # bound memory under IP-spray
        cutoff=time.time()-3600
        for k in [k for k,v in FAILED.items() if v.get("until",0)<cutoff and v.get("n",0)==0]: del FAILED[k]
    rec=FAILED.setdefault(ip,{"n":0,"until":0})
    if time.time()<rec["until"]: return False
    ok=len(OWNER_TOKEN)>=16 and hmac.compare_digest(q.get("token",[""])[0], OWNER_TOKEN)
    if ok: rec["n"]=0
    if not ok:
        rec["n"]+=1
        if rec["n"]>=10: rec["until"]=time.time()+60; rec["n"]=0
    return ok

class H(BaseHTTPRequestHandler):
    server_version='Warrant'; sys_version=''; timeout=15
    def log_message(self,*a): pass
    def send_body(self, code, body, ctype):
        self.send_response(code); self.send_header("content-type",ctype)
        self.send_header("x-content-type-options","nosniff"); self.send_header("cache-control","no-cache"); self.send_header("referrer-policy","no-referrer")
        self.send_header("content-security-policy","default-src 'self'; script-src 'self'; style-src 'unsafe-inline'; img-src data:; form-action 'self'; frame-ancestors 'none'; base-uri 'none'; object-src 'none'")
        self.send_header("x-frame-options","DENY"); self.send_header("permissions-policy","camera=(), microphone=(), geolocation=(), payment=()")
        self.send_header("cross-origin-opener-policy","same-origin"); self.send_header("cross-origin-resource-policy","same-origin")
        self.send_header("strict-transport-security","max-age=31536000; includeSubDomains")
        self.send_header("content-length",str(len(body)))
        self.end_headers()
        if getattr(self,"_head_only",False): return
        self.wfile.write(body)
    def do_HEAD(self):
        self._head_only=True; self.do_GET()
    def do_GET(self):
        path = urlparse(self.path).path; full = load()
        owner = LOCAL_DEMO or _session_ok(self.headers.get("cookie","").split("warrant_owner=")[-1].split(";")[0] if "warrant_owner=" in self.headers.get("cookie","") else "") or (len(OWNER_TOKEN)>=16 and hmac.compare_digest(self.headers.get("x-owner-token",""),OWNER_TOKEN))
        s = full if owner else public_state(full)
        if path == "/health":
            return self.send_body(200, json.dumps({"ok":True,"audit_valid":verify_audit(full)}).encode(), "application/json")
        if path == "/api/brief":
            ranked, blocks = plan(s)
            body = json.dumps({"agent":"Warrant","agent_brief":agent_brief(s),"plan":blocks,
              "ranked":[{"title":c["title"],"score":sc,"why":why,"evidence":c["evidence"],"deadline":c["deadline"]} for (sc,why),c in ranked],
              "proof_packets":[proof_packet(s,c) for c in s["commitments"]],
              "plan_states":plan_states(s),
              "connectors":connectors(),"audit_events":len(s["audit"]),"audit_valid":verify_audit(s),"weights":s["weights"]},indent=1).encode()
            return self.send_body(200, body, "application/json")
        if path == "/api/evidence":
            return self.send_body(200, json.dumps(evidence_report(s),indent=1).encode(), "application/json")
        if path == "/api/mirror.json":
            return self.send_body(200, json.dumps(mirror_snapshot(s),indent=1).encode(), "application/json")
        if path == "/api/plan.ics":
            return self.send_body(200, plan_ics(s).encode(), "text/calendar; charset=utf-8")
        if path == "/api/brief.md":
            ranked, blocks = plan(s)
            lines=["# Warrant brief","",f"Audit events: {len(s['audit'])} · chain valid: {verify_audit(s)}",""]
            lines += [f"- {b['start']} ({b['mins']}m) {b['title']} — score {b['score']} — {b['evidence']}" for b in blocks] or ["- Nothing worth doing."]
            lines += ["","## Packets"]+[f"- {p['title']}: {p['score']}/100 {p['verdict']['label']}; evidence verified={p['evidence']['content_verified']}; uncertainty: {p['uncertainty'][0]}" for p in (proof_packet(s,c) for c in s["commitments"])]
            return self.send_body(200, ("\n".join(lines)+"\n").encode(), "text/markdown; charset=utf-8")
        if path == "/app.js": return self.send_body(200, APP_JS.encode(), "text/javascript; charset=utf-8")
        if path != "/": return self.send_body(404, b"not found", "text/plain")
        return self.send_body(200, page(s,owner=owner).encode(), "text/html; charset=utf-8")
    def do_POST(self):
        if LOCAL_DEMO:
            host=self.headers.get("host","")
            origin=self.headers.get("origin","")
            if host not in (f"127.0.0.1:{PORT}",f"localhost:{PORT}") or (origin and origin not in (f"http://127.0.0.1:{PORT}",f"http://localhost:{PORT}")):
                return self.send_body(403,b"local demo: bad host/origin","text/plain")
        path = urlparse(self.path).path
        try: n = int(self.headers.get("content-length",0) or 0)
        except ValueError: return self.send_body(400,b"bad content-length","text/plain")
        if n < 0: return self.send_body(400,b"bad content-length","text/plain")
        if n > 16384: return self.send_body(413, b"too large", "text/plain")
        q = parse_qs(self.rfile.read(n).decode(errors="replace"))
        cookie=self.headers.get("cookie","").split("warrant_owner=")[-1].split(";")[0] if "warrant_owner=" in self.headers.get("cookie","") else ""
        origin=self.headers.get("origin","")
        if origin and urlparse(origin).netloc != self.headers.get("host",""): return self.send_body(403,b"bad origin","text/plain")
        if not authorised(q, self.client_address[0] if self.client_address else "", cookie): return self.send_body(403, b"owner token required", "text/plain")
        if path == "/unlock":
            self.send_response(303); self.send_header("location","/")
            secure="; Secure" if self.headers.get("x-forwarded-proto")=="https" or not self.headers.get("host","").startswith(("127.0.0.1","localhost")) else ""
            self.send_header("set-cookie",f"warrant_owner={_session_cookie()}; HttpOnly; SameSite=Strict; Path=/; Max-Age=3600{secure}")
            self.end_headers(); return
        with LOCK:
         s = load()
         try:
            if path == "/decide":
                if not apply_decision(s, q.get("id",[""])[0], q.get("d",[""])[0]): return self.send_body(404,b"unknown id","text/plain")
            elif path == "/add": add_commitment(s, q)
            elif path == "/import-ics":
                r={"ok":True,"added":import_ics(s,q.get("ics",[""])[0])}; save(s)
                return self.send_body(200,json.dumps(r).encode(),"application/json")
            elif path == "/verify-evidence":
                r=verify_evidence(s, q.get("id",[""])[0]); save(s); return self.send_body(200 if r.get("ok") else 502,json.dumps(r).encode(),"application/json")
            elif path == "/import-github":
                r=import_github(s); save(s); return self.send_body(200 if r.get("ok") else 502,json.dumps(r).encode(),"application/json")
            elif path == "/sync-decision":
                r=sync_decision_issue(s, q.get("id",[""])[0]); return self.send_body(200 if r.get("ok") else 502,json.dumps(r).encode(),"application/json")
            elif path == "/publish":
                r=publish_plan(s); return self.send_body(200 if r.get("ok") else 502,json.dumps(r).encode(),"application/json")
            else: return self.send_body(404,b"not found","text/plain")
         except ValueError as ex: return self.send_body(400, str(ex)[:200].encode(), "text/plain")
         except Exception as ex: return self.send_body(500, f"internal error ({type(ex).__name__})".encode(), "text/plain")
         save(s)
        self.send_response(303); self.send_header("location","/"); self.end_headers()

if __name__ == "__main__":
    print(f"Warrant on :{PORT} local_demo={LOCAL_DEMO} owner_token={'set' if OWNER_TOKEN else 'unset'}", flush=True)
    ThreadingHTTPServer(("127.0.0.1" if LOCAL_DEMO else "0.0.0.0",PORT),H).serve_forever()
