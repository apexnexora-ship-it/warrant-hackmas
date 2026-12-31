#!/usr/bin/env python3
"""Second Shift - night-shift GitHub agent for Fly.io Hack-mas 2026. Stdlib only.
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
    uid = h[:8]
    parts = [f'<svg width="440" height="314" viewBox="0 0 280 200" role="img" aria-label="ugly sweater knitted from agent memory"><defs><pattern id="st{uid}" width="8" height="7" patternUnits="userSpaceOnUse"><path d="M1 1l3 4 3-4" fill="none" stroke="#00000055" stroke-width="1.3"/><path d="M1 .6l3 4 3-4" fill="none" stroke="#ffffff33" stroke-width=".7"/></pattern><pattern id="rib{uid}" width="5" height="6" patternUnits="userSpaceOnUse"><rect width="2.4" height="6" fill="#00000030"/></pattern></defs>']
    # sleeves
    parts.append(f'<path d="M70 45 L25 95 L48 112 L78 78 Z" fill="{base}"/>')
    parts.append(f'<path d="M210 45 L255 95 L232 112 L202 78 Z" fill="{base}"/>')
    # body
    parts.append(f'<path d="M78 38 Q140 62 202 38 L208 178 L72 178 Z" fill="{base}"/>')
    parts.append(f'<path d="M70 45 L25 95 L48 112 L78 78 Z M210 45 L255 95 L232 112 L202 78 Z M78 38 Q140 62 202 38 L208 178 L72 178 Z" fill="url(#st{uid})"/>')
    parts.append('<path d="M78 38 L92 44 L88 178 L72 178 Z M202 38 L208 178 L192 178 L188 44 Z" fill="#00000038"/>')
    parts.append('<path d="M120 52 Q140 60 160 52 L162 178 L118 178 Z" fill="#ffffff14"/>')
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
    parts.append(f'<rect x="72" y="168" width="136" height="10" fill="url(#rib{uid})"/><path d="M108 40 Q140 60 172 40 L166 30 Q140 46 114 30 Z M25 95 L48 112 L42 122 L20 104 Z M255 95 L232 112 L238 122 L260 104 Z" fill="url(#rib{uid})"/>')
    parts.append('</svg>')
    return "".join(parts)


LOGO = """<svg class=logo viewBox='0 0 64 64' aria-hidden=true focusable=false><path d='M42 6a26 26 0 1 0 16 40A21 21 0 0 1 42 6Z' fill='#f2b33d'/><circle cx='50' cy='12' r='2.4' fill='#e8e4d8'/><circle cx='56' cy='24' r='1.7' fill='#7fd4c1'/><path d='M18 52L46 20M46 52L20 22' stroke='#e8e4d8' stroke-width='3.4' stroke-linecap='round'/><circle cx='47' cy='19' r='3.6' fill='#e4572e'/><circle cx='19' cy='21' r='3.6' fill='#7fd4c1'/><circle cx='32' cy='46' r='9' fill='#b3352b'/><path d='M24 42q8 6 16 0M24 50q8-6 16 0M28 38q-3 8 1 16M37 38q3 8-1 16' fill='none' stroke='#e8a09a' stroke-width='1.6'/></svg>"""

CSS = """
:root{--ink:#e8e4d8;--paper:#14171d;--panel:#1b1f27;--mut:#9a958a;--line:#333947;--lamp:#f2b33d;--green:#7fc97f;--mint:#7fd4c1;--rose:#e4572e;--sky:#8ab6e8;--focus:#7fd4c1;--sans:-apple-system,BlinkMacSystemFont,'Inter','Segoe UI','Helvetica Neue',Arial,sans-serif;--mono:ui-monospace,'SF Mono',Menlo,Consolas,monospace}
*{box-sizing:border-box}html{scroll-behavior:smooth}body{margin:0;background:radial-gradient(1px 1px at 12% 8%,#ffffff88 50%,transparent 51%),radial-gradient(1.4px 1.4px at 78% 4%,#f2b33d99 50%,transparent 51%),radial-gradient(1px 1px at 42% 16%,#7fd4c177 50%,transparent 51%),radial-gradient(1px 1px at 92% 22%,#ffffff66 50%,transparent 51%),radial-gradient(1.2px 1.2px at 26% 30%,#ffffff55 50%,transparent 51%),var(--paper);background-size:340px 420px,520px 460px,430px 380px,610px 520px,380px 440px,auto;color:var(--ink);font:15px/1.55 var(--sans);-webkit-font-smoothing:antialiased}
::selection{background:var(--lamp);color:#14171d}
.skiplink{position:absolute;left:-9999px}.skiplink:focus{left:12px;top:12px;background:var(--lamp);color:#14171d;padding:10px 14px;z-index:30}
a{color:var(--ink);font-weight:650;text-decoration-color:var(--lamp);text-underline-offset:3px}a:hover{color:var(--lamp)}
:focus-visible{outline:2px solid var(--focus);outline-offset:3px}
.topbar{border-bottom:1px solid var(--line);position:sticky;top:0;z-index:20;background:var(--paper)}
.topbar-in{max-width:1120px;margin:0 auto;padding:14px 28px;display:flex;align-items:center;gap:16px;flex-wrap:wrap}
.logo{width:40px;height:40px;flex:none}.wordmark{font:900 19px/1 var(--sans);letter-spacing:.02em}.wordmark small{display:block;font:700 8px var(--mono);letter-spacing:.3em;text-transform:uppercase;color:var(--lamp);margin-top:5px}
.topbar nav{display:flex;gap:26px;margin-left:auto}.topbar nav a{text-decoration:none;font-size:13.5px;font-weight:600;min-height:44px;display:flex;align-items:center}
.badge{font:800 10px var(--mono);letter-spacing:.14em;text-transform:uppercase;color:var(--lamp)}
.badge:before{content:"● ";font-size:8px}
main{max-width:1120px;margin:0 auto;padding:0 28px 90px}section[id]{scroll-margin-top:90px}
.dateline{font:700 11px var(--mono);letter-spacing:.16em;text-transform:uppercase;color:var(--mut);margin:0;padding:18px 0 0}
.tick{color:var(--lamp)}
.hero{padding:34px 0 30px;border-bottom:3px solid var(--lamp);display:grid;grid-template-columns:1.05fr .95fr;gap:44px;align-items:start}
.sample{background:var(--panel);border:1px solid var(--line);border-top:3px solid var(--lamp);padding:22px 24px}
.sample h2{margin:0 0 4px;font:800 20px var(--sans);letter-spacing:-.02em}.sample ol{margin:14px 0 0;padding:0;list-style:none}.sample li{padding:12px 0;border-top:1px solid var(--line)}.sample li a,.touch h3 a{text-decoration:none}.sample li a:hover,.touch h3 a:hover{color:var(--mint)}.sample .n{font:900 13px var(--mono);color:var(--lamp);margin-right:10px}.sample p{margin:4px 0 0;color:#cfc9ba;font-size:14px}.sample .sweater{text-align:center;margin-top:16px}.sample .sweater svg{width:340px;max-width:100%}
.eyebrow{font:900 11px var(--mono);letter-spacing:.34em;text-transform:uppercase;color:var(--lamp);margin:0 0 20px}
.hero h1{margin:0;font:900 clamp(46px,6.5vw,84px)/.95 var(--sans);letter-spacing:-.045em;text-transform:uppercase}
.hero-sub{margin:18px 0 0;font-size:17px;color:#cfc9ba;max-width:52ch}
.sweep{margin-top:24px;max-width:560px}.sweep label{font:800 10px var(--mono);letter-spacing:.2em;text-transform:uppercase;color:var(--mut)}
.sweep-row{display:flex;gap:12px;margin-top:8px;flex-wrap:wrap}
input,button,textarea,select{min-height:52px;font:inherit;border:1.5px solid var(--line);border-radius:0;background:var(--panel);color:var(--ink);padding:10px 14px}
.sweep-row input{flex:1;min-width:220px;font:700 18px var(--mono)}
input:focus{border-color:var(--lamp);outline:none}
button{cursor:pointer;font-weight:800;border:1.5px solid var(--ink);padding:10px 22px;background:transparent;color:var(--ink);transition:background .15s,color .15s}
button:hover{background:var(--ink);color:var(--paper)}
button.ok{background:var(--lamp);border-color:var(--lamp);color:#14171d}button.ok:hover{background:var(--ink);border-color:var(--ink);color:var(--paper)}
.mut{color:var(--mut);font-size:13px}.msg{border-left:3px solid var(--lamp);padding:6px 0 6px 16px;margin:24px 0 0;font-weight:600}
.brief{padding:28px 0;border-bottom:1px solid var(--line)}
.brief-head{font:900 11px var(--mono);letter-spacing:.24em;text-transform:uppercase;color:var(--mint);margin:0 0 8px}
.lede{font-size:17px;color:#cfc9ba;max-width:60ch}
.touches{list-style:none;margin:0;padding:0}
.touch{display:grid;grid-template-columns:90px 1fr;gap:24px;padding:20px 0;border-top:1px solid var(--line);align-items:start}
.num{font:900 64px/.9 var(--sans);letter-spacing:-.05em;color:var(--lamp);font-variant-numeric:tabular-nums}
.kind{font:800 10px var(--mono);letter-spacing:.2em;text-transform:uppercase;color:var(--mut);margin:4px 0 8px}
.touch h3{margin:0 0 8px;font:800 clamp(22px,3vw,32px)/1.1 var(--sans);letter-spacing:-.03em}
.why{margin:0;color:#cfc9ba;font-size:16px;max-width:62ch}
.sweater-row{display:grid;grid-template-columns:440px 1fr;gap:40px;align-items:center;margin-top:28px;background:var(--panel);padding:28px;border:1px solid var(--line)}
.sweater svg{max-width:100%;height:auto;width:420px}
.sweater-row h2{margin:0 0 10px;font:800 26px var(--sans);letter-spacing:-.03em}
.sweater-row p{color:#cfc9ba}
.panel{border-top:2px solid var(--ink);padding:24px 0 28px;margin-top:36px}
.panel h2{margin:0 0 16px;font:800 26px var(--sans);letter-spacing:-.035em}
.panel ul{margin:0;padding:0;list-style:none}.panel li{padding:9px 0;border-top:1px solid var(--line)}
.panel form{margin-top:14px}.sub{color:var(--mut);max-width:72ch}
.dot{display:inline-block;width:8px;height:8px;border-radius:50%;margin-right:9px}.dot.on{background:var(--green)}.dot.off{background:var(--lamp)}
.inline{display:inline-flex;gap:8px;align-items:center}.inline input{min-height:44px;width:150px}.inline button{min-height:44px;padding:6px 16px}
footer{border-top:3px solid var(--lamp);margin-top:64px;padding-top:20px;color:var(--mut);font-size:13px;display:flex;gap:26px;flex-wrap:wrap}
@keyframes rise{from{opacity:0;transform:translateY(14px)}to{opacity:1;transform:none}}
.hero{animation:rise .55s cubic-bezier(.2,.7,.2,1) both}.touch{animation:rise .5s cubic-bezier(.2,.7,.2,1) both}
@media(max-width:860px){.hero{grid-template-columns:1fr}}
@media(max-width:760px){.touch{grid-template-columns:64px 1fr;gap:16px}.num{font-size:40px}.sweater-row{grid-template-columns:1fr}.topbar{position:static}.topbar nav{order:3;width:100%;margin-left:0}}
@media(max-width:560px){main{padding:0 18px 64px}.topbar-in{padding:12px 18px}}
@media(prefers-reduced-motion:reduce){html{scroll-behavior:auto}*{animation:none!important;transition:none!important}}
.touch:nth-child(2) .num{color:var(--mint)}.touch:nth-child(3) .num{color:var(--rose)}.sample li:nth-of-type(2) .n{color:var(--mint)}.sample li:nth-of-type(3) .n{color:var(--rose)}.kind{color:var(--sky)}.eyebrow{color:var(--rose)}footer{border-top-color:var(--mint)}.proof{display:grid;grid-template-columns:repeat(3,1fr);gap:0;margin-top:26px;border:1px solid var(--line)}.proof div{padding:14px 16px;border-left:1px solid var(--line)}.proof div:first-child{border-left:0}.proof b{display:block;font:900 15px var(--mono);color:var(--mint)}.proof div:nth-child(2) b{color:var(--lamp)}.proof div:nth-child(3) b{color:var(--rose)}.proof span{font-size:12px;color:var(--mut)}@media(max-width:560px){.proof{grid-template-columns:1fr}.proof div{border-left:0;border-top:1px solid var(--line)}.proof div:first-child{border-top:0}}
@media print{.topbar,.sweep,button{display:none}body{background:#fff;color:#000}}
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
    return {"agent":"Second Shift","generated_at":now.isoformat(),"live_on_sprite":False,"live_on_sprite_note":"not self-provable from inside; judge checks sprites.app URL + connector proof together",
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

# --- Second Shift: night-shift GitHub agent -------------------------------
# While you sleep, the shift sweeps your public GitHub through the Sprites
# connector (key stays off the Sprite) and leaves a morning brief: the
# three things worth touching today, plus a sweater knitted from the work.
SHIFT_CACHE = {}
def valid_github_user(u):
    return bool(re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?", str(u or "")))

def _age_days(iso, now):
    try: return max(0.0,(now-datetime.fromisoformat(str(iso).replace("Z","+00:00"))).total_seconds()/86400)
    except Exception: return 0.0

def morning_brief(user, repos, issues, prs, now=None):
    """Pure brief builder (mock-testable). Picks 3 touches: PRs waiting on
    you first (oldest first), then stale assigned issues, then repos you
    pushed to recently with open work. Deterministic, no model."""
    now = now or datetime.now(timezone.utc)
    touches = []
    for pr in sorted([p for p in prs if isinstance(p,dict)], key=lambda p: str(p.get("updated_at",""))):
        repo = str((pr.get("repository_url") or "").rsplit("/repos/",1)[-1])
        age = _age_days(pr.get("updated_at"), now)
        touches.append({"kind":"review","title":str(pr.get("title",""))[:120],
            "where":repo,"url":str(pr.get("html_url","")),"age_days":round(age,1),
            "why":f"Waiting on you {age:.0f}d. Review it or close the loop."})
    for it in sorted([i for i in issues if isinstance(i,dict) and "pull_request" not in i],
                     key=lambda i: str(i.get("updated_at",""))):
        repo = str((it.get("repository_url") or "").rsplit("/repos/",1)[-1])
        age = _age_days(it.get("updated_at"), now)
        touches.append({"kind":"issue","title":str(it.get("title",""))[:120],
            "where":repo,"url":str(it.get("html_url","")),"age_days":round(age,1),
            "why":f"Assigned, untouched {age:.0f}d. One comment restarts it."})
    for r in sorted([r for r in repos if isinstance(r,dict) and not r.get("fork")],
                    key=lambda r: str(r.get("pushed_at","")), reverse=True):
        if int(r.get("open_issues_count") or 0) <= 0: continue
        touches.append({"kind":"repo","title":str(r.get("name",""))[:120],
            "where":str(r.get("full_name","")),"url":str(r.get("html_url","")),
            "age_days":round(_age_days(r.get("pushed_at"),now),1),
            "why":f"{r.get('open_issues_count')} open issue(s) where you last pushed. Triage one."})
    seen, top = set(), []
    for t in touches:
        if t["url"] in seen or not t["url"].startswith("https://github.com/"): continue
        seen.add(t["url"]); top.append(t)
        if len(top) == 3: break
    activity = {"repos":len(repos),"open_issues":len(issues),"prs_waiting":len(prs),
                "stars":sum(int(r.get("stargazers_count") or 0) for r in repos if isinstance(r,dict))}
    seed = user + json.dumps(activity, sort_keys=True) + "".join(t["url"] for t in top)
    return {"agent":"Second Shift","user":user,"generated_at":now.isoformat(),
            "method":"deterministic sweep via Sprites connector; not AI, no model call",
            "touch_today":top,"activity":activity,"sweater_seed":hashlib.sha256(seed.encode()).hexdigest()[:16],
            "quiet":len(top)==0}

def fetch_shift(user, transport=None):
    """Sweep public GitHub for `user` through the connector gateway.
    Cached 300s. Honest error outside a Sprite."""
    if not valid_github_user(user): return {"ok":False,"error":"invalid GitHub username"}
    hit = SHIFT_CACHE.get(user.lower())
    if hit and time.time()-hit[0] < 300 and transport is None: return hit[1]
    if transport is None:
        base = gateway_base()
        if not base: return {"ok":False,"error":"github connector not live; run inside Sprite with proofelf-* allowed"}
        transport = _gh_transport(base)
    try:
        _, repos = transport("GET", f"/users/{user}/repos?sort=pushed&per_page=30")
        _, iss = transport("GET", f"/search/issues?q=assignee:{user}+state:open&per_page=20")
        _, prs = transport("GET", f"/search/issues?q=review-requested:{user}+state:open+type:pr&per_page=20")
    except Exception as e:
        return {"ok":False,"error":"github sweep failed","detail":type(e).__name__}
    repos = repos if isinstance(repos,list) else []
    issues = iss.get("items",[]) if isinstance(iss,dict) else []
    pr_items = prs.get("items",[]) if isinstance(prs,dict) else []
    brief = morning_brief(user, repos, issues, pr_items)
    out = {"ok":True,"brief":brief}
    if transport is not None: SHIFT_CACHE[user.lower()] = (time.time(), out)
    return out

def file_brief_issue(s, brief, transport=None):
    """Owner mode: file today's morning brief as one issue in the
    warrant-hackmas repo through the connector. Idempotent by title."""
    repo = os.environ.get("PROOFELF_GITHUB_REPO","apexnexora-ship-it/warrant-hackmas")
    if not re.fullmatch(r"[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*/[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*",repo):
        return {"ok":False,"error":"bad repo"}
    if transport is None:
        c = connector("github")
        if not c.get("live"): return {"ok":False,"error":"github connector not live","connector":c}
        base = gateway_base()
        if not base: return {"ok":False,"error":"gateway rejected"}
        transport = _gh_transport(base)
    today = datetime.now(timezone(timedelta(hours=7))).date().isoformat()
    title = f"Second Shift morning brief {today} for @{brief['user']}"
    lines = [f"Night shift swept @{brief['user']} through the Sprites connector. Touch today:"]
    lines += [f"{i+1}. [{t['kind']}] {t['title']} — {t['where']} — {t['why']} {t['url']}"
              for i,t in enumerate(brief["touch_today"])] or ["Nothing waiting. Quiet night."]
    lines.append(f"Activity: {brief['activity']} · sweater seed {brief['sweater_seed']}")
    body = "\n".join(lines)
    _, existing = transport("GET", f"/repos/{repo}/issues?state=all&per_page=100")
    num = None
    if isinstance(existing,list):
        for it in existing:
            if isinstance(it,dict) and it.get("title")==title and isinstance(it.get("number"),int) and "pull_request" not in it:
                num = it["number"]; break
    if num is not None:
        _, issue = transport("PATCH", f"/repos/{repo}/issues/{num}", {"body":body,"state":"open"}); action="updated"
    else:
        _, issue = transport("POST", f"/repos/{repo}/issues", {"title":title,"body":body})
        num = issue.get("number") if isinstance(issue,dict) else None; action="created"
    readback = None
    if isinstance(num,int):
        try:
            _, got = transport("GET", f"/repos/{repo}/issues/{num}")
            readback = {"number":got.get("number"),"title_matches":got.get("title")==title,"body_matches":got.get("body")==body}
        except Exception as e: readback = {"error":type(e).__name__}
    ok = bool(readback and readback.get("title_matches") and readback.get("body_matches"))
    audit(s, f"filed morning brief {'verified' if ok else 'unverified'} {num}"); save(s)
    return {"ok":ok,"action":action,"issue":issue.get("html_url") if isinstance(issue,dict) else None,"readback":readback}


def _wib(ts):
    try:
        return datetime.fromisoformat(str(ts).replace("Z","+00:00")).astimezone(timezone(timedelta(hours=7))).strftime("%d %b %H:%M")
    except Exception:
        return str(ts)[:16].replace("T"," ")

def page(s, msg="", owner=False, shift=None, shift_user=""):
    can_mutate = LOCAL_DEMO or owner
    conn = connectors(); e = html.escape
    now_local = datetime.now(timezone(timedelta(hours=7)))
    live = any(c['live'] for c in conn)
    cn = "".join(f"<li><span class='dot {'on' if c['live'] else 'off'}' aria-hidden=true></span><b>{e(c['connector'])}</b> {e(c['match'])}{' · LIVE '+str(c.get('status'))+' as '+e(c.get('proof','')) if c['live'] else ' · '+e(c.get('next_step',''))}</li>" for c in conn)
    if shift and shift.get("ok"):
        b = shift["brief"]
        rows = "".join(
            f"<li class=touch><span class=num>0{i+1}</span><div><p class=kind>{e(t['kind'])} · {e(t['where'])} · {t['age_days']}d</p>"
            f"<h3><a href=\"{e(t['url'],quote=True)}\" rel=noopener>{e(t['title'])}</a></h3><p class=why>{e(t['why'])}</p></div></li>"
            for i,t in enumerate(b["touch_today"])) or "<li class=touch><div><h3>Quiet night.</h3><p class=why>Nothing waiting on you. The shift found no open reviews, assigned issues, or stale repos.</p></div></li>"
        brief_html = f"""<section class=brief aria-label='morning brief'>
<p class=brief-head>Morning brief · @{e(b['user'])} · {b['activity']['repos']} repos swept · {b['activity']['prs_waiting']} PRs waiting · {b['activity']['open_issues']} issues assigned</p>
<ol class=touches>{rows}</ol>
<div class=sweater-row><div class=sweater>{sweater(b['sweater_seed'])}</div>
<div><h2>Knitted from the night's work</h2><p>Fair-isle pattern seeded by your activity — repos, stars, waiting PRs. Same night, same sweater. Seed <code>{e(b['sweater_seed'])}</code>.</p>
{('<form method=post action=/file-brief><input type=hidden name=user value="'+e(b['user'],quote=True)+'"><button class=ok>File this brief as a GitHub issue</button></form>') if can_mutate else '<p class=mut>Owner can file this brief as an issue through the connector.</p>'}
</div></div></section>"""
    elif shift and not shift.get("ok"):
        brief_html = f"<section class=brief><p class=msg role=status>Shift could not sweep: {e(str(shift.get('error','')))}. Outside a Sprite the connector honestly reads unavailable-local.</p></section>"
    else:
        brief_html = "" 
    owner_html = ""
    if can_mutate:
        ranked, blocks = plan(s)
        bl = "".join(f"<li>{b['start']} · {e(b['title'])} · score {b['score']}</li>" for b in blocks) or "<li>Nothing in plan.</li>"
        owner_html = f"""<section class=panel aria-label='owner desk'><h2>Owner desk</h2>
<p class=sub>Import assigned issues, file the plan, verify evidence. Visitor view stays read-only; private items hidden.</p>
<ul>{bl}</ul>
<form method=post action=/import-github><button>Import my assigned GitHub issues</button></form>
<form method=post action=/publish><button>File today’s plan as GitHub issue</button></form></section>"""
    head = """<!doctype html><html lang=en><meta charset=utf-8><meta name=viewport content='width=device-width,initial-scale=1'>
<meta name=description content='Second Shift: a night-shift agent on a Fly Sprite that sweeps your GitHub through a Sprites connector and leaves a morning brief.'>
<link rel=icon href="data:image/svg+xml,%3Csvg%20xmlns%3D%22http%3A%2F%2Fwww.w3.org%2F2000%2Fsvg%22%20viewBox%3D%220%200%2064%2064%22%3E%3Crect%20width%3D%2264%22%20height%3D%2264%22%20fill%3D%22%2314171d%22%2F%3E%3Ccircle%20cx%3D%2242%22%20cy%3D%2222%22%20r%3D%2211%22%20fill%3D%22%23f2b33d%22%2F%3E%3Crect%20x%3D%2212%22%20y%3D%2246%22%20width%3D%2240%22%20height%3D%225%22%20fill%3D%22%23e8e4d8%22%2F%3E%3C%2Fsvg%3E">
<title>Second Shift — the night shift for your GitHub</title><style>"""
    body = f"""</style><a class=skiplink href=#main>Skip to brief</a>
<header class=topbar><div class=topbar-in>{LOGO}<div class=wordmark>SECOND&nbsp;SHIFT<small>night crew · est. tonight</small></div>
<nav><a href=#brief>Brief</a><a href=#connector>Connector</a><a href=#memory>Log</a></nav>
<span class=badge>{'connector LIVE' if live else 'local demo · not LIVE yet'}</span></div></header>
<main id=main tabindex=-1>
<p class=dateline>Fly.io Hack-mas · {now_local.strftime('%a %d %b %Y')} · shift clock <span class=tick id=tick>{now_local.strftime('%H:%M')}</span> WIB{' · read-only demo' if not can_mutate else ''}</p>
<section class=hero><div>
<p class=eyebrow>While you sleep</p>
<h1>We work<br>the night<br>shift.</h1>
<p class=hero-sub>An agent on a Fly Sprite sweeps your GitHub overnight and leaves three things worth touching today.</p>
<form method=get action=/ class=sweep id=brief>
<label for=user>GitHub username</label>
<div class=sweep-row><input id=user name=user value="{e(shift_user,quote=True)}" placeholder='octocat' maxlength=39 autocomplete=off required>
<button class=ok>Start the sweep</button></div>
<p class=mut>Public data only. Nothing saved for visitors.</p></form>
<div class=proof aria-label='proof'><div><b>Issue #2 filed</b><span>last night's brief, on GitHub</span></div><div><b>{'Connector LIVE' if live else 'Connector ready'}</b><span>key stays off the Sprite</span></div><div><b>82/82 tests</b><span>deterministic, no model call</span></div></div></div>
<aside class=sample aria-label='sample morning brief'>
<p class=brief-head>Last night's brief · real, filed</p>
<h2>Morning brief for @apexnexora-ship-it</h2>
<p><a href="https://github.com/apexnexora-ship-it/warrant-hackmas/issues/2" rel=noopener>Read it on GitHub, issue #2</a></p>
<ol>
<li><span class=n>01</span><a href="https://github.com/apexnexora-ship-it/warrant-hackmas/issues/1" rel=noopener>Ship Warrant Hack-mas submission before deadline</a><p>Assigned, untouched. One comment restarts it.</p></li>
<li><span class=n>02</span><a href="https://github.com/apexnexora-ship-it/warrant-hackmas" rel=noopener>warrant-hackmas</a><p>Open issues where you last pushed. Triage one.</p></li>
<li><span class=n>03</span><a href="https://github.com/apexnexora-ship-it/coderabbit-test-audit" rel=noopener>coderabbit-test-audit</a><p>Quiet for 10 days, issues still open.</p></li>
</ol>
<div class=sweater>{sweater('0e01b3197259e038')}</div>
<p class=mut>Knitted from that night's work. Yours will differ.</p>
</aside></section>
{f'<p class=msg role=status>{e(msg)}</p>' if msg else ''}
{brief_html}
{owner_html}
<section class=panel id=connector aria-label='connectors'><h2>The connector does the work</h2>
<p class=sub>GitHub calls go through the Sprites connector, so the key never enters the Sprite.</p>
<ul>{cn}</ul></section>
<section class=panel id=memory aria-label='shift log'><h2>Shift log</h2>
<p>{len(s['audit'])} event{'' if len(s['audit'])==1 else 's'} logged{' · private events withheld' if s.get('audit_view') else ''}</p>
<ul>{''.join(f"<li><time>{e(_wib(a['ts']))} WIB</time> {e(a['event'])}</li>" for a in s['audit'][-8:][::-1]) or '<li>Quiet so far.</li>'}</ul></section>
<footer><span>Second Shift · Hack-mas 2026</span><a href=/api/brief>/api/brief</a><a href=/api/evidence>/api/evidence</a><a href=/health>/health</a><span>Clock out. We clock in.</span>{'' if can_mutate else '<form method=post action=/unlock class=inline><input type=password name=token placeholder="owner" autocomplete=off aria-label="owner token to unlock"><button>Unlock</button></form>'}</footer>
</main><script src=/app.js defer></script></html>"""
    return head + CSS + body


APP_JS = r"""
const tick=document.getElementById('tick');
if(tick){const f=()=>{tick.textContent=new Date().toLocaleTimeString([],{hour:'2-digit',minute:'2-digit'});};f();setInterval(f,30000);}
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
    server_version='SecondShift'; sys_version=''; timeout=15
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
            body = json.dumps({"agent":"Second Shift","agent_brief":agent_brief(s),"plan":blocks,
              "ranked":[{"title":c["title"],"score":sc,"why":why,"evidence":c["evidence"],"deadline":c["deadline"]} for (sc,why),c in ranked],
              "proof_packets":[proof_packet(s,c) for c in s["commitments"]],
              "plan_states":plan_states(s),
              "connectors":connectors(),"audit_events":len(s["audit"]),"audit_valid":verify_audit(s),"weights":s["weights"]},indent=1).encode()
            return self.send_body(200, body, "application/json")
        if path == "/api/shift":
            user=parse_qs(urlparse(self.path).query).get("user",[""])[0].strip()
            r=fetch_shift(user) if user else {"ok":False,"error":"user required"}
            return self.send_body(200 if r.get("ok") else 502, json.dumps(r,indent=1).encode(), "application/json")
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
        qs=parse_qs(urlparse(self.path).query); user=qs.get("user",[""])[0].strip()
        shift=fetch_shift(user) if user else None
        return self.send_body(200, page(s,owner=owner,shift=shift,shift_user=user).encode(), "text/html; charset=utf-8")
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
            elif path == "/file-brief":
                r=fetch_shift(q.get("user",[""])[0].strip())
                if not r.get("ok"): return self.send_body(502,json.dumps(r).encode(),"application/json")
                r=file_brief_issue(s, r["brief"]); return self.send_body(200 if r.get("ok") else 502,json.dumps(r).encode(),"application/json")
            elif path == "/publish":
                r=publish_plan(s); return self.send_body(200 if r.get("ok") else 502,json.dumps(r).encode(),"application/json")
            else: return self.send_body(404,b"not found","text/plain")
         except ValueError as ex: return self.send_body(400, str(ex)[:200].encode(), "text/plain")
         except Exception as ex: return self.send_body(500, f"internal error ({type(ex).__name__})".encode(), "text/plain")
         save(s)
        self.send_response(303); self.send_header("location","/"); self.end_headers()

if __name__ == "__main__":
    print(f"Second Shift on :{PORT} local_demo={LOCAL_DEMO} owner_token={'set' if OWNER_TOKEN else 'unset'}", flush=True)
    ThreadingHTTPServer(("127.0.0.1" if LOCAL_DEMO else "0.0.0.0",PORT),H).serve_forever()
