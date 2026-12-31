import copy, os, sys, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
os.environ["PROOFELF_DATA"] = "/tmp/proofelf-test-state.json"
from datetime import datetime, timezone
import agent
from agent import score, plan, connector, connectors, SEED, apply_decision, add_commitment, verify_audit, page, import_issues, import_github
W={"urgency":1,"prize":1,"efficiency":1}
now=datetime(2026,12,30,tzinfo=timezone.utc)
class TC1(unittest.TestCase):
    def test_deposit_trap(self):
        s,why=score(SEED["commitments"][2],W,now); self.assertEqual(s,5); self.assertIn("SKIP",why)
    def test_hackmas_gas(self): self.assertEqual(score(SEED["commitments"][0],W,now)[0],64)  # unverified cap: no GAS
    def test_urgency_monotonic(self):
        c=dict(SEED["commitments"][0]); c["deadline"]="2026-12-31T00:00:00+00:00"
        self.assertGreaterEqual(score(c,W,now)[0], score(SEED["commitments"][0],W,now)[0]-10)
    def test_no_evidence_loses(self):
        c=dict(SEED["commitments"][0]); c["evidence"]=""
        self.assertLess(score(c,W,now)[0], score(SEED["commitments"][0],W,now)[0])
    def test_plan_excludes_trap(self):
        _,b=plan(copy.deepcopy(SEED),now); self.assertTrue(b); self.assertTrue(all("memecoin" not in x["title"] for x in b))
    def test_connector_honest(self):
        r=connector("github"); self.assertFalse(r["live"]); self.assertIn("next_step",r)
    def test_github_only(self): self.assertEqual([c["connector"] for c in connectors()],["github"])
    def test_safe_deadline(self): self.assertEqual(SEED["commitments"][0]["deadline"],"2027-01-01T14:00:00+07:00")
    def test_decision_audit(self):
        s=copy.deepcopy(SEED); self.assertTrue(apply_decision(s,"trap","skip")); self.assertTrue(verify_audit(s))
        s["audit"][0]["event"]="tampered"; self.assertFalse(verify_audit(s))
    def test_add_validation(self):
        s=copy.deepcopy(SEED)
        c=add_commitment(s,{"title":["<script>x</script>"],"deadline":["2027-01-01T00:00:00+07:00"],"prize":["100"],"effort_h":["1"],"cost":["0"],"evidence":["https://fly.io/hackmas/"]})
        self.assertIn(c,s["commitments"]); self.assertNotIn("<script>x</script>",page(s))
        with self.assertRaises(ValueError): add_commitment(s,{"title":["x"],"deadline":["2027-01-01"],"evidence":["javascript:alert(1)"]})
    def test_weights_bounded(self):
        s=copy.deepcopy(SEED)
        for _ in range(50): apply_decision(s,"hackmas","approve")
        self.assertLessEqual(s["weights"]["prize"],1.5)
if __name__=="__main__": unittest.main()
class TC2(unittest.TestCase):
    def test_nan_rejected(self):
        s=copy.deepcopy(SEED)
        with self.assertRaises(ValueError): add_commitment(s,{"title":["x"],"deadline":["2027-01-01T00:00:00+07:00"],"prize":["nan"],"effort_h":["1"],"cost":["nan"],"evidence":["https://fly.io/hackmas/"]})
    def test_score_capped_100(self):
        self.assertLessEqual(score(SEED["commitments"][1],{"urgency":1.5,"prize":1.5,"efficiency":1.5},now)[0],100)
    def test_fake_evidence_no_points(self):
        c=dict(SEED["commitments"][0]); c["evidence"]="https://"
        self.assertLess(score(c,W,now)[0],score(SEED["commitments"][0],W,now)[0])
    def test_approve_keeps_in_plan(self):
        s=copy.deepcopy(SEED); apply_decision(s,"hackmas","approve")
        self.assertTrue(any(b["title"]=="Fly.io Hack-mas submission" for b in plan(s,now)[1]))

class TC3(unittest.TestCase):
    def test_import_issues_load_bearing(self):
        s=copy.deepcopy(SEED); issues=[{"id":1,"title":"Fix login","html_url":"https://github.com/a/b/issues/1"},{"id":1,"title":"dup","html_url":"https://github.com/a/b/issues/1"},{"id":2,"title":"evil","html_url":"https://evil.example/x"}]
        self.assertEqual(import_issues(s,issues,now),1); self.assertEqual(import_issues(s,issues,now),0)
        self.assertTrue(any(c["id"]=="gh-1" for c in s["commitments"])); self.assertTrue(verify_audit(s))
    def test_import_github_honest_local(self):
        r=import_github(copy.deepcopy(SEED)); self.assertFalse(r["ok"])
    def test_memory_panel_visible(self):
        # One-screen page: log lives behind footer link, audit stays in state.
        s=copy.deepcopy(SEED); apply_decision(s,"trap","skip")
        self.assertTrue(any("decision skip trap" in a["event"] for a in s["audit"]))
        h=page(s); self.assertIn("href=/api/brief>log",h); self.assertNotIn("Shift log",h)

class TC4(unittest.TestCase):
    def test_fake_example_evidence_no_points(self):
        c=dict(SEED["commitments"][0]); c["evidence"]="https://totally-fake.example/claim"
        self.assertLess(score(c,W,now)[0],score(SEED["commitments"][0],W,now)[0])
    def test_import_skips_pr_no_invented_urgency(self):
        s=copy.deepcopy(SEED); self.assertEqual(import_issues(s,[{"id":9,"title":"PR","html_url":"https://github.com/a/b/pull/9","pull_request":{}}],now),0)
        import_issues(s,[{"id":10,"title":"Issue","html_url":"https://github.com/a/b/issues/10"}],now)
        c=[x for x in s["commitments"] if x["id"]=="gh-10"][0]; self.assertLess(score(c,W,now)[0],50)

class TC5(unittest.TestCase):
    def test_breakdown_consistent(self):
        from agent import breakdown
        for c in SEED["commitments"]:
            self.assertEqual(breakdown(c,W,now)["total"], score(c,W,now)[0])
        self.assertEqual(breakdown(SEED["commitments"][2],W,now)["verdict"],"SKIP")
    def test_countdown_and_flags(self):
        from agent import _countdown,_flags
        self.assertIn("left",_countdown(SEED["commitments"][0],now))
        self.assertIn("paid entry",_flags(SEED["commitments"][2],now))
        self.assertIn("no evidence",_flags(SEED["commitments"][2],now))
    def test_page_design_contract(self):
        h=page(copy.deepcopy(SEED))
        for marker in ("Skip to brief","aria-label","prefers-reduced-motion","@media print","Second Shift","We work","Start the sweep","rel=icon","read-only demo"):
            self.assertIn(marker,h)
        self.assertIn("<script src=/app.js",h); self.assertNotIn("<script>",h); self.assertNotIn("linear-gradient",h)
    def test_no_sweater(self):
        h=page(copy.deepcopy(SEED)); self.assertNotIn("sweater",h.lower()); self.assertNotIn("knitted",h.lower()); self.assertIn("things flagged",h)

class TC6(unittest.TestCase):
    def test_approved_trap_never_in_plan(self):
        s=copy.deepcopy(SEED); apply_decision(s,"trap","approve")
        self.assertTrue(all("memecoin" not in b["title"] for b in plan(s,now)[1]))
    def test_decision_idempotent_no_spam(self):
        s=copy.deepcopy(SEED)
        for _ in range(5): apply_decision(s,"trap","skip")
        self.assertEqual(len(s["audit"]),1); self.assertEqual(len(s["approvals"]),1)
    def test_import_open_not_autoapproved(self):
        s=copy.deepcopy(SEED); import_issues(s,[{"id":11,"title":"Issue","html_url":"https://github.com/a/b/issues/11","milestone":{"due_on":"2027-02-01T00:00:00Z"}}],now)
        c=[x for x in s["commitments"] if x["id"]=="gh-11"][0]
        self.assertEqual(c["status"],"open"); self.assertTrue(c["deadline"].endswith("+00:00"))
    def test_ip_evidence_no_points(self):
        c=dict(SEED["commitments"][0]); c["evidence"]="https://127.0.0.1/admin"
        self.assertLess(score(c,W,now)[0],score(SEED["commitments"][0],W,now)[0])

class TC7(unittest.TestCase):
    def test_proof_packet_uncertainty_visible(self):
        from agent import proof_packet
        s=copy.deepcopy(SEED); pk=proof_packet(s,s["commitments"][0],now)
        self.assertFalse(pk["evidence"]["content_verified"]); self.assertTrue(pk["evidence"]["form_valid"])
        self.assertTrue(any("not fetched" in u for u in pk["uncertainty"]))
        self.assertTrue(any("ambiguous" in u for u in pk["uncertainty"]))
        self.assertIn("approve itself sends nothing",pk["approval_gate"]["external_action"]); self.assertIn("Publish",pk["approval_gate"]["external_action"])
        trap=proof_packet(s,s["commitments"][2],now)
        self.assertEqual(trap["verdict"]["code"],"SKIP"); self.assertFalse(trap["evidence"]["form_valid"])
    def test_plan_states_tokens_not_colour_alone(self):
        from agent import plan_states
        s=copy.deepcopy(SEED); st={p["id"]:p["state"] for p in plan_states(s,now)}
        self.assertEqual(st["trap"]["code"],"blocked"); self.assertIn("BLOCKED",st["trap"]["label"])
        self.assertTrue(all(p["symbol"] and p["label"] for p in st.values()))
        apply_decision(s,"trap","skip")
        st={p["id"]:p["state"] for p in plan_states(s,now)}; self.assertEqual(st["trap"]["code"],"skipped")
    def test_page_packet_and_states(self):
        h=page(copy.deepcopy(SEED))
        for m in ("Second Shift","not LIVE yet","morning brief","things flagged","connector"):
            self.assertIn(m,h.lower() if m.islower() else h)
class TC8(unittest.TestCase):
    def test_packet_ip_evidence_consistent(self):
        from agent import proof_packet
        s=copy.deepcopy(SEED); c=dict(s["commitments"][0]); c["evidence"]="https://127.0.0.1/admin"
        pk=proof_packet(s,c,now); self.assertFalse(pk["evidence"]["form_valid"]); self.assertEqual(pk["evidence"]["points"],0)
    def test_fake_evidence_needs_evidence_state(self):
        from agent import plan_states
        s=copy.deepcopy(SEED); s["commitments"].append({**s["commitments"][0],"id":"fake","evidence":"https://totally-fake.example/claim"})
        self.assertEqual([p for p in plan_states(s,now) if p["id"]=="fake"][0]["state"]["code"],"needs-evidence")
    def test_duplicate_title_states_by_id(self):
        from agent import plan_states
        s=copy.deepcopy(SEED)
        for i in range(6): s["commitments"].append({**s["commitments"][0],"id":f"dup{i}"})
        q=[p for p in plan_states(s,now) if p["state"]["code"]=="queued"]
        self.assertLess(len(q),7)
class TC9(unittest.TestCase):
    def test_form_only_evidence_capped(self):
        from agent import _evidence_points
        self.assertEqual(_evidence_points(SEED["commitments"][0]),8)
    def test_verify_evidence_receipt_full_points(self):
        from agent import verify_evidence,_evidence_points,proof_packet
        s=copy.deepcopy(SEED)
        r=verify_evidence(s,"hackmas",fetcher=lambda u:(200,b"<title>Hack-mas 2026</title>body","text/html"))
        self.assertTrue(r["ok"]); c=s["commitments"][0]
        self.assertEqual(_evidence_points(c),20)
        pk=proof_packet(s,c,now); self.assertTrue(pk["evidence"]["content_verified"])
        self.assertEqual(pk["evidence"]["receipt"]["title"],"Hack-mas 2026")
        self.assertGreaterEqual(score(c,W,now)[0],80)
    def test_verify_rejects_non200_and_fake(self):
        from agent import verify_evidence
        s=copy.deepcopy(SEED)
        self.assertFalse(verify_evidence(s,"hackmas",fetcher=lambda u:(404,b"no","text/html"))["ok"])
        self.assertFalse(verify_evidence(s,"trap",fetcher=lambda u:(200,b"x","text/html"))["ok"])
    def test_verified_receipt_url_bound(self):
        from agent import verify_evidence,_evidence_points
        s=copy.deepcopy(SEED); verify_evidence(s,"hackmas",fetcher=lambda u:(200,b"<title>x</title>","text/html"))
        s["commitments"][0]["evidence"]="https://fly.io/other/"
        self.assertEqual(_evidence_points(s["commitments"][0]),8)

class TC10(unittest.TestCase):
    def test_bad_port_no_crash(self):
        from agent import _evidence_form_valid
        self.assertFalse(_evidence_form_valid("https://evil.com:99999/x"))
    def test_forged_stale_receipt_no_points(self):
        from agent import _evidence_points
        c=copy.deepcopy(SEED["commitments"][0])
        c["evidence_verified"]={"url":c["evidence"],"status":200,"sha256":"a"*64,"checked_at":"2020-01-01T00:00:00+00:00","bytes":10,"truncated":False}
        self.assertEqual(_evidence_points(c),8)
    def test_plan_only_approved(self):
        _,b=plan(copy.deepcopy(SEED),now); self.assertEqual([x["id"] for x in b],["hackmas"])  # urgent work owns today; far-future Nebius gets 0 minutes
    def test_gaming_capped_unverified(self):
        c={**SEED["commitments"][0],"prize":10000000,"effort_h":0.25,"evidence":"https://scam-prize.example.com/x"}
        self.assertLessEqual(score(c,W,now)[0],64)
    def test_learning_no_cycle_farm(self):
        s=copy.deepcopy(SEED)
        for _ in range(10):
            apply_decision(s,"nebius","skip"); apply_decision(s,"nebius","reopen")
        self.assertLessEqual(s["weights"]["efficiency"],1.06)
    def test_import_issue_scorable(self):
        s=copy.deepcopy(SEED); import_issues(s,[{"id":1,"title":"fix bug","html_url":"https://github.com/a/b/issues/1"}],now)
        c=[x for x in s["commitments"] if x["id"]=="gh-1"][0]
        self.assertGreaterEqual(score(c,W,now)[0],40)

class TC11(unittest.TestCase):
    def test_evidence_relevance(self):
        from agent import evidence_relevance, proof_packet
        from datetime import datetime, timezone
        c=dict(SEED["commitments"][0])
        c["evidence_verified"]={"url":c["evidence"],"status":200,"sha256":"a"*64,"bytes":100,"truncated":False,"title":"Cooking recipes daily","checked_at":datetime.now(timezone.utc).isoformat()}
        r=evidence_relevance(c); self.assertIsNotNone(r)
        self.assertFalse(r["relevant"]); self.assertTrue(any("relevance weak" in u for u in proof_packet(copy.deepcopy(SEED),c)["uncertainty"]))
        self.assertLessEqual(score(c,W)[0],64)  # irrelevant receipt cannot reach GAS
    def test_plan_ics(self):
        from agent import plan_ics
        ics=plan_ics(copy.deepcopy(SEED),now)
        self.assertIn("BEGIN:VCALENDAR",ics); self.assertIn("Hack-mas",ics)

class TestEvidenceMirror(unittest.TestCase):
    def test_evidence_honest_local(self):
        s=copy.deepcopy(SEED); r=agent.evidence_report(s)
        self.assertFalse(r["live_on_sprite"])
        self.assertEqual(r["hackmas_primary"]["prizes_usd"]["grand"],2500)
        self.assertTrue(any(c["claim"].startswith("paid-entry") and c["proven"] for c in r["claims"]))
    def test_mirror_not_runtime(self):
        m=agent.mirror_snapshot(copy.deepcopy(SEED))
        self.assertFalse(m["mirror"]["runtime"])
        self.assertIn("does not satisfy",m["mirror"]["note"])


class TC12(unittest.TestCase):
    def test_plan_deadline_pressure(self):
        _,b=plan(copy.deepcopy(SEED),now)
        self.assertGreaterEqual(b[0]["mins"],120); self.assertEqual([x["id"] for x in b],["hackmas"])
        later=datetime(2027,1,20,tzinfo=timezone.utc)  # Hack-mas past; Nebius seed is open, so still no minutes until approved
        _,b2=plan(copy.deepcopy(SEED),later); self.assertEqual(b2,[])
        s2=copy.deepcopy(SEED); apply_decision(s2,"nebius","approve")
        _,b3=plan(s2,later); self.assertEqual([x["id"] for x in b3],["nebius"])
    def test_kitchen_headline_not_relevant(self):
        from agent import evidence_relevance
        from datetime import datetime as _dt, timezone as _tz
        c=dict(SEED["commitments"][0])
        c["evidence_verified"]={"url":c["evidence"],"status":200,"sha256":"a"*64,"bytes":100,"truncated":False,"title":"Hack your kitchen gadgets","checked_at":_dt.now(_tz.utc).isoformat()}
        self.assertFalse(evidence_relevance(c)["relevant"]); self.assertLessEqual(score(c,W,now)[0],64)
        c["evidence_verified"]["title"]="Hack-mas 2026"
        self.assertTrue(evidence_relevance(c)["relevant"]); self.assertEqual(score(c,W,now)[0],82)
    def test_publish_idempotent_and_closed_loop(self):
        import os as _os
        _os.environ["PROOFELF_GITHUB_REPO"]="o/r"
        calls=[]; store={}
        def transport(method,path,payload=None):
            calls.append((method,path))
            if method=="GET" and "issues?state=all" in path: return 200,list(store.values())
            if method=="POST": store[7]={"number":7,"title":payload["title"],"body":payload["body"],"state":"open","html_url":"https://github.com/o/r/issues/7"}; return 201,store[7]
            if method=="PATCH" and path.endswith("/issues/7"): store[7].update(payload); return 200,store[7]
            if method=="GET" and path.endswith("/issues/7"): return 200,store[7]
            raise AssertionError((method,path))
        s=copy.deepcopy(SEED)
        r1=agent.publish_plan(s,transport=transport); r2=agent.publish_plan(s,transport=transport)
        self.assertTrue(r1["ok"] and r2["ok"]); self.assertEqual(r2["action"],"updated")
        self.assertEqual(sum(1 for m,_ in calls if m=="POST"),1)
        # closed loop on imported issue
        agent.import_issues(s,[{"id":5,"title":"Fix","html_url":"https://github.com/o/r/issues/5"}],now)
        store[5]={"number":5,"state":"open"}; comments=[]
        def t2(method,path,payload=None):
            if "/comments" in path:
                if method=="GET": return 200,list(comments)
                if method=="POST": comments.append({"id":1,"body":payload["body"]}); return 201,comments[-1]
                if method=="PATCH": comments[0]["body"]=payload["body"]; return 200,comments[0]
            if method=="PATCH": store[5].update(payload); return 200,store[5]
            return 200,store[5]
        apply_decision(s,"gh-5","skip")
        self.assertTrue(agent.sync_decision_issue(s,"gh-5",transport=t2)["ok"]); self.assertEqual(store[5]["state"],"closed")
        self.assertEqual(agent.sync_decision_issue(s,"gh-5",transport=t2)["action"],"already-synced")
    def test_public_state_seed_only(self):
        s=copy.deepcopy(SEED); agent.import_issues(s,[{"id":9,"title":"Private thing","html_url":"https://github.com/o/r/issues/9"}],now)
        pub=agent.public_state(s)
        self.assertNotIn("Private thing",str(pub)); self.assertEqual({c["id"] for c in pub["commitments"]},{"hackmas","nebius","trap"})

class TC13(unittest.TestCase):
    def test_generic_words_not_relevant(self):
        from agent import evidence_relevance
        from datetime import datetime as _dt, timezone as _tz
        c=dict(SEED["commitments"][0])
        c["evidence_verified"]={"url":c["evidence"],"status":200,"sha256":"a"*64,"bytes":100,"truncated":False,"title":"Cooking Fly Hack recipes","checked_at":_dt.now(_tz.utc).isoformat()}
        self.assertFalse(evidence_relevance(c)["relevant"]); self.assertLessEqual(score(c,W,now)[0],64)
    def test_public_audit_chain_valid(self):
        s=copy.deepcopy(SEED); apply_decision(s,"trap","skip")
        agent.import_issues(s,[{"id":3,"title":"Private","html_url":"https://github.com/o/r/issues/3"}],now)
        apply_decision(s,"hackmas","skip")
        self.assertTrue(verify_audit(agent.public_state(s)))
    def test_sync_stale_shortcut_readback(self):
        s=copy.deepcopy(SEED); agent.import_issues(s,[{"id":5,"title":"Fix","html_url":"https://github.com/o/r/issues/5"}],now)
        apply_decision(s,"gh-5","skip"); store={5:{"number":5,"state":"closed"}}; comments=[]
        def t(method,path,payload=None):
            if "/comments" in path:
                if method=="GET": return 200,list(comments)
                if method=="POST": comments.append({"id":1,"body":payload["body"]}); return 201,comments[-1]
                if method=="PATCH": comments[0]["body"]=payload["body"]; return 200,comments[0]
            if method=="PATCH": store[5].update(payload); return 200,store[5]
            return 200,store[5]
        self.assertTrue(agent.sync_decision_issue(s,"gh-5",transport=t)["ok"])
        store[5]["state"]="open"  # reopened outside Warrant
        r=agent.sync_decision_issue(s,"gh-5",transport=t)
        self.assertEqual(r["action"],"synced"); self.assertEqual(store[5]["state"],"closed")

class TC14(unittest.TestCase):
    def test_publish_refuses_wrong_stored_issue(self):
        import os as _os; _os.environ["PROOFELF_GITHUB_REPO"]="o/r"
        from datetime import datetime as _dt, timezone as _tz, timedelta as _td
        s=copy.deepcopy(SEED); today=_dt.now(_tz(_td(hours=7))).date().isoformat()
        s["github_sync"]={"plan_issue":{"date":today,"repo":"o/r","number":99}}
        calls=[]
        def t(method,path,payload=None):
            calls.append(method); return 200,{"number":99,"title":"Someone else","state":"closed"}
        self.assertFalse(agent.publish_plan(s,transport=t)["ok"]); self.assertNotIn("PATCH",calls)
    def test_sync_requires_decision(self):
        s=copy.deepcopy(SEED); agent.import_issues(s,[{"id":5,"title":"Fix","html_url":"https://github.com/o/r/issues/5"}],now)
        self.assertFalse(agent.sync_decision_issue(s,"gh-5",transport=lambda *a: (200,{"number":5,"state":"open"}))["ok"])

class TC15(unittest.TestCase):
    def test_state_schema_rejects_crash_shapes(self):
        for bad in ({"approvals":"x"},{"github_sync":"x"},{"approvals":[{"id":1}]}):
            s=copy.deepcopy(SEED); s.update(bad); self.assertFalse(agent._valid_state(s))
    def test_persistence_roundtrip_private_mode(self):
        import tempfile, stat as _stat
        old=agent.DATA
        with tempfile.TemporaryDirectory() as d:
            agent.DATA=agent.Path(d)/"state.json"
            try:
                s=copy.deepcopy(SEED); apply_decision(s,"trap","skip"); agent.save(s)
                self.assertEqual(_stat.S_IMODE(agent.DATA.stat().st_mode),0o600)
                s2=agent.load(); self.assertEqual(s2["commitments"][2]["status"],"skipped")
                self.assertTrue(verify_audit(s2))
                agent.DATA.write_text("{corrupt"); agent.load()
                self.assertTrue(list(agent.Path(d).glob("state.corrupt-*.json")))
            finally: agent.DATA=old
    def test_recall_similar_decisions(self):
        s=copy.deepcopy(SEED)
        apply_decision(s,"nebius","skip")
        c={**s["commitments"][1],"id":"other","title":"Other big prize"}
        r=agent.recall(s,c,now); self.assertEqual(r["counts"]["skip"],1); self.assertIn("last was skip",r["text"])
        self.assertEqual(agent.recall(s,s["commitments"][1],now)["similar"],0)  # own excluded
    def test_done_out_of_plan_and_syncs_completed(self):
        s=copy.deepcopy(SEED); apply_decision(s,"hackmas","done")
        self.assertNotIn("hackmas",[b["id"] for b in plan(s,now)[1]])
        self.assertEqual([p for p in agent.plan_states(s,now) if p["id"]=="hackmas"][0]["state"]["code"],"done")
    def test_feasibility_flag(self):
        c={**SEED["commitments"][0],"effort_h":100,"deadline":"2026-12-31T00:00:00+00:00"}
        self.assertFalse(agent.feasibility(c,now)["feasible"])
        self.assertTrue(any("m/day" in f for f in agent._flags(c,now)))
    def test_evidence_body_meta_relevance(self):
        s=copy.deepcopy(SEED)
        body=b"<html><head><title>Welcome</title><meta name='description' content='Fly.io Hack-mas rules and prizes'></head><body>hack mas submission deadline</body></html>"
        r=agent.verify_evidence(s,"hackmas",fetcher=lambda u:(200,body,"text/html"))
        self.assertTrue(r["ok"]); self.assertTrue(agent.evidence_relevance(s["commitments"][0])["relevant"])
        self.assertEqual(agent._evidence_points(s["commitments"][0]),20)
        # stuffed single word in body, unrelated head: not relevant
        s2=copy.deepcopy(SEED)
        agent.verify_evidence(s2,"hackmas",fetcher=lambda u:(200,b"<title>Cooking</title>" + b"hack "*50,"text/html"))
        self.assertFalse(agent.evidence_relevance(s2["commitments"][0])["relevant"])
    def test_verify_fetch_failure_clean(self):
        r=agent.verify_evidence(copy.deepcopy(SEED),"hackmas",fetcher=lambda u:(_ for _ in ()).throw(OSError("secret path")))
        self.assertFalse(r["ok"]); self.assertNotIn("secret",str(r))
    def test_import_update_labels_closed(self):
        s=copy.deepcopy(SEED)
        iss=[{"id":7,"title":"Fix","html_url":"https://github.com/o/r/issues/7","labels":[{"name":"effort:5h"},{"name":"prize:$500"}]}]
        self.assertEqual(import_issues(s,iss,now),1)
        c=[x for x in s["commitments"] if x["id"]=="gh-7"][0]
        self.assertEqual((c["effort_h"],c["prize"]),(5.0,500.0)); self.assertEqual(c["source"]["repo"],"o/r")
        apply_decision(s,"gh-7","approve")
        iss[0].update({"title":"Fix urgently","state":"closed"})
        self.assertEqual(import_issues(s,iss,now),0)
        self.assertEqual(c["title"],"GitHub: Fix urgently"); self.assertEqual(c["status"],"skipped")
        self.assertEqual(import_issues(s,[{"id":8,"title":"Old closed","html_url":"https://github.com/o/r/issues/8","state":"closed"}],now),0)
    def test_import_github_mock_pagination(self):
        s=copy.deepcopy(SEED); pages={1:[{"id":i,"title":f"I{i}","html_url":f"https://github.com/o/r/issues/{i}"} for i in range(20)],
                                      2:[{"id":99,"title":"Last","html_url":"https://github.com/o/r/issues/99"}]}
        def t(method,path,payload=None):
            return 200,pages[int(path.rsplit("page=",1)[1])]
        r=agent.import_github(s,transport=t); self.assertTrue(r["ok"]); self.assertEqual(r["added"],21)
    def test_import_ics_dedupe(self):
        s=copy.deepcopy(SEED)
        ics=("BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:abc@x\r\nSUMMARY:Grant deadline\r\n"
             "DTSTART:20270110T020000Z\r\nURL:https://fly.io/hackmas/\r\nEND:VEVENT\r\nEND:VCALENDAR")
        self.assertEqual(agent.import_ics(s,ics,now),1); self.assertEqual(agent.import_ics(s,ics,now),0)
        c=[x for x in s["commitments"] if x["id"].startswith("ics-")][0]
        self.assertEqual(c["deadline"],"2027-01-10T02:00:00+00:00")
    def test_session_cookie_expiry(self):
        old=agent.OWNER_TOKEN; agent.OWNER_TOKEN="t"*24
        try:
            ck=agent._session_cookie(now=1000)
            self.assertTrue(agent._session_ok(ck,now=2000))
            self.assertFalse(agent._session_ok(ck,now=1000+7200))
            self.assertFalse(agent._session_ok(ck[:-2]+"00",now=2000))
            import hashlib as _h
            self.assertFalse(agent._session_ok(_h.sha256(agent.OWNER_TOKEN.encode()).hexdigest(),now=2000))
        finally: agent.OWNER_TOKEN=old
    def test_sync_comment_single_marker(self):
        s=copy.deepcopy(SEED); import_issues(s,[{"id":5,"title":"Fix","html_url":"https://github.com/o/r/issues/5"}],now)
        store={"number":5,"state":"open"}; comments=[]
        def t(method,path,payload=None):
            if "/comments" in path:
                if method=="GET": return 200,list(comments)
                if method=="POST": comments.append({"id":1,"body":payload["body"]}); return 201,comments[-1]
                comments[0]["body"]=payload["body"]; return 200,comments[0]
            if method=="PATCH": store.update(payload); return 200,store
            return 200,store
        apply_decision(s,"gh-5","approve")
        self.assertTrue(agent.sync_decision_issue(s,"gh-5",transport=t)["ok"])
        apply_decision(s,"gh-5","skip")
        r=agent.sync_decision_issue(s,"gh-5",transport=t)
        self.assertTrue(r["ok"]); self.assertEqual(len(comments),1); self.assertIn("skipped",comments[0]["body"])
        self.assertEqual(agent.sync_decision_issue(s,"gh-5",transport=t)["action"],"already-synced")
    def test_add_duplicate_rejected(self):
        s=copy.deepcopy(SEED)
        f={"title":["Hack-mas"],"deadline":["2027-01-01T00:00:00+07:00"],"evidence":["https://fly.io/hackmas/"]}
        add_commitment(s,f)
        with self.assertRaises(ValueError): add_commitment(s,f)


class TC16(unittest.TestCase):
    def test_seed_nebius_open_waits_oracle(self):
        by={c["id"]:c for c in SEED["commitments"]}
        self.assertEqual(by["nebius"]["status"],"open")  # README/demo: waits, no minutes today
        self.assertEqual([score(by[i],W,now)[0] for i in ("hackmas","nebius","trap")],[64,54,5])
        self.assertEqual(SEED["audit"],[]); self.assertEqual(SEED["approvals"],[])
        self.assertEqual([b["id"] for b in plan(copy.deepcopy(SEED),now)[1]],["hackmas"])
        st={p["id"]:p["state"]["code"] for p in agent.plan_states(copy.deepcopy(SEED),now)}
        self.assertEqual(st["nebius"],"awaiting-approval")
    def test_badge_connector_live_only(self):
        h=page(copy.deepcopy(SEED))
        self.assertIn("local demo · not LIVE yet",h); self.assertNotIn("live on Sprite",h)
        old=agent.connectors
        agent.connectors=lambda:[{"connector":"github","match":"gateway","live":True,"status":200,"proof":"owner"}]
        try: h2=page(copy.deepcopy(SEED),owner=True)
        finally: agent.connectors=old
        self.assertIn("connector LIVE",h2); self.assertNotIn("live on Sprite",h2)
    def test_visitor_read_only_owner_full(self):
        v=page(copy.deepcopy(SEED))
        self.assertIn("read-only demo",v); self.assertEqual(v.count("action=/unlock"),1); self.assertEqual(v.count("name=token"),1)
        for act in ("/decide","/add","/import-github","/publish","/file-brief"):
            self.assertNotIn("action="+act,v)
        o=page(copy.deepcopy(SEED),owner=True)
        self.assertNotIn("action=/unlock",o)
        for act in ("/import-github","/publish"):
            self.assertIn(act,o)
    def test_receipt_forgeable_by_state_writer_caveat(self):
        s=copy.deepcopy(SEED); pk=agent.proof_packet(s,s["commitments"][0],now)
        self.assertTrue(any("forge" in u and "write the state file" in u and "not independent attestation" in u
                            for u in pk["uncertainty"]))
        root=os.path.join(os.path.dirname(__file__),"..")
        readme=open(os.path.join(root,"README.md")).read()
        self.assertIn("can forge",readme); self.assertIn("write the state file",readme)
        self.assertIn("not independent",readme)
    def test_publish_whitelist_docs(self):
        root=os.path.join(os.path.dirname(__file__),"..")
        pub=open(os.path.join(root,"PUBLISH.md")).read()
        gi=open(os.path.join(root,".gitignore")).read()
        for f in ("agent.py","README.md","LICENSE","PUBLISH.md","DEMO-SILENT.md","demo-captions.srt",
                  "logo.svg","favicon.svg","tests/test_agent.py","remotion/package.json",
                  "remotion/tsconfig.json","remotion/src/index.tsx","remotion/src/WarrantDemo.tsx",".gitignore"):
            self.assertIn("`"+f+"`",pub); self.assertTrue(os.path.exists(os.path.join(root,f)),f)
        for internal in ("AUDIT.md","WIN-PLAN.md","SUBMIT-DRAFT.md","DEPLOY.md","DESIGN-","RESEARCH.md",
                         "preview-","mirror.json","proofelf-hackmas.tar.gz","data/"):
            self.assertIn(internal,pub); self.assertIn(internal,gi)
        self.assertIn("\n*\n",gi)  # default-deny, whitelist re-allow only
        for doc in ("README.md","DEMO-SILENT.md"):
            text=open(os.path.join(root,doc)).read()
            self.assertNotIn("DEPLOY.md",text); self.assertNotIn("SUBMIT-DRAFT.md",text)

class TestAgentBrief(unittest.TestCase):
    def test_brief_shape_and_trap(self):
        ab=agent.agent_brief(copy.deepcopy(SEED),now)
        self.assertEqual(ab["today_decision"]["id"],"hackmas")
        self.assertEqual(ab["nearest_deadline"]["id"],"hackmas")
        self.assertEqual([t["id"] for t in ab["traps_rejected"]],["trap"])
        self.assertEqual(ab["traps_rejected"][0]["score"],5)
        self.assertIn("not AI",ab["method"]); self.assertTrue(ab["next_actions"])
    def test_stale_evidence_over_24h(self):
        s=copy.deepcopy(SEED)
        s["commitments"][0]["evidence_verified"]={"url":s["commitments"][0]["evidence"],"status":200,
          "sha256":"a"*64,"bytes":100,"truncated":False,"title":"Fly Hack-mas","content_type":"text/html",
          "meta":"","heading":"","keywords":[],"checked_at":"2026-12-28T00:00:00+00:00"}
        ab=agent.agent_brief(s,now)
        self.assertEqual([x["id"] for x in ab["stale_evidence"]],["hackmas"])
        self.assertGreater(ab["stale_evidence"][0]["age_hours"],24)
        s["commitments"][0]["evidence_verified"]["checked_at"]="2026-12-29T12:00:00+00:00"
        self.assertEqual(agent.agent_brief(s,now)["stale_evidence"],[])
    def test_panel_rendered(self):
        h=page(copy.deepcopy(SEED))
        self.assertIn("Second Shift",h); self.assertIn("night",h); self.assertIn("sweep",h)

class TestSecondShift(unittest.TestCase):
    def _data(self):
        repos=[{"name":"alpha","full_name":"octo/alpha","html_url":"https://github.com/octo/alpha","open_issues_count":3,"stargazers_count":10,"pushed_at":"2026-12-29T00:00:00Z","fork":False}]
        issues=[{"title":"Old bug","html_url":"https://github.com/octo/alpha/issues/2","repository_url":"https://api.github.com/repos/octo/alpha","updated_at":"2026-12-20T00:00:00Z"}]
        prs=[{"title":"Review me","html_url":"https://github.com/octo/alpha/pull/5","repository_url":"https://api.github.com/repos/octo/alpha","updated_at":"2026-12-25T00:00:00Z"}]
        return repos,issues,prs
    def test_morning_brief_three_touches(self):
        repos,issues,prs=self._data()
        b=agent.morning_brief("octo",repos,issues,prs,now)
        self.assertEqual([t["kind"] for t in b["touch_today"]],["review","issue","repo"])
        self.assertEqual(b["activity"],{"repos":1,"open_issues":1,"prs_waiting":1,"stars":10}); self.assertNotIn("sweater_seed",b)
        self.assertIn("not AI",b["method"])
    def test_fetch_shift_mock_and_invalid(self):
        repos,issues,prs=self._data()
        def tr(method,path,payload=None):
            if "/repos?" in path: return 200,repos
            if "review-requested" in path: return 200,{"items":prs}
            return 200,{"items":issues}
        r=agent.fetch_shift("octo",transport=tr)
        self.assertTrue(r["ok"]); self.assertEqual(len(r["brief"]["touch_today"]),3)
        self.assertFalse(agent.fetch_shift("bad user!",transport=tr)["ok"])
        self.assertFalse(agent.valid_github_user("-octo")); self.assertTrue(agent.valid_github_user("octo-cat"))
    def test_brief_page_and_file_issue(self):
        repos,issues,prs=self._data()
        b=agent.morning_brief("octo",repos,issues,prs,now)
        h=page(copy.deepcopy(SEED),shift={"ok":True,"brief":b},shift_user="octo",owner=True)
        self.assertIn("Morning brief",h); self.assertIn("Review me",h); self.assertIn("repos swept",h); self.assertNotIn("Knitted",h); self.assertIn("/file-brief",h)
        store={}
        def tr(method,path,payload=None):
            if method=="GET" and "issues?state=all" in path: return 200,list(store.values())
            if method=="POST": store[1]={"number":1,"title":payload["title"],"body":payload["body"],"html_url":"https://github.com/apexnexora-ship-it/warrant-hackmas/issues/1"}; return 201,store[1]
            if method=="PATCH": store[1].update(payload); return 200,store[1]
            return 200,store[1]
        s=copy.deepcopy(SEED)
        r1=agent.file_brief_issue(s,b,transport=tr); r2=agent.file_brief_issue(s,b,transport=tr)
        self.assertTrue(r1["ok"] and r2["ok"]); self.assertEqual(r2["action"],"updated"); self.assertEqual(len(store),1)
