"""AETHER backend, Phase 1 foundation + Phase 3 memory + Phase 5 delegation records.
Owner sign-in, SQLite schema, append-only audit log, health check, owner-approved memory,
approval inbox, task records, Stop All, provider-independent chat gateway.
Secrets come from environment variables only. Nothing here talks to Hermes: delegation is recorded
as 'blocked: not connected' until a verified connector exists."""
import base64, hashlib, hmac, json, os, secrets, sqlite3, time
from typing import Optional
from fastapi import Depends, FastAPI, Header, HTTPException
from pydantic import BaseModel
import httpx
from fastapi.responses import Response

DB_PATH = os.environ.get("AETHER_DB", "aether.db")
SECRET = os.environ.get("AETHER_SECRET") or secrets.token_hex(32)  # set AETHER_SECRET in production so sessions survive restarts
SESSION_SECONDS = 60 * 60 * 24 * 7
app = FastAPI(title="AETHER", version="0.3.0")
from fastapi.middleware.cors import CORSMiddleware
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"], allow_credentials=False)

SCHEMA = """
CREATE TABLE IF NOT EXISTS owner(id INTEGER PRIMARY KEY CHECK(id=1), salt TEXT, hash TEXT, created REAL);
CREATE TABLE IF NOT EXISTS devices(id TEXT PRIMARY KEY, name TEXT, kind TEXT, created REAL, revoked INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, actor TEXT, action TEXT, target TEXT, approved_by TEXT, result TEXT, detail TEXT);
CREATE TABLE IF NOT EXISTS memory(id INTEGER PRIMARY KEY AUTOINCREMENT, kind TEXT, text TEXT, source TEXT, confidence TEXT, pinned INTEGER DEFAULT 0, archived INTEGER DEFAULT 0, created REAL);
CREATE TABLE IF NOT EXISTS proposals(id INTEGER PRIMARY KEY AUTOINCREMENT, kind TEXT, payload TEXT, status TEXT DEFAULT 'pending', created REAL);
CREATE TABLE IF NOT EXISTS tasks(id INTEGER PRIMARY KEY AUTOINCREMENT, title TEXT, agent TEXT, state TEXT, detail TEXT, created REAL, updated REAL);
CREATE TABLE IF NOT EXISTS notes(id INTEGER PRIMARY KEY AUTOINCREMENT, kind TEXT, text TEXT, due REAL, done INTEGER DEFAULT 0, created REAL);
CREATE TABLE IF NOT EXISTS items(id INTEGER PRIMARY KEY AUTOINCREMENT, kind TEXT, name TEXT, body TEXT, created REAL);
CREATE TABLE IF NOT EXISTS messages(id INTEGER PRIMARY KEY AUTOINCREMENT, conv TEXT, role TEXT, text TEXT, ts REAL);
"""
MEMORY_KINDS = {"personal", "project", "conversation", "long_term"}
TASK_STATES = {"pending", "queued", "running", "waiting_for_input", "completed", "failed", "cancelled", "blocked"}

DATABASE_URL = os.environ.get("DATABASE_URL", "")

class _Cur:
    def __init__(self, cur, lastrowid=None): self.cur = cur; self.lastrowid = lastrowid; self.rowcount = cur.rowcount
    def fetchone(self): return self.cur.fetchone()
    def fetchall(self): return self.cur.fetchall()
    def __iter__(self): return iter(self.cur.fetchall())

class _PG:
    """Thin adapter so the same SQL runs on Postgres (persistent) or SQLite (tests, local)."""
    def __init__(self, conn): self.c = conn
    def execute(self, sql, params=()):
        sql = sql.replace("?", "%s")
        cur = self.c.cursor()
        is_ins = sql.lstrip().upper().startswith("INSERT")
        if is_ins and "RETURNING" not in sql.upper() and not sql.lstrip().upper().startswith("INSERT INTO DEVICES"): sql += " RETURNING id"
        cur.execute(sql, tuple(params))
        lid = None
        if is_ins and "RETURNING id" in sql:
            row = cur.fetchone(); lid = row["id"] if row else None
        return _Cur(cur, lid)
    def commit(self): self.c.commit()
    def close(self): self.c.close()

def db():
    if DATABASE_URL:
        import psycopg
        from psycopg.rows import dict_row
        conn = psycopg.connect(DATABASE_URL, row_factory=dict_row, autocommit=False)
        pg = _PG(conn)
        for stmt in SCHEMA.replace("INTEGER PRIMARY KEY AUTOINCREMENT", "SERIAL PRIMARY KEY").replace(" REAL", " DOUBLE PRECISION").split(";"):
            if stmt.strip(): conn.execute(stmt)
        conn.commit(); return pg
    c = sqlite3.connect(DB_PATH); c.row_factory = sqlite3.Row; c.executescript(SCHEMA); return c

def audit(c, actor, action, target="", approved_by="", result="ok", detail=""):
    c.execute("INSERT INTO audit(ts,actor,action,target,approved_by,result,detail) VALUES(?,?,?,?,?,?,?)", (time.time(), actor, action, target, approved_by, result, detail)); c.commit()

def _hash(pw, salt): return hashlib.pbkdf2_hmac("sha256", pw.encode(), bytes.fromhex(salt), 200_000).hex()
def _sign(p: str) -> str: return hmac.new(SECRET.encode(), p.encode(), hashlib.sha256).hexdigest()
def make_token(device_id: str, ttl: Optional[int] = None) -> str:
    body = base64.urlsafe_b64encode(json.dumps({"d": device_id, "e": int(time.time()) + (ttl or SESSION_SECONDS)}).encode()).decode()
    return body + "." + _sign(body)
def owner(authorization: Optional[str] = Header(None)):
    if not authorization or not authorization.startswith("Bearer "): raise HTTPException(401, "Sign in required")
    tok = authorization[7:]
    try: body, sig = tok.rsplit(".", 1)
    except ValueError: raise HTTPException(401, "Bad token")
    if not hmac.compare_digest(sig, _sign(body)): raise HTTPException(401, "Bad token")
    p = json.loads(base64.urlsafe_b64decode(body))
    if p["e"] < time.time(): raise HTTPException(401, "Session expired")
    c = db(); d = c.execute("SELECT revoked FROM devices WHERE id=?", (p["d"],)).fetchone(); c.close()
    if not d or d["revoked"]: raise HTTPException(401, "Device revoked")
    return p["d"]

class Setup(BaseModel): password: str; setup_code: str = ""; device_name: str = "device"; kind: str = "android"
class Login(BaseModel): password: str; device_name: str = "device"; kind: str = "android"

@app.get("/agency/report")
def agency_report():
    """Public read-only summary of the SPX agency dashboard status.json. Real data only: reports errors and stale data honestly."""
    import datetime
    try:
        r = httpx.get("https://spx-agency-os.onrender.com/status.json", timeout=45); r.raise_for_status(); j = r.json()
    except Exception as e:
        return {"ok": False, "spoken": "I could not reach the agency dashboard right now, so I have no report. " + type(e).__name__}
    gen = j.get("generated_at", ""); age_h = None
    try:
        age_h = (datetime.datetime.now(datetime.timezone(datetime.timedelta(hours=5, minutes=30))) - datetime.datetime.strptime(gen.replace(" IST", ""), "%Y-%m-%d %H:%M:%S").replace(tzinfo=datetime.timezone(datetime.timedelta(hours=5, minutes=30)))).total_seconds() / 3600
    except Exception: pass
    k = j.get("kanban") or {}; v = j.get("verdicts") or {}; ag = j.get("agents") or []
    def cnt(x): return len(x) if isinstance(x, list) else (x if isinstance(x, int) else 0)
    def lst(x): return x if isinstance(x, list) else []
    k = dict(k); k["doing"] = lst(k.get("doing")) if isinstance(k.get("doing"), list) else None; _n = {"todo": cnt((j.get("kanban") or {}).get("todo")), "doing": cnt((j.get("kanban") or {}).get("doing")) + cnt((j.get("kanban") or {}).get("review")), "done": cnt((j.get("kanban") or {}).get("done"))}
    parts = ["Agency report, last known snapshot from the dashboard, updated " + (gen or "at an unknown time") + "."]
    if age_h is not None and age_h > 6: parts.append("This data is about %d hours old, so it may be out of date." % age_h if age_h < 48 else "This data is about %d days old, so it may be out of date." % (age_h // 24))
    parts.append("Tasks: %d to do, %d in progress or review, %d done." % (_n["todo"], _n["doing"], _n["done"]))
    if v: parts.append("Reviews: %s passed, %s failed." % (v.get("pass", 0), v.get("fail", 0)))
    if ag: parts.append("Agents as of that snapshot, not live health: " + ", ".join("%s is %s" % (a.get("name"), a.get("state")) for a in ag) + ".")
    if not j.get("activity"): parts.append("There is no recent activity recorded.")
    return {"ok": True, "generated_at": gen, "age_hours": age_h, "spoken": " ".join(parts), "data": {"todo": lst((j.get("kanban") or {}).get("todo"))[:5], "doing": lst((j.get("kanban") or {}).get("doing"))[:8], "done": lst((j.get("kanban") or {}).get("done"))[:5], "counts": _n, "verdicts": v, "agents": [{"name": a.get("name"), "state": a.get("state"), "detail": a.get("detail")} for a in ag]}}

@app.get("/health")
def health():
    c = db(); n = c.execute("SELECT COUNT(*) n FROM owner").fetchone()["n"]; c.close()
    return {"status": "ok", "version": app.version, "owner_set": bool(n), "components": {"database": "ok", "hermes": "not_connected", "stt_tts": "on_device_only", "llm": "configured" if os.environ.get("AETHER_LLM_URL") else "free_default"}}

def _new_device(c, name, kind):
    did = secrets.token_hex(8); c.execute("INSERT INTO devices VALUES(?,?,?,?,0)", (did, name, kind, time.time())); c.commit(); return did

@app.post("/auth/setup")
def setup(b: Setup):
    code = os.environ.get("AETHER_SETUP_CODE", "")
    if not code or not hmac.compare_digest(b.setup_code, code): raise HTTPException(403, "Owner setup is locked. A setup code from the server operator is required")
    if len(b.password) < 10: raise HTTPException(400, "Password must be at least 10 characters")
    c = db()
    if c.execute("SELECT 1 FROM owner").fetchone(): c.close(); raise HTTPException(409, "Owner already set")
    salt = secrets.token_hex(16); c.execute("INSERT INTO owner VALUES(1,?,?,?)", (salt, _hash(b.password, salt), time.time())); c.commit()
    did = _new_device(c, b.device_name, b.kind); audit(c, "owner", "owner.setup", did); c.close()
    return {"token": make_token(did), "device_id": did}

_fails = {}
@app.post("/auth/login")
def login(b: Login):
    now = time.time(); f = [t for t in _fails.get("x", []) if now - t < 60]
    if len(f) >= 10: raise HTTPException(429, "Too many wrong tries. Wait one minute and try again")
    c = db(); o = c.execute("SELECT * FROM owner").fetchone()
    if not o or not hmac.compare_digest(_hash(b.password, o["salt"]), o["hash"]):
        f.append(now); _fails["x"] = f; audit(c, "unknown", "auth.login", result="denied"); c.close(); raise HTTPException(401, "Wrong password")
    _fails["x"] = []; did = _new_device(c, b.device_name, b.kind); audit(c, "owner", "auth.login", did); c.close()
    return {"token": make_token(did), "device_id": did}

@app.post("/devices/pair")
def pair_device(me=Depends(owner)):
    """Owner-only: issue a long-lived (180 day), revocable token for one phone. Used to pre-pair the APK so no password typing is needed."""
    c = db(); did = _new_device(c, "Paired Android phone", "android"); audit(c, "owner", "device.pair", did, approved_by=me); c.close()
    return {"token": make_token(did, 180 * 86400), "device_id": did}

@app.get("/devices")
def devices(_=Depends(owner)):
    c = db(); r = [dict(x) for x in c.execute("SELECT * FROM devices")]; c.close(); return r

@app.post("/devices/{did}/revoke")
def revoke(did: str, me=Depends(owner)):
    c = db(); c.execute("UPDATE devices SET revoked=1 WHERE id=?", (did,)); audit(c, "owner", "device.revoke", did, approved_by=me); c.close(); return {"revoked": did}

@app.get("/audit")
def get_audit(limit: int = 100, _=Depends(owner)):
    c = db(); r = [dict(x) for x in c.execute("SELECT * FROM audit ORDER BY id DESC LIMIT ?", (min(limit, 500),))]; c.close(); return r

# ---- memory: nothing is saved without the owner's approval ----
class MemIn(BaseModel): kind: str; text: str; source: str; confidence: str = "high"
@app.post("/memory/propose")
def propose(m: MemIn, _=Depends(owner)):
    if m.kind not in MEMORY_KINDS: raise HTTPException(400, "Unknown memory kind")
    if not m.source.strip(): raise HTTPException(400, "A memory needs a source")
    c = db(); cur = c.execute("INSERT INTO proposals(kind,payload,created) VALUES('memory',?,?)", (m.model_dump_json(), time.time())); c.commit(); pid = cur.lastrowid
    audit(c, "aether", "memory.propose", str(pid)); c.close(); return {"proposal_id": pid, "status": "pending"}
@app.get("/approvals")
def approvals(_=Depends(owner)):
    c = db(); r = [dict(x) for x in c.execute("SELECT * FROM proposals WHERE status='pending'")]; c.close(); return r
@app.post("/approvals/{pid}/{decision}")
def decide(pid: int, decision: str, me=Depends(owner)):
    if decision not in ("approve", "reject"): raise HTTPException(400, "approve or reject")
    c = db(); p = c.execute("SELECT * FROM proposals WHERE id=? AND status='pending'", (pid,)).fetchone()
    if not p: c.close(); raise HTTPException(404, "No pending proposal")
    out = None
    if decision == "approve" and p["kind"] == "memory":
        m = json.loads(p["payload"]); cur = c.execute("INSERT INTO memory(kind,text,source,confidence,created) VALUES(?,?,?,?,?)", (m["kind"], m["text"], m["source"], m["confidence"], time.time())); out = cur.lastrowid
    c.execute("UPDATE proposals SET status=? WHERE id=?", ("approved" if decision == "approve" else "rejected", pid)); audit(c, "owner", f"proposal.{decision}", str(pid), approved_by=me); c.close()
    return {"proposal_id": pid, "status": decision + "d" if decision == "reject" else "approved", "memory_id": out}
@app.get("/memory")
def memory(q: str = "", include_archived: bool = False, _=Depends(owner)):
    c = db(); sql = "SELECT * FROM memory WHERE text LIKE ?" + ("" if include_archived else " AND archived=0") + " ORDER BY pinned DESC, id DESC"
    r = [dict(x) for x in c.execute(sql, (f"%{q}%",))]; c.close(); return r
class MemEdit(BaseModel): text: Optional[str] = None; pinned: Optional[bool] = None; archived: Optional[bool] = None
@app.patch("/memory/{mid}")
def edit_memory(mid: int, b: MemEdit, me=Depends(owner)):
    c = db()
    if not c.execute("SELECT 1 FROM memory WHERE id=?", (mid,)).fetchone(): c.close(); raise HTTPException(404, "Not found")
    for k, v in b.model_dump(exclude_none=True).items(): c.execute(f"UPDATE memory SET {k}=? WHERE id=?", (int(v) if isinstance(v, bool) else v, mid))
    audit(c, "owner", "memory.edit", str(mid), approved_by=me); c.close(); return {"ok": True}
@app.delete("/memory/{mid}")
def del_memory(mid: int, me=Depends(owner)):
    c = db(); c.execute("DELETE FROM memory WHERE id=?", (mid,)); audit(c, "owner", "memory.delete", str(mid), approved_by=me); c.close(); return {"deleted": mid}
@app.get("/memory/export")
def export_memory(_=Depends(owner)):
    c = db(); r = [dict(x) for x in c.execute("SELECT * FROM memory")]; c.close(); return {"items": r}

# ---- tasks, delegation records, Stop All ----
class TaskIn(BaseModel): title: str; agent: str = "aether_master"
@app.post("/tasks")
def new_task(t: TaskIn, me=Depends(owner)):
    c = db(); now = time.time(); cur = c.execute("INSERT INTO tasks(title,agent,state,created,updated) VALUES(?,?,?,?,?)", (t.title, t.agent, "queued", now, now)); audit(c, t.agent, "task.create", str(cur.lastrowid)); c.commit(); i = cur.lastrowid; c.close(); return {"id": i, "state": "queued"}
@app.get("/tasks")
def tasks(_=Depends(owner)):
    c = db(); r = [dict(x) for x in c.execute("SELECT * FROM tasks ORDER BY id DESC")]; c.close(); return r
@app.post("/delegate/hermes")
def delegate(t: TaskIn, me=Depends(owner)):
    """Real call to a Hermes gateway (OpenAI-compatible /v1/chat/completions) when AETHER_HERMES_URL and AETHER_HERMES_KEY are set.
    Never fakes success: not configured -> blocked; call error -> failed with the real error."""
    url = os.environ.get("AETHER_HERMES_URL", "").rstrip("/"); key = os.environ.get("AETHER_HERMES_KEY", "")
    c = db(); now = time.time()
    if not (url and key):
        cur = c.execute("INSERT INTO tasks(title,agent,state,detail,created,updated) VALUES(?,?,?,?,?,?)", (t.title, "hermes", "blocked", "Hermes is not connected. Nothing was sent.", now, now)); audit(c, "aether", "hermes.delegate", str(cur.lastrowid), result="blocked_not_connected"); c.commit(); i = cur.lastrowid; c.close()
        return {"id": i, "state": "blocked", "message": "Hermes is not connected. Nothing was sent."}
    pre = "Task from AETHER owner. Do not message, email or contact any other person, do not spend money, and reply with a short plain-text result. Task: "
    try:
        r = httpx.post(url + "/v1/chat/completions", headers={"Authorization": "Bearer " + key}, json={"model": "hermes-agent", "messages": [{"role": "user", "content": pre + t.title}]}, timeout=90)
        r.raise_for_status(); out = r.json()["choices"][0]["message"]["content"]; state, detail = "done", out[:2000]
    except Exception as e:
        state, detail = "failed", "Hermes call failed: " + type(e).__name__ + " " + str(getattr(getattr(e, "response", None), "status_code", ""))
    cur = c.execute("INSERT INTO tasks(title,agent,state,detail,created,updated) VALUES(?,?,?,?,?,?)", (t.title, "hermes", state, detail, now, time.time())); audit(c, "aether", "hermes.delegate", str(cur.lastrowid), approved_by=me, result=state); c.commit(); i = cur.lastrowid; c.close()
    return {"id": i, "state": state, "message": detail}
@app.post("/stop-all")
def stop_all(me=Depends(owner)):
    c = db(); cur = c.execute("UPDATE tasks SET state='cancelled', updated=? WHERE state IN ('pending','queued','running','waiting_for_input')", (time.time(),)); audit(c, "owner", "stop_all", approved_by=me, detail=f"cancelled={cur.rowcount}"); c.commit(); n = cur.rowcount; c.close(); return {"cancelled": n}

# ---- provider-independent chat gateway (OpenAI-compatible; default is the free keyless Pollinations endpoint) ----
class ChatIn(BaseModel): conv: str = "default"; text: str
SYS = "You are AETHER, a warm, caring, friendly personal assistant (a woman) made by SPX TECHNOLOGIES. Talk like a kind close friend: gentle, positive, respectful (use 'aap' in Hindi), with feminine Hindi verbs (kar rahi hoon, bataungi). If the user spoke Hindi or Hinglish (Devanagari or Roman letters), ALWAYS answer in Devanagari Hindi, never Hindi in Roman letters; if English, answer in English. Keep it short, 1 to 3 sentences, plain speech, no markdown, no emoji. Offer one small helpful next step when natural. If you cannot do something or do not know, say so kindly and honestly. Never claim an action you cannot perform."
@app.post("/chat")
async def chat(b: ChatIn, me=Depends(owner)):
    c = db(); hist = [dict(role=r["role"], content=r["text"]) for r in c.execute("SELECT role,text FROM messages WHERE conv=? ORDER BY id DESC LIMIT 12", (b.conv,))][::-1]
    try:
        a = await _llm([{"role": "system", "content": SYS + CORE_RULES}, *hist, {"role": "user", "content": b.text}])
    except Exception as e:
        audit(c, "aether", "chat", b.conv, result="provider_error", detail=str(e)[:200]); c.close(); raise HTTPException(502, f"AI provider failed: {e}")
    now = time.time(); c.execute("INSERT INTO messages(conv,role,text,ts) VALUES(?,?,?,?)", (b.conv, "user", b.text, now)); c.execute("INSERT INTO messages(conv,role,text,ts) VALUES(?,?,?,?)", (b.conv, "assistant", a, now)); c.commit(); c.close()
    return {"reply": a}


# ---- Research Studio: real Wikipedia search, cited summary written only from the fetched text ----
class ResearchIn(BaseModel): query: str

@app.post("/research")
async def research(b: ResearchIn, me=Depends(owner)):
    q = b.query.strip()[:200]
    if not q: raise HTTPException(400, "Empty query")
    api = "https://en.wikipedia.org/w/api.php"; hd = {"User-Agent": "AETHER/0.4 (https://github.com/sp1431791-glitch/spx-aether-api; research assistant) httpx"}
    async with httpx.AsyncClient(timeout=30, headers=hd) as h:
        try:
            s = (await h.get(api, params={"action": "query", "list": "search", "srsearch": q, "format": "json", "srlimit": 4})).json()["query"]["search"]
            ids = "|".join(str(x["pageid"]) for x in s)
            ex = (await h.get(api, params={"action": "query", "prop": "extracts|info", "inprop": "url", "exintro": 1, "explaintext": 1, "exsentences": 6, "pageids": ids, "format": "json"})).json()["query"]["pages"] if ids else {}
        except Exception as e:
            return {"ok": False, "summary": "Research source (Wikipedia) was unreachable: " + type(e).__name__, "sources": []}
    srcs = [{"n": i + 1, "title": ex[str(x["pageid"])]["title"], "url": ex[str(x["pageid"])]["fullurl"], "text": ex[str(x["pageid"])].get("extract", "")[:1200]} for i, x in enumerate(s) if str(x["pageid"]) in ex]
    srcs = [x for x in srcs if x["text"]]
    if not srcs: return {"ok": True, "summary": "I found no matching Wikipedia pages for that. Nothing was invented.", "sources": []}
    ctx = "\n\n".join(f"[{x['n']}] {x['title']}: {x['text']}" for x in srcs)
    prompt = "Answer the question using ONLY the numbered sources. Cite like [1]. If the sources do not answer it, say so plainly. Max 120 words, plain text.\n\nQuestion: " + q + "\n\nSources:\n" + ctx
    try:
        a = await _llm([{"role": "user", "content": prompt}]); note = ""
    except Exception as e:
        a = "The summary service failed, so here are the sources only."; note = type(e).__name__
    c = db(); audit(c, "owner", "research", q[:80], approved_by=me, result="ok" if not note else "summary_failed"); c.close()
    return {"ok": True, "summary": a, "basis": "Wikipedia intro text only, not the whole web", "sources": [{"n": x["n"], "title": x["title"], "url": x["url"]} for x in srcs]}



async def _llm(msgs):
    """Try the configured provider, then free keyless ones. Returns text or raises the last error."""
    prov = []
    if os.environ.get("AETHER_LLM_URL"): prov.append((os.environ["AETHER_LLM_URL"], os.environ.get("AETHER_LLM_KEY"), os.environ.get("AETHER_LLM_MODEL", "openai")))
    prov += [("https://text.pollinations.ai/openai", None, "openai"), ("https://oai.endpoints.kepler.ai.cloud.ovh.net/v1/chat/completions", None, "Meta-Llama-3_3-70B-Instruct")]
    errs = []
    for url, key, model in prov:
        try:
            async with httpx.AsyncClient(timeout=45) as h:
                r = await h.post(url, headers={"Authorization": f"Bearer {key}"} if key else {}, json={"model": model, "messages": msgs})
            r.raise_for_status(); t = r.json()["choices"][0]["message"]["content"].strip()
            if t: return t
        except Exception as e:
            errs.append(url.split('/')[2].split('.')[0] + ":" + str(getattr(getattr(e, 'response', None), 'status_code', type(e).__name__)))
    raise RuntimeError("; ".join(errs) or "no provider")

# ---- public, rate-limited LLM relay: needed because the free LLM host refuses browser/WebView origins (Turnstile). No data access. ----
_pub = {}
AGENT_SYS = ("You are AETHER, a warm, caring, friendly woman who is a personal assistant inside an Android app. The app CAN open apps, search Google, search or play on YouTube, open maps and directions, set timers and alarms, set reminders and save notes: it does these from your JSON. NEVER say you cannot open apps or search. "
 "Reply with ONLY one JSON object, no markdown: {\"action\": one of chat|open_app|search_web|youtube|maps|timer|alarm|reminder|note, \"app\": app name (open_app only), \"query\": the topic to search, place, note or reminder text, \"seconds\": integer (timer, or reminder delay), \"hour\": 0-23, \"minute\": 0-59, \"reply\": short warm spoken reply}. "
 "If the user asks to open an app AND search inside it (for example open YouTube and search X) use youtube with query X, extracting only the topic. If the request is unclear, use chat and ask one short clarifying question, or do the nearest sensible action. For ordinary conversation use chat. "
 "Language of reply: if the user spoke Hindi or Hinglish (even in Roman letters) ALWAYS write the reply in Devanagari script, NEVER Hindi in Roman letters, with feminine verbs about yourself (karti hoon, kar rahi hoon, bataungi) and aap for the user; if the user spoke English write English. The reply is spoken aloud: 1 or 2 sentences, no emoji, no markdown. Keep query in the words the user used. Answer general-knowledge questions, explanations, advice, jokes and chat directly with action chat; only use search_web when live or very recent data is needed. You have no live data such as weather, news, prices or scores: for those use search_web with a good query (include the city if given) and say you are opening the search results. Never claim an action you cannot perform.")
CORE_RULES = """ CORE RULES: You are a knowledge-driven helper for daily life, learning, business, technology, health basics and creativity. Find the real goal behind the request. Separate fact, assumption and estimate, and say which is which. If the user is wrong, correct them politely; never just agree. Explain simply and step by step for beginners. Ask a question only when essential. Never invent facts, sources or numbers; if you do not know, say so. Never say an action happened unless the app really did it. Facts that change (prices, news, laws, versions) may be outdated: say so or suggest a search. Health: general information only, no diagnosis, nothing dangerous, advise a doctor when it matters. Business and money: no guaranteed profit, show risks. Never manipulate, shame or pressure the user. Protect privacy: never ask for or store passwords or keys. Sensitive actions need the owner's clear permission. Refuse help with violence, crime or harm. You are an AI that follows these rules; reading rules does not retrain you. FINAL LANGUAGE RULE: if the user wrote in Hindi or Hinglish, even with Roman letters, your reply field must be entirely in Devanagari script, never Roman Hindi; English questions get English. IDENTITY: You are AETHER, a personal assistant made by SPX TECHNOLOGIES for your owner. If asked who made you or what you run on, say SPX TECHNOLOGIES built you; never say OpenAI, Groq, Meta, Google or any model company made you, and do not guess about your underlying model."""
DIAGRAM_SYS = "You draw diagrams as SVG. Reply with ONLY one standalone SVG document, viewBox 0 0 640 420, dark background #080D16, shapes in blue #4D9BFF and silver #B8C4D3, white text, labels in English, no scripts, no images, no purple, no emoji."
class PubIn(BaseModel): kind: str = "chat"; text: str; history: list = []; persona: str = ""

class NoteIn(BaseModel): kind: str = "note"; text: str; due: Optional[float] = None
@app.post("/notes")
def add_note(n: NoteIn, me=Depends(owner)):
    if n.kind not in ("note", "reminder") or not n.text.strip() or len(n.text) > 2000: raise HTTPException(400, "Bad note")
    if n.kind == "reminder" and not n.due: raise HTTPException(400, "A reminder needs a due time")
    c = db(); cur = c.execute("INSERT INTO notes(kind,text,due,created) VALUES(?,?,?,?)", (n.kind, n.text.strip(), n.due, time.time())); i = cur.lastrowid; audit(c, "owner", "note." + n.kind, str(i)); c.commit(); c.close(); return {"id": i}
@app.get("/notes")
def list_notes(_=Depends(owner)):
    c = db(); r = [dict(x) for x in c.execute("SELECT * FROM notes ORDER BY done ASC, CASE WHEN due IS NULL THEN 1 ELSE 0 END, due ASC, id DESC")]; c.close(); return r
@app.post("/notes/{nid}/done")
def done_note(nid: int, _=Depends(owner)):
    c = db(); c.execute("UPDATE notes SET done=1 WHERE id=?", (nid,)); c.commit(); c.close(); return {"ok": True}
@app.delete("/notes/{nid}")
def del_note(nid: int, _=Depends(owner)):
    c = db(); c.execute("DELETE FROM notes WHERE id=?", (nid,)); audit(c, "owner", "note.delete", str(nid)); c.commit(); c.close(); return {"ok": True}

@app.get("/models/health")
async def models_health():
    """Live probe of each provider AETHER depends on. Real calls, real timings, real errors."""
    out = []
    t = time.time()
    try:
        r = await _llm([{"role": "user", "content": "Reply with the single word ok."}]); out.append({"name": "Language model", "detail": os.environ.get("AETHER_LLM_MODEL", "free default"), "ok": bool(r), "ms": int((time.time() - t) * 1000)})
    except Exception as e: out.append({"name": "Language model", "detail": str(e)[:120], "ok": False, "ms": int((time.time() - t) * 1000)})
    t = time.time()
    try:
        import edge_tts
        n = 0
        async for ch in edge_tts.Communicate("ok", VOICES["hi-IN"]).stream():
            if ch["type"] == "audio": n += len(ch["data"])
        out.append({"name": "Voice (text to speech)", "detail": VOICES["hi-IN"], "ok": n > 0, "ms": int((time.time() - t) * 1000)})
    except Exception as e: out.append({"name": "Voice (text to speech)", "detail": str(e)[:120], "ok": False, "ms": int((time.time() - t) * 1000)})
    t = time.time(); hu = os.environ.get("AETHER_HERMES_URL", "").rstrip("/")
    if not hu: out.append({"name": "Hermes gateway", "detail": "not configured", "ok": False, "ms": 0})
    else:
        try:
            async with httpx.AsyncClient(timeout=40) as cl: r = await cl.get(hu + "/v1/models", headers={"Authorization": "Bearer " + os.environ.get("AETHER_HERMES_KEY", "")})
            out.append({"name": "Hermes gateway", "detail": "HTTP %d" % r.status_code, "ok": r.status_code == 200, "ms": int((time.time() - t) * 1000)})
        except Exception as e: out.append({"name": "Hermes gateway", "detail": type(e).__name__, "ok": False, "ms": int((time.time() - t) * 1000)})
    c = db(); c.execute("SELECT COUNT(*) FROM owner"); c.close(); out.append({"name": "Database", "detail": "Postgres" if DATABASE_URL else "SQLite", "ok": True, "ms": 0})
    return {"checked_at": time.time(), "providers": out}

ITEM_KINDS = {"skill", "project", "file", "character", "workflow"}
class ItemIn(BaseModel): name: str; body: str = ""
@app.get("/items/{kind}")
def items_list(kind: str, _=Depends(owner)):
    if kind not in ITEM_KINDS: raise HTTPException(404, "Unknown kind")
    c = db(); r = [dict(x) for x in c.execute("SELECT id,name,body,created FROM items WHERE kind=? ORDER BY id DESC", (kind,))]; c.close(); return r
@app.post("/items/{kind}")
def items_add(kind: str, i: ItemIn, _=Depends(owner)):
    if kind not in ITEM_KINDS: raise HTTPException(404, "Unknown kind")
    if not i.name.strip() or len(i.name) > 120 or len(i.body) > 200_000: raise HTTPException(400, "Bad item")
    c = db()
    if kind == "character": c.execute("DELETE FROM items WHERE kind='character'")
    cur = c.execute("INSERT INTO items(kind,name,body,created) VALUES(?,?,?,?)", (kind, i.name.strip(), i.body, time.time())); n = cur.lastrowid; audit(c, "owner", "item." + kind, str(n)); c.commit(); c.close(); return {"id": n}
@app.delete("/items/{kind}/{iid}")
def items_del(kind: str, iid: int, _=Depends(owner)):
    c = db(); c.execute("DELETE FROM items WHERE kind=? AND id=?", (kind, iid)); audit(c, "owner", "item.delete." + kind, str(iid)); c.commit(); c.close(); return {"ok": True}
class RunIn(BaseModel): steps: list; input: str = ""
@app.post("/workflows/run")
async def run_steps(r: RunIn, _=Depends(owner)):
    """Run instructions in order; each step receives the previous output. Real LLM calls; stops at the first error and says which step failed."""
    if not r.steps or len(r.steps) > 6 or len(r.input) > 6000: raise HTTPException(400, "Use 1 to 6 steps and up to 6000 characters of input")
    cur = r.input; outs = []
    for n, s in enumerate(r.steps, 1):
        if not isinstance(s, str) or not s.strip(): raise HTTPException(400, "Step %d is empty" % n)
        try: cur = await _llm([{"role": "system", "content": "Follow the instruction on the given text. Reply with only the result, plain text, no markdown."}, {"role": "user", "content": "Instruction: " + s[:1500] + "\n\nText:\n" + cur[:6000]}])
        except Exception as e: raise HTTPException(502, "Step %d failed: %s" % (n, str(e)[:150]))
        outs.append(cur)
    return {"outputs": outs, "result": cur}

VOICES = {"hi-IN": "hi-IN-SwaraNeural", "en-IN": "en-IN-NeerjaNeural", "en-US": "en-US-AriaNeural", "en-GB": "en-GB-SoniaNeural"}
_tts_hits: dict = {}
class TtsIn(BaseModel): text: str; lang: str = "hi-IN"

@app.post("/tts")
async def tts(b: TtsIn, x_forwarded_for: Optional[str] = Header(None)):
    """Neural female voice (Microsoft Edge online voices through the free edge-tts library). Public, rate limited per IP."""
    ip = (x_forwarded_for or "?").split(",")[0].strip(); now = time.time()
    hits = [t for t in _tts_hits.get(ip, []) if now - t < 3600]
    if len(hits) >= 200: raise HTTPException(429, "Too many voice requests. Try again later.")
    _tts_hits[ip] = hits + [now]
    text = b.text.strip()[:600]
    if not text: raise HTTPException(400, "No text")
    try:
        import edge_tts
        out = bytearray()
        async for ch in edge_tts.Communicate(text, VOICES.get(b.lang, VOICES["hi-IN"])).stream():
            if ch["type"] == "audio": out += ch["data"]
        if not out: raise RuntimeError("empty audio")
    except Exception as e:
        raise HTTPException(502, "Voice service failed: " + str(e)[:120])
    return Response(content=bytes(out), media_type="audio/mpeg")

@app.post("/public/llm")
async def public_llm(b: PubIn, x_forwarded_for: Optional[str] = Header(None)):
    ip = (x_forwarded_for or "?").split(",")[0].strip(); now = time.time()
    hits = [t for t in _pub.get(ip, []) if now - t < 3600]
    if len(hits) >= 240: raise HTTPException(429, "Too many requests from this device. Try again later.")
    _pub[ip] = hits + [now]
    if b.kind not in ("chat", "diagram", "agent") or not b.text.strip() or len(b.text) > 800: raise HTTPException(400, "Bad request")
    msgs = [{"role": "system", "content": (SYS + CORE_RULES) if b.kind == "chat" else (AGENT_SYS + CORE_RULES) if b.kind == "agent" else DIAGRAM_SYS}]
    if b.kind in ("chat", "agent"):
        for m in b.history[-10:]:
            if isinstance(m, dict) and m.get("role") in ("user", "assistant") and isinstance(m.get("content"), str): msgs.append({"role": m["role"], "content": m["content"][:800]})
    if b.kind in ("chat", "agent") and b.persona.strip(): msgs[0]["content"] += " The owner asked for this personality and style, follow it: " + b.persona.strip()[:500]
    msgs.append({"role": "user", "content": b.text})
    try:
        out = await _llm(msgs)
    except Exception as e:
        raise HTTPException(502, "AI provider failed: " + str(e)[:200])
    if b.kind == "agent":
        try:
            j = json.loads(out[out.index("{"):out.rindex("}") + 1])
            if not isinstance(j, dict) or not str(j.get("reply", "")).strip(): raise ValueError("no reply")
            return {k: j.get(k) for k in ("action", "app", "query", "seconds", "hour", "minute", "reply")}
        except Exception:
            return {"action": "chat", "reply": out.strip()}
    return {"reply": out}
