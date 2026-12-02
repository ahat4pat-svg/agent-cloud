"""Web UI for the agent: chat, file upload/download, secrets panel, access-code protection (token link + password, rate-limited)."""
import os, re, json, time, uuid, subprocess, threading, secrets, shutil, hmac, hashlib
from fastapi import FastAPI, Request, UploadFile, File, HTTPException
from fastapi.responses import HTMLResponse, FileResponse, RedirectResponse, JSONResponse
import uvicorn
BASE = os.path.dirname(os.path.abspath(__file__))
DATA = os.environ.get("DATA_DIR", BASE)
HOME = os.path.join(DATA, "home-complet"); ENVF = os.path.join(HOME, ".env")
WORK = os.path.join(DATA, "workdir"); UP = os.path.join(WORK, "uploads"); OUT = os.path.join(WORK, "outputs")
for d in (UP, OUT): os.makedirs(d, exist_ok=True)
TOKEN = os.environ.get("ACCESS_TOKEN", "").strip()
PASSWORD = os.environ.get("ACCESS_PASSWORD", "").strip()
if not TOKEN: raise SystemExit("ACCESS_TOKEN must be set")
COOKIE_VAL = hmac.new(TOKEN.encode(), b"agent-session-v1", hashlib.sha256).hexdigest()
HERMES = shutil.which("hermes") or os.path.join(BASE, "v/bin/hermes")
ENV = dict(os.environ, HERMES_HOME=HOME)
for k in ("OPENROUTER_API_KEY", "ACCESS_TOKEN", "ACCESS_PASSWORD"): ENV.pop(k, None)   # the agent process never needs these
KNOWN = ["OPENROUTER_API_KEY", "OPENROUTER_MODEL", "IMAP_HOST", "IMAP_USER", "IMAP_APP_PASSWORD"]
app = FastAPI(); jobs = {}; sess = {}; fails = {}
LOGIN = """<!doctype html><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1"><title>Accès</title>
<body style="font:16px system-ui;background:#f3f4f6;display:grid;place-items:center;height:100vh;margin:0"><div style="background:#fff;padding:24px;border-radius:12px;width:320px">
<h3 style="margin-top:0">Accès à l'agent</h3><input id=p type=password placeholder="Mot de passe" style="width:100%;padding:10px;font:inherit;box-sizing:border-box" autofocus>
<button onclick=go() style="margin-top:10px;width:100%;padding:10px;border:0;background:#2563eb;color:#fff;border-radius:8px;font:inherit">Entrer</button><div id=e style="color:#b91c1c;margin-top:8px"></div></div>
<script>p.onkeydown=e=>{if(e.key=='Enter')go()};async function go(){const r=await fetch('/login',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({password:p.value})});
if(r.ok)location.href='/';else e.textContent=r.status==429?'Trop d\\'essais. Réessayez dans 15 minutes.':'Mot de passe incorrect.'}</script>"""

def client_ip(request: Request): return (request.headers.get("x-forwarded-for", "") or (request.client.host if request.client else "?")).split(",")[0].strip()
def secure(request: Request): return request.headers.get("x-forwarded-proto", request.url.scheme) == "https"
def blocked(ip):
    f = [t for t in fails.get(ip, []) if time.time() - t < 900]; fails[ip] = f; return len(f) >= 5
def is_authed(request: Request):
    c = request.cookies.get("agtok", "")
    return hmac.compare_digest(c, COOKIE_VAL)
def auth(request: Request):
    if is_authed(request): return True
    raise HTTPException(401, "Not authenticated")
def set_cookie(resp, request):
    resp.set_cookie("agtok", COOKIE_VAL, httponly=True, secure=secure(request), samesite="lax", max_age=60 * 60 * 24 * 14)

def read_env():
    d = {}
    if os.path.exists(ENVF):
        for l in open(ENVF):
            if "=" in l and not l.startswith("#"): k, v = l.strip().split("=", 1); d[k] = v
    return d
def write_env(d):
    os.makedirs(HOME, exist_ok=True); open(ENVF, "w").write("\n".join(f"{k}={v}" for k, v in d.items()) + "\n"); os.chmod(ENVF, 0o600)

def run_job(jid, sid_key, msg):
    j = jobs[jid]; s = sess.setdefault(sid_key, {"sid": None})
    cmd = [HERMES, "chat", "-Q", "--yolo", "--max-turns", "40", "-q", msg]
    if s["sid"]: cmd += ["--resume", s["sid"]]
    before = {f: os.path.getmtime(os.path.join(OUT, f)) for f in os.listdir(OUT)}
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, env=ENV, timeout=900, cwd=WORK)
        m = re.search(r"^session_id:\s*(\S+)\s*$", p.stderr + "\n" + p.stdout, re.M)
        if m: s["sid"] = m.group(1)
        reply = re.sub(r"^session_id:.*$|^\s*⚠.*tirith.*$", "", p.stdout, flags=re.M).strip() or "(no reply: " + p.stderr[-300:] + ")"
    except Exception as e: reply = "Error: " + repr(e)
    new = [f for f in os.listdir(OUT) if f not in before or os.path.getmtime(os.path.join(OUT, f)) > before[f]]
    j.update(done=True, reply=reply, files=new)

@app.get("/health")
def health(): return {"ok": True}

@app.post("/login")
async def login(request: Request):
    ip = client_ip(request)
    if blocked(ip): return JSONResponse({"error": "too many attempts"}, status_code=429)
    d = await request.json(); pw = str(d.get("password", ""))
    if PASSWORD and hmac.compare_digest(pw, PASSWORD):
        r = JSONResponse({"ok": True}); set_cookie(r, request); return r
    fails.setdefault(ip, []).append(time.time()); time.sleep(1)
    return JSONResponse({"error": "bad password"}, status_code=401)

@app.get("/", response_class=HTMLResponse)
def home(request: Request):
    ip = client_ip(request); t = request.query_params.get("t")
    if t is not None:
        if blocked(ip): return HTMLResponse("Too many attempts", status_code=429)
        if hmac.compare_digest(t, TOKEN):
            r = RedirectResponse("/", status_code=303); set_cookie(r, request); return r
        fails.setdefault(ip, []).append(time.time())
    if not is_authed(request): return HTMLResponse(LOGIN, status_code=401)
    return HTMLResponse(open(os.path.join(BASE, "ui.html")).read())

@app.post("/api/send")
async def send(request: Request):
    auth(request); d = await request.json(); jid = uuid.uuid4().hex[:10]; jobs[jid] = {"done": False}
    threading.Thread(target=run_job, args=(jid, d.get("sid", "default"), str(d["message"])[:8000]), daemon=True).start(); return {"job": jid}

@app.get("/api/job/{jid}")
def job(jid: str, request: Request): auth(request); return jobs.get(jid, {"done": True, "reply": "unknown job (the server restarted after sleeping, send again)", "files": []})

@app.post("/api/upload")
async def upload(request: Request, file: UploadFile = File(...)):
    auth(request); name = re.sub(r"[^A-Za-z0-9._ -]", "_", os.path.basename(file.filename or "file"))
    with open(os.path.join(UP, name), "wb") as f: shutil.copyfileobj(file.file, f)
    return {"saved": "uploads/" + name}

@app.get("/api/files")
def files(request: Request):
    auth(request); return {"outputs": sorted(os.listdir(OUT)), "uploads": sorted(os.listdir(UP))}

@app.get("/files/{kind}/{name}")
def dl(kind: str, name: str, request: Request):
    auth(request); base = {"outputs": OUT, "uploads": UP}.get(kind)
    p = os.path.realpath(os.path.join(base or "/nonexistent", name))
    if not base or not p.startswith(base + os.sep) or not os.path.isfile(p): raise HTTPException(404)
    return FileResponse(p, filename=os.path.basename(p))

@app.get("/api/settings")
def get_settings(request: Request):
    auth(request); e = read_env()
    names = KNOWN + [k for k in e if k not in KNOWN]
    envset = {k: bool(os.environ.get(k)) for k in names}
    return {"keys": [{"name": k, "set": bool(e.get(k)) or envset[k], "hint": ""} for k in names]}

@app.post("/api/settings")
async def set_settings(request: Request):
    auth(request); d = await request.json(); k = re.sub(r"[^A-Z0-9_]", "", str(d.get("name", "")).upper()); v = str(d.get("value", "")).strip()
    if not k or k in ("ACCESS_TOKEN", "ACCESS_PASSWORD"): raise HTTPException(400, "bad name")
    e = read_env()
    if v: e[k] = v
    else: e.pop(k, None)
    write_env(e); return {"ok": True}

@app.get("/api/status")
def status(request: Request):
    auth(request)
    try: import urllib.request; b = json.load(urllib.request.urlopen("http://127.0.0.1:8766/health", timeout=3))["backend"]
    except Exception: b = "proxy down"
    return {"llm": b}

if __name__ == "__main__":
    uvicorn.run(app, host=os.environ.get("HOST", "0.0.0.0"), port=int(os.environ.get("PORT", "8780")), proxy_headers=True, forwarded_allow_ips="*")
