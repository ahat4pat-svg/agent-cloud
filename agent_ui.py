"""Web UI for the agent: chat, file upload/download, secrets panel, access-code protection (token link + password, rate-limited)."""
import os, re, json, time, uuid, subprocess, threading, secrets, shutil, hmac, hashlib, io, ssl, mimetypes
from fastapi import FastAPI, Request, UploadFile, File, HTTPException
from fastapi.responses import HTMLResponse, FileResponse, RedirectResponse, JSONResponse, Response
from imap_ro import ReadOnlyIMAP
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
KNOWN = ["OPENROUTER_API_KEY", "OPENROUTER_MODEL"]
HIDDEN_KEYS = ("ACCESS_TOKEN", "ACCESS_PASSWORD", "IMAP_HOST", "IMAP_USER", "IMAP_APP_PASSWORD")   # IMAP_* are legacy names, mail now lives in mail-accounts.json
UISET = os.path.join(DATA, "ui-settings.json"); MAILF = os.path.join(DATA, "mail-accounts.json")
DEFAULT_NAME = "Mon agent"
PROVIDERS = {"gmail": ("Gmail", "imap.gmail.com"), "yahoo": ("Yahoo", "imap.mail.yahoo.com"), "outlook": ("Outlook", "outlook.office365.com"), "other": ("Autre", "")}
INLINE_TYPES = ("application/pdf", "image/", "text/plain")
for _ext, _mt in ((".xlsx", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"), (".docx", "application/vnd.openxmlformats-officedocument.wordprocessingml.document"),
                  (".pptx", "application/vnd.openxmlformats-officedocument.presentationml.presentation"), (".csv", "text/csv"), (".heic", "image/heic"), (".json", "application/json")):
    mimetypes.add_type(_mt, _ext)
app = FastAPI(); jobs = {}; sess = {}; fails = {}
LOGIN = """<!doctype html><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1,viewport-fit=cover"><meta name=robots content=noindex><title>Accès</title>
<body style="font:16px system-ui;background:#f3f4f6;display:grid;place-items:center;min-height:100vh;margin:0"><div style="background:#fff;padding:24px;border-radius:12px;width:320px">
<h3 style="margin-top:0">Accès à l'agent</h3><input id=p type=password placeholder="Mot de passe" style="width:100%;padding:14px;font:inherit;font-size:17px;box-sizing:border-box;border:1px solid #bbb;border-radius:10px" autofocus autocomplete=current-password>
<button onclick=go() style="margin-top:10px;width:100%;padding:14px;border:0;background:#2563eb;color:#fff;border-radius:10px;font:inherit;font-size:17px">Entrer</button><div id=e style="color:#b91c1c;margin-top:8px"></div></div>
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

from html import escape as html_escape
try:
    import pillow_heif; pillow_heif.register_heif_opener()
except Exception: pass
def load_json(p, default):
    try: return json.load(open(p))
    except Exception: return default
def save_json_secret(p, obj):
    tmp = p + ".tmp"; fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f: json.dump(obj, f)
    os.replace(tmp, p); os.chmod(p, 0o600)
def agent_name(): return str(load_json(UISET, {}).get("name") or DEFAULT_NAME)[:30]
def unique_path(folder, name):
    base, ext = os.path.splitext(name); p = os.path.join(folder, name); i = 1
    while os.path.exists(p): p = os.path.join(folder, f"{base}-{i}{ext}"); i += 1
    return p
def mail_accounts(): return load_json(MAILF, {}).get("accounts", [])
def public_acct(a): return {"id": a["id"], "label": a.get("label", a["id"]), "user": a["user"], "host": a["host"]}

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
    return HTMLResponse(open(os.path.join(BASE, "ui.html")).read().replace("__NAME__", html_escape(agent_name())), headers={"Cache-Control": "no-store"})

@app.post("/api/send")
async def send(request: Request):
    auth(request); d = await request.json(); jid = uuid.uuid4().hex[:10]; jobs[jid] = {"done": False}
    threading.Thread(target=run_job, args=(jid, d.get("sid", "default"), str(d["message"])[:8000]), daemon=True).start(); return {"job": jid}

@app.get("/api/job/{jid}")
def job(jid: str, request: Request): auth(request); return jobs.get(jid, {"done": True, "reply": "unknown job (the server restarted after sleeping, send again)", "files": []})

@app.post("/api/upload")
async def upload(request: Request, file: UploadFile = File(...)):
    auth(request)
    if shutil.disk_usage(DATA).free < 60_000_000: raise HTTPException(507, "not enough space left on the server volume")
    name = re.sub(r"[^A-Za-z0-9._ -]", "_", os.path.basename(file.filename or "file")).strip(". ") or "file"
    data = await file.read(40_000_001)
    if len(data) > 40_000_000: raise HTTPException(413, "file larger than 40 MB")
    converted = False
    if re.search(r"\.(heic|heif)$", name, re.I):          # iPhone photos: convert to JPEG so the agent can read them
        try:
            from PIL import Image, ImageOps
            im = ImageOps.exif_transpose(Image.open(io.BytesIO(data))).convert("RGB"); buf = io.BytesIO(); im.save(buf, "JPEG", quality=88)
            data = buf.getvalue(); name = re.sub(r"\.(heic|heif)$", ".jpg", name, flags=re.I); converted = True
        except Exception: pass
    dest = unique_path(UP, name)
    with open(dest, "wb") as f: f.write(data)
    return {"saved": "uploads/" + os.path.basename(dest), "converted": converted, "size": len(data)}

@app.get("/api/files")
def files(request: Request):
    auth(request); ls = lambda d: sorted((f for f in os.listdir(d) if os.path.isfile(os.path.join(d, f))), key=lambda f: -os.path.getmtime(os.path.join(d, f)))
    return {"outputs": ls(OUT), "uploads": ls(UP)}

@app.get("/files/{kind}/{name}")
def dl(kind: str, name: str, request: Request):
    auth(request); base = {"outputs": OUT, "uploads": UP}.get(kind)
    p = os.path.realpath(os.path.join(base or "/nonexistent", name))
    if not base or not p.startswith(base + os.sep) or not os.path.isfile(p): raise HTTPException(404)
    mt = mimetypes.guess_type(p)[0] or "application/octet-stream"
    inline = mt.startswith(INLINE_TYPES) and request.query_params.get("dl") != "1"
    return FileResponse(p, media_type=mt, filename=os.path.basename(p), content_disposition_type="inline" if inline else "attachment", headers={"Cache-Control": "no-store"})

@app.get("/api/settings")
def get_settings(request: Request):
    auth(request); e = read_env()
    names = KNOWN + [k for k in e if k not in KNOWN and k not in HIDDEN_KEYS]
    envset = {k: bool(os.environ.get(k)) for k in names}
    return {"keys": [{"name": k, "set": bool(e.get(k)) or envset[k], "hint": ""} for k in names]}

@app.post("/api/settings")
async def set_settings(request: Request):
    auth(request); d = await request.json(); k = re.sub(r"[^A-Z0-9_]", "", str(d.get("name", "")).upper()); v = str(d.get("value", "")).strip()
    if not k or k in HIDDEN_KEYS: raise HTTPException(400, "bad name")
    e = read_env()
    if v: e[k] = v
    else: e.pop(k, None)
    write_env(e); return {"ok": True}

@app.get("/api/name")
def get_name(request: Request): auth(request); return {"name": agent_name(), "default": DEFAULT_NAME}

@app.post("/api/name")
async def set_name(request: Request):
    auth(request); d = await request.json(); n = re.sub(r"[<>&\"'`\x00-\x1f]", "", str(d.get("name", ""))).strip()[:30]
    u = load_json(UISET, {}); u["name"] = n or DEFAULT_NAME; json.dump(u, open(UISET, "w")); return {"name": u["name"]}

@app.get("/api/mail")
def mail_get(request: Request):
    auth(request); return {"providers": {k: {"label": v[0], "host": v[1]} for k, v in PROVIDERS.items()}, "accounts": [public_acct(a) for a in mail_accounts()]}

@app.post("/api/mail")
async def mail_add(request: Request):
    auth(request); d = await request.json(); prov = str(d.get("provider", "other")).lower()
    if prov not in PROVIDERS: raise HTTPException(400, "unknown provider")
    user = str(d.get("user", "")).strip(); pw = re.sub(r"\s+", "", str(d.get("password", "")))     # Google shows app passwords with spaces
    host = (PROVIDERS[prov][1] or str(d.get("host", "")).strip().lower())
    if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", user): raise HTTPException(400, "adresse courriel invalide")
    if not re.fullmatch(r"[a-z0-9.-]+(:\d{2,5})?", host): raise HTTPException(400, "serveur IMAP invalide")
    accs = mail_accounts(); old = next((a for a in accs if a["user"].lower() == user.lower()), None)
    if not pw and old: pw = old["password"]
    if not pw: raise HTTPException(400, "mot de passe d'application manquant")
    label = re.sub(r"[^\w .@-]", "", str(d.get("label", "")).strip())[:30] or PROVIDERS[prov][0]
    if old: aid = old["id"]; accs = [a for a in accs if a is not old]
    else:
        aid = re.sub(r"[^a-z0-9]+", "-", label.lower()).strip("-") or prov; ids = {a["id"] for a in accs}; base = aid; i = 2
        while aid in ids: aid = f"{base}-{i}"; i += 1
    accs.append({"id": aid, "label": label, "provider": prov, "user": user, "host": host, "password": pw})
    save_json_secret(MAILF, {"accounts": accs}); return {"ok": True, "id": aid}

@app.post("/api/mail/delete")
async def mail_del(request: Request):
    auth(request); d = await request.json(); accs = [a for a in mail_accounts() if a["id"] != d.get("id")]
    save_json_secret(MAILF, {"accounts": accs}); return {"ok": True}

@app.post("/api/mail/test")
async def mail_test(request: Request):
    """Connection test on the user's click: login + open INBOX read-only, reads no message."""
    auth(request); d = await request.json(); a = next((a for a in mail_accounts() if a["id"] == d.get("id")), None)
    if not a: raise HTTPException(404, "account not found")
    try:
        host, _, port = a["host"].partition(":")
        m = ReadOnlyIMAP(host, int(port or 993), ssl_context=ssl.create_default_context(), timeout=20); m.login(a["user"], a["password"])
        typ, dat = m.select('"INBOX"', readonly=True); n = int(dat[0]) if typ == "OK" and dat and dat[0] else 0; m.logout()
        return {"ok": True, "messages": n}
    except Exception as e:
        msg = re.sub(re.escape(a["password"]), "***", str(e)); return {"ok": False, "error": f"{type(e).__name__}: {msg}"[:300]}

def icon_png(size):
    from PIL import Image, ImageDraw, ImageFont
    im = Image.new("RGB", (size, size), "#1d4ed8"); d = ImageDraw.Draw(im); r = int(size * .2)
    d.rounded_rectangle([r, int(size*.22), size - r, int(size*.66)], radius=int(size*.1), fill="white")
    d.polygon([(int(size*.32), int(size*.64)), (int(size*.32), int(size*.8)), (int(size*.5), int(size*.64))], fill="white")
    for i in range(3): cx = int(size * (.38 + .12 * i)); cy = int(size * .44); rr = int(size * .035); d.ellipse([cx-rr, cy-rr, cx+rr, cy+rr], fill="#1d4ed8")
    b = io.BytesIO(); im.save(b, "PNG"); return b.getvalue()
@app.get("/apple-touch-icon.png")
def touch_icon(): return Response(icon_png(180), media_type="image/png", headers={"Cache-Control": "public, max-age=86400"})
@app.get("/icon-{size}.png")
def icon_any(size: int):
    if size not in (192, 512): raise HTTPException(404)
    return Response(icon_png(size), media_type="image/png", headers={"Cache-Control": "public, max-age=86400"})
@app.get("/manifest.webmanifest")
def manifest(request: Request):
    auth(request); n = agent_name()
    return JSONResponse({"name": n, "short_name": n, "start_url": "/", "display": "standalone", "background_color": "#f3f4f6", "theme_color": "#111827", "lang": "fr",
        "icons": [{"src": "/icon-192.png", "sizes": "192x192", "type": "image/png"}, {"src": "/icon-512.png", "sizes": "512x512", "type": "image/png"}]}, media_type="application/manifest+json")

@app.get("/api/status")
def status(request: Request):
    auth(request)
    try: import urllib.request; b = json.load(urllib.request.urlopen("http://127.0.0.1:8766/health", timeout=3))["backend"]
    except Exception: b = "proxy down"
    return {"llm": b}

if __name__ == "__main__":
    uvicorn.run(app, host=os.environ.get("HOST", "0.0.0.0"), port=int(os.environ.get("PORT", "8780")), proxy_headers=True, forwarded_allow_ips="*")
