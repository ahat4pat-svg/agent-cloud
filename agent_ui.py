"""Web UI for the agent: chat, file upload/download, secrets panel, access-code protection (token link + password, rate-limited)."""
import os, re, json, time, uuid, subprocess, threading, secrets, shutil, hmac, hashlib, io, ssl, mimetypes
from fastapi import FastAPI, Request, UploadFile, File, HTTPException
from fastapi.responses import HTMLResponse, FileResponse, RedirectResponse, JSONResponse, Response
from imap_ro import ReadOnlyIMAP, clean_credential, friendly_imap_error
import datetime, math, email, email.header, email.utils
from zoneinfo import ZoneInfo
import uvicorn
from html import escape as html_escape
BASE = os.path.dirname(os.path.abspath(__file__))
DATA = os.environ.get("DATA_DIR", BASE)
HOME = os.path.join(DATA, "home-complet"); ENVF = os.path.join(HOME, ".env")
WORK = os.path.join(DATA, "workdir"); UP = os.path.join(WORK, "uploads"); OUT = os.path.join(WORK, "outputs")
for d in (UP, OUT): os.makedirs(d, exist_ok=True)
TOKEN = os.environ.get("ACCESS_TOKEN", "").strip()
PASSWORD = os.environ.get("ACCESS_PASSWORD", "").strip()
if not TOKEN: raise SystemExit("ACCESS_TOKEN must be set")

# ---- brand (all optional; defaults = AHat4Pat). Set BRAND_NAME / BRAND_COLOR / BRAND_LOGO / BRAND_CONTACT / BRAND_LANG per client project.
def _clean_txt(v, n): return re.sub(r"[<>&\"'`\x00-\x1f]", "", str(v or "")).strip()[:n]
def _hex(v, d): v = (v or "").strip(); return v if re.fullmatch(r"#[0-9a-fA-F]{6}", v) else d
def _mix(h, to, f):
    c = [int(h[i:i + 2], 16) for i in (1, 3, 5)]; t = [int(to[i:i + 2], 16) for i in (1, 3, 5)]
    return "#" + "".join(f"{round(a + (b - a) * f):02x}" for a, b in zip(c, t))
BRAND_NAME = _clean_txt(os.environ.get("BRAND_NAME"), 30) or "AHat4Pat"
BRAND_COLOR = _hex(os.environ.get("BRAND_COLOR"), "#8a3d4f")
BRAND_DARK = _hex(os.environ.get("BRAND_COLOR_DARK"), _mix(BRAND_COLOR, "#000000", .22))
BRAND_TINT = _mix(BRAND_COLOR, "#ffffff", .88)
BRAND_LOGO = _clean_txt(os.environ.get("BRAND_LOGO"), 3) or ("A4P" if BRAND_NAME == "AHat4Pat" else BRAND_NAME[:2].upper())
BRAND_CONTACT = os.environ.get("BRAND_CONTACT", "").strip() if re.fullmatch(r"[^@\s<>&\"']+@[^@\s<>&\"']+\.[^@\s<>&\"']+", os.environ.get("BRAND_CONTACT", "").strip()) else ""
BRAND_LANG = "en" if os.environ.get("BRAND_LANG", "fr").strip().lower() == "en" else "fr"
# ---- trial (display only, nothing is blocked): TRIAL_DAYS=7 turns the trial card on; the clock starts at first access / first dashboard view
try: TRIAL_DAYS = max(0, min(60, int(os.environ.get("TRIAL_DAYS", "0") or 0)))
except ValueError: TRIAL_DAYS = 0
try: TZ = ZoneInfo(os.environ.get("TZ_NAME", "America/Toronto"))
except Exception: TZ = datetime.timezone.utc
# ---- first access: FIRST_ACCESS=1 -> the private link (?t=TOKEN) only lets the client choose their own password, once; afterwards the link is dead.
FIRST_ACCESS = os.environ.get("FIRST_ACCESS", "").strip().lower() in ("1", "true", "yes")
COOKIE_VAL = hmac.new(TOKEN.encode(), b"agent-session-v1", hashlib.sha256).hexdigest()
HERMES = shutil.which("hermes") or os.path.join(BASE, "v/bin/hermes")
ENV = dict(os.environ, HERMES_HOME=HOME)
for k in ("OPENROUTER_API_KEY", "ACCESS_TOKEN", "ACCESS_PASSWORD"): ENV.pop(k, None)   # the agent process never needs these
KNOWN = ["OPENROUTER_API_KEY", "OPENROUTER_MODEL"]
HIDDEN_KEYS = ("ACCESS_TOKEN", "ACCESS_PASSWORD", "IMAP_HOST", "IMAP_USER", "IMAP_APP_PASSWORD")   # IMAP_* are legacy names, mail now lives in mail-accounts.json
UISET = os.path.join(DATA, "ui-settings.json"); AUTHF = os.path.join(DATA, "auth.json"); ACTF = os.path.join(DATA, "activity.jsonl"); MAILF = os.path.join(DATA, "mail-accounts.json")
DEFAULT_NAME = "Mon agent"
PROVIDERS = {"gmail": ("Gmail", "imap.gmail.com"), "yahoo": ("Yahoo", "imap.mail.yahoo.com"), "outlook": ("Outlook", "outlook.office365.com"), "other": ("Autre", "")}
INLINE_TYPES = ("application/pdf", "image/", "text/plain")
for _ext, _mt in ((".xlsx", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"), (".docx", "application/vnd.openxmlformats-officedocument.wordprocessingml.document"),
                  (".pptx", "application/vnd.openxmlformats-officedocument.presentationml.presentation"), (".csv", "text/csv"), (".heic", "image/heic"), (".json", "application/json")):
    mimetypes.add_type(_mt, _ext)
app = FastAPI(); jobs = {}; sess = {}; fails = {}; _mcache = {}
def render(fname, **extra):
    help_fr = f"Écrivez à {html_escape(BRAND_CONTACT)} : nous remettons votre accès à zéro." if BRAND_CONTACT else "Répondez au courriel que nous vous avons envoyé : nous remettons votre accès à zéro."
    help_en = f"Write to {html_escape(BRAND_CONTACT)}: we reset your access." if BRAND_CONTACT else "Reply to the email we sent you: we reset your access."
    rep = {"__BRAND__": html_escape(BRAND_NAME), "__LOGO__": html_escape(BRAND_LOGO), "__COLOR__": BRAND_COLOR, "__COLOR_DARK__": BRAND_DARK, "__COLOR_TINT__": BRAND_TINT,
           "__DEFLANG__": BRAND_LANG, "__HELP_FR__": help_fr, "__HELP_EN__": help_en}
    rep.update(extra); h = open(os.path.join(BASE, fname), encoding="utf-8").read()
    for k, v in rep.items(): h = h.replace(k, v)
    return h
def landing(status=200): return HTMLResponse(render("landing.html"), status_code=status, headers={"Cache-Control": "no-store"})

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

def pw_hash(pw, salt): return hashlib.pbkdf2_hmac("sha256", pw.encode("utf-8"), salt, 200_000).hex()
def has_stored_pw(): return bool(load_json(AUTHF, {}).get("hash"))
def stored_pw_ok(pw):
    a = load_json(AUTHF, {})
    if not a.get("hash") or not a.get("salt"): return False
    return hmac.compare_digest(pw_hash(pw, bytes.fromhex(a["salt"])), a["hash"])

def read_env():
    d = {}
    if os.path.exists(ENVF):
        for l in open(ENVF):
            if "=" in l and not l.startswith("#"): k, v = l.strip().split("=", 1); d[k] = v
    return d
def write_env(d):
    os.makedirs(HOME, exist_ok=True); open(ENVF, "w").write("\n".join(f"{k}={v}" for k, v in d.items()) + "\n"); os.chmod(ENVF, 0o600)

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
    ok = not reply.startswith("Error:") and not reply.startswith("(no reply")
    try:
        with open(ACTF, "a") as f: f.write(json.dumps({"ts": time.time(), "msg": " ".join(msg.split())[:160], "files": new[:8], "ok": ok}, ensure_ascii=False) + "\n")
    except Exception: pass
    j.update(done=True, reply=reply, files=new)

@app.get("/health")
def health(): return {"ok": True}

@app.post("/login")
async def login(request: Request):
    ip = client_ip(request)
    if blocked(ip): return JSONResponse({"error": "too many attempts"}, status_code=429)
    d = await request.json(); pw = str(d.get("password", ""))
    if (PASSWORD and hmac.compare_digest(pw, PASSWORD)) or (pw and stored_pw_ok(pw)):
        r = JSONResponse({"ok": True}); set_cookie(r, request); return r
    fails.setdefault(ip, []).append(time.time()); time.sleep(1)
    return JSONResponse({"error": "bad password"}, status_code=401)

@app.get("/", response_class=HTMLResponse)
def home(request: Request):
    ip = client_ip(request); t = request.query_params.get("t")
    if t is not None:
        if blocked(ip): return HTMLResponse("Too many attempts", status_code=429)
        if hmac.compare_digest(t, TOKEN):
            if not FIRST_ACCESS:
                r = RedirectResponse("/", status_code=303); set_cookie(r, request); return r
            if not has_stored_pw():    # first visit: the link only lets the client choose their own password (no cookie yet)
                return HTMLResponse(render("setup.html"), headers={"Cache-Control": "no-store", "Referrer-Policy": "no-referrer"})
            # link already used: falls through to the public page
        else: fails.setdefault(ip, []).append(time.time())
    if not is_authed(request): return landing(401)
    return HTMLResponse(render("ui.html", __NAME__=html_escape(agent_name())), headers={"Cache-Control": "no-store"})

@app.get("/bienvenue", response_class=HTMLResponse)
def welcome(): return landing(200)     # public: brand text and instructions only, no secret

@app.post("/api/first-access")
async def first_access(request: Request):
    ip = client_ip(request)
    if blocked(ip): return JSONResponse({"error": "too many attempts"}, status_code=429)
    d = await request.json()
    if not FIRST_ACCESS or not hmac.compare_digest(str(d.get("token", "")), TOKEN):
        fails.setdefault(ip, []).append(time.time()); time.sleep(1); return JSONResponse({"error": "invalid link"}, status_code=401)
    if has_stored_pw(): return JSONResponse({"error": "already used"}, status_code=409)
    pw = str(d.get("password", ""))
    if len(pw) < 8 or len(pw) > 200: return JSONResponse({"error": "password must be 8 to 200 characters"}, status_code=400)
    salt = os.urandom(16); save_json_secret(AUTHF, {"salt": salt.hex(), "hash": pw_hash(pw, salt), "created": time.time()})
    trial_info()
    r = JSONResponse({"ok": True}); set_cookie(r, request); return r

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
    if prov not in PROVIDERS: raise HTTPException(400, "Ce fournisseur n'est pas reconnu.")
    user = clean_credential(d.get("user", "")); pw = clean_credential(d.get("password", ""))     # phones paste spaces, line breaks and invisible characters
    host = (PROVIDERS[prov][1] or str(d.get("host", "")).strip().lower())
    if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", user): raise HTTPException(400, "Cette adresse courriel ne semble pas valide. Vérifiez-la, par exemple nom@gmail.com.")
    if not re.fullmatch(r"[a-z0-9.-]+(:\d{2,5})?", host): raise HTTPException(400, "L'adresse du serveur ne semble pas valide. Elle ressemble à imap.exemple.com.")
    accs = mail_accounts(); old = next((a for a in accs if a["user"].lower() == user.lower()), None)
    if not pw and old: pw = clean_credential(old.get("password", ""))
    if not pw: raise HTTPException(400, "Collez d'abord le mot de passe d'application (le code de 16 lettres), puis touchez Enregistrer. Les 3 étapes sont plus bas.")
    label = re.sub(r"[^\w .@-]", "", str(d.get("label", "")).strip())[:30] or PROVIDERS[prov][0]
    if old: aid = old["id"]; accs = [a for a in accs if a is not old]
    else:
        aid = re.sub(r"[^a-z0-9]+", "-", label.lower()).strip("-") or prov; ids = {a["id"] for a in accs}; base = aid; i = 2
        while aid in ids: aid = f"{base}-{i}"; i += 1
    accs.append({"id": aid, "label": label, "provider": prov, "user": user, "host": host, "password": pw})
    save_json_secret(MAILF, {"accounts": accs}); _mcache.clear(); return {"ok": True, "id": aid}

@app.post("/api/mail/delete")
async def mail_del(request: Request):
    auth(request); d = await request.json(); accs = [a for a in mail_accounts() if a["id"] != d.get("id")]
    save_json_secret(MAILF, {"accounts": accs}); _mcache.clear(); return {"ok": True}

def imap_connect(a, timeout=20):
    host, _, port = a["host"].partition(":"); pw = clean_credential(a.get("password", ""))
    if not pw: raise ValueError("empty password")
    m = ReadOnlyIMAP(host, int(port or 993), ssl_context=ssl.create_default_context(), timeout=timeout)
    m.login(clean_credential(a["user"]), pw); return m

@app.post("/api/mail/test")
async def mail_test(request: Request):
    """Connection test on the user's click: login + open INBOX read-only, reads no message. Errors come back as plain French sentences."""
    auth(request); d = await request.json(); a = next((a for a in mail_accounts() if a["id"] == d.get("id")), None)
    if not a: raise HTTPException(404, "Ce compte n'existe plus.")
    if not clean_credential(a.get("password", "")): return {"ok": False, "error": "Aucun mot de passe d'application n'est enregistré pour ce compte. Collez le code de 16 lettres, puis touchez Enregistrer."}
    try:
        m = imap_connect(a); typ, dat = m.select('"INBOX"', readonly=True); n = int(dat[0]) if typ == "OK" and dat and dat[0] else 0; m.logout()
        return {"ok": True, "messages": n}
    except Exception as e:
        return {"ok": False, "error": friendly_imap_error(e, a.get("provider", ""), a.get("host", ""))}

def decode_h(v):
    try: return str(email.header.make_header(email.header.decode_header(v or "")))
    except Exception: return str(v or "")
def recent_for(a):
    key = a["id"]; c = _mcache.get(key)
    if c and time.time() - c[0] < 60: return c[1]
    if not clean_credential(a.get("password", "")):
        return {"ok": False, "label": a.get("label", a["id"]), "error": "Aucun mot de passe d'application n'est enregistré. Collez le code de 16 lettres dans le menu ☰ > Courriel."}
    try:
        m = imap_connect(a, 15); typ, dat = m.select('"INBOX"', readonly=True); n = int(dat[0]) if typ == "OK" and dat and dat[0] else 0
        def uids(crit):
            t, u = m.uid("SEARCH", None, crit); return [x for x in (u[0].split() if t == "OK" and u and u[0] else [])]
        un = set(uids("UNSEEN")); allu = uids("ALL"); unseen = len(un); items = []
        for uid in allu[-5:][::-1]:
            t3, rows = m.uid("FETCH", uid.decode(), "(BODY.PEEK[HEADER.FIELDS (FROM SUBJECT DATE)])")
            r = next((x for x in rows or [] if isinstance(x, tuple)), None)
            if not r: continue
            msg = email.message_from_bytes(r[1]); nm, ad = email.utils.parseaddr(decode_h(msg.get("From", "")))
            try: dt = email.utils.parsedate_to_datetime(msg.get("Date")).astimezone(TZ); when = dt.strftime("%Y-%m-%d %H:%M")
            except Exception: when = ""
            items.append({"from": (nm or ad or "?")[:60], "subject": (" ".join(decode_h(msg.get("Subject", "")).split()) or "(sans objet)")[:120], "when": when, "unseen": uid in un})
        m.logout(); out = {"ok": True, "label": a.get("label", a["id"]), "total": n, "unseen": unseen, "items": items}
    except Exception as e:
        out = {"ok": False, "label": a.get("label", a["id"]), "error": friendly_imap_error(e, a.get("provider", ""), a.get("host", ""))}
    _mcache[key] = (time.time(), out); return out

@app.get("/api/mail/recent")
def mail_recent(request: Request):
    auth(request); accs = mail_accounts()[:3]
    return {"configured": bool(accs), "accounts": [recent_for(a) for a in accs]}

def save_ui(u): json.dump(u, open(UISET, "w"))
def trial_info():
    if TRIAL_DAYS <= 0: return {"enabled": False}
    u = load_json(UISET, {})
    if not u.get("trial_start"): u["trial_start"] = time.time(); save_ui(u)
    left = math.ceil((u["trial_start"] + TRIAL_DAYS * 86400 - time.time()) / 86400)
    return {"enabled": True, "days": TRIAL_DAYS, "left": max(0, left), "used": min(TRIAL_DAYS, max(0, TRIAL_DAYS - left)), "ended": left <= 0, "requested": bool(u.get("continue_ts")), "contact": BRAND_CONTACT}

@app.post("/api/trial/continue")
def trial_continue(request: Request):
    auth(request); u = load_json(UISET, {}); u["continue_ts"] = u.get("continue_ts") or time.time(); save_ui(u)
    print("[CONTINUE-REQUEST] the client asked to continue after the trial", flush=True); return {"ok": True}

@app.get("/api/dashboard")
def dashboard(request: Request):
    auth(request); today = datetime.datetime.now(TZ).date(); items = []
    try: lines = open(ACTF).read().splitlines()[-300:]
    except Exception: lines = []
    for l in lines:
        try: e = json.loads(l)
        except Exception: continue
        dt = datetime.datetime.fromtimestamp(e["ts"], TZ)
        if dt.date() == today: items.append({"time": dt.strftime("%H:%M"), "msg": e["msg"], "files": e.get("files", []), "ok": e.get("ok", True)})
    return {"brand": BRAND_NAME, "trial": trial_info(), "today": {"count": len(items), "files": sum(len(i["files"]) for i in items), "items": items[::-1][:12]},
            "mail": {"configured": bool(mail_accounts())}, "contact": BRAND_CONTACT}

def icon_png(size):
    from PIL import Image, ImageDraw, ImageFont
    im = Image.new("RGB", (size, size), BRAND_DARK); d = ImageDraw.Draw(im); r = int(size * .2)
    d.rounded_rectangle([r, int(size*.22), size - r, int(size*.66)], radius=int(size*.1), fill="white")
    d.polygon([(int(size*.32), int(size*.64)), (int(size*.32), int(size*.8)), (int(size*.5), int(size*.64))], fill="white")
    for i in range(3): cx = int(size * (.38 + .12 * i)); cy = int(size * .44); rr = int(size * .035); d.ellipse([cx-rr, cy-rr, cx+rr, cy+rr], fill=BRAND_DARK)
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
    return JSONResponse({"name": n, "short_name": n, "start_url": "/", "display": "standalone", "background_color": "#faf7f2", "theme_color": BRAND_DARK, "lang": "fr",
        "icons": [{"src": "/icon-192.png", "sizes": "192x192", "type": "image/png"}, {"src": "/icon-512.png", "sizes": "512x512", "type": "image/png"}]}, media_type="application/manifest+json")

@app.get("/api/status")
def status(request: Request):
    auth(request)
    try: import urllib.request; b = json.load(urllib.request.urlopen("http://127.0.0.1:8766/health", timeout=3))["backend"]
    except Exception: b = "proxy down"
    return {"llm": b}

if __name__ == "__main__":
    uvicorn.run(app, host=os.environ.get("HOST", "0.0.0.0"), port=int(os.environ.get("PORT", "8780")), proxy_headers=True, forwarded_allow_ips="*")
