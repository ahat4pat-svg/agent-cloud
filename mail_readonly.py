"""READ-ONLY mail tools (IMAP, mailbox opened readonly=True; no send/delete/move/flag). Needs IMAP_HOST, IMAP_USER, IMAP_APP_PASSWORD in home-complet/.env (pasted by Patrick in the settings panel)."""
import imaplib, email, os
from email.header import decode_header, make_header
from mcp.server.fastmcp import FastMCP
ENVF = os.path.join(os.environ.get("DATA_DIR", os.path.dirname(os.path.abspath(__file__))), "home-complet", ".env")
mcp = FastMCP("mail-readonly")

def cfg():
    d = {}
    if os.path.exists(ENVF):
        for l in open(ENVF):
            if "=" in l and not l.startswith("#"):
                k, v = l.strip().split("=", 1); d[k] = v
    return d

def conn(folder):
    c = cfg()
    if not all(c.get(k) for k in ("IMAP_HOST", "IMAP_USER", "IMAP_APP_PASSWORD")): return None
    m = imaplib.IMAP4_SSL(c["IMAP_HOST"]); m.login(c["IMAP_USER"], c["IMAP_APP_PASSWORD"]); m.select(folder, readonly=True); return m

def h(v): return str(make_header(decode_header(v or "")))

@mcp.tool()
def mail_list(n: int = 10, search: str = "ALL", folder: str = "INBOX") -> str:
    """List the n most recent emails (read-only). search is an IMAP criterion like ALL, UNSEEN or FROM "x"."""
    m = conn(folder)
    if not m: return "Mail is not configured yet. Patrick must paste IMAP_HOST, IMAP_USER and IMAP_APP_PASSWORD in the settings panel."
    _, d = m.search(None, search); ids = d[0].split()[-max(1, min(n, 30)):]
    out = []
    for i in reversed(ids):
        _, r = m.fetch(i, "(BODY.PEEK[HEADER.FIELDS (FROM SUBJECT DATE)])"); msg = email.message_from_bytes(r[0][1])
        out.append(f"{i.decode()} | {h(msg['Date'])} | {h(msg['From'])} | {h(msg['Subject'])}")
    m.logout(); return "\n".join(out) or "no messages"

@mcp.tool()
def mail_read(id: str, folder: str = "INBOX") -> str:
    """Read one email's text by the id given by mail_list (read-only, does not mark it as read)."""
    m = conn(folder)
    if not m: return "Mail is not configured yet."
    _, r = m.fetch(id.encode(), "(BODY.PEEK[])"); msg = email.message_from_bytes(r[0][1]); body = ""
    for p in msg.walk():
        if p.get_content_type() == "text/plain":
            body = p.get_payload(decode=True).decode(p.get_content_charset() or "utf-8", "replace"); break
    m.logout(); return f"From: {h(msg['From'])}\nSubject: {h(msg['Subject'])}\nDate: {msg['Date']}\n\n{body[:6000]}"

if __name__ == "__main__": mcp.run()
