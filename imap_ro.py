"""Read-only IMAP client class shared by the mail tool and the settings panel connection test.
READ-ONLY mail tools for the agent (IMAP over SSL, several accounts).
Safety by construction:
 - the connection class only lets a short whitelist of IMAP commands leave the process (LOGIN, CAPABILITY, LIST, EXAMINE, SEARCH,
   FETCH with BODY.PEEK only, LOGOUT, NOOP). STORE / COPY / MOVE / APPEND / EXPUNGE / DELETE / CREATE / RENAME / SELECT (read-write)
   / FETCH that would set \\Seen are refused before anything is sent; CR/LF/NUL in any argument is refused too. Folders are always opened with EXAMINE.
 - there is no SMTP code at all: it cannot send anything.
"""
import imaplib, re
ALLOWED = {"LOGIN", "CAPABILITY", "LIST", "EXAMINE", "SEARCH", "FETCH", "LOGOUT", "NOOP", "UID"}
UID_ALLOWED = {"SEARCH", "FETCH"}
PEEK_OK = re.compile(r"^\(?(?:(?:UID|FLAGS|INTERNALDATE|RFC822\.SIZE|ENVELOPE|BODYSTRUCTURE|BODY\.PEEK\[[^\]]*\](?:<\d+\.\d+>)?)\s*)+\)?$", re.I)

class ReadOnlyViolation(Exception): pass

class ReadOnlyIMAP(imaplib.IMAP4_SSL):
    sent_commands = None   # for tests: list of (name, firstarg)
    def _command(self, name, *args):
        n = name.upper()
        for i, a in enumerate(args):
            # newer Python versions hand the LOGIN user name over as bytes, so bytes are fine; what is refused is CR / LF / NUL (command injection)
            t = a.decode("latin-1") if isinstance(a, (bytes, bytearray)) else a
            if isinstance(t, str) and re.search(r"[\r\n\x00]", t):
                bad = sorted({hex(ord(ch)) for ch in t if ch in "\r\n\x00"})
                raise ReadOnlyViolation(f"refused: control characters in a command [{n} arg{i} {type(a).__name__} len={len(a)} chars={bad}]")
        if n not in ALLOWED: raise ReadOnlyViolation(f"refused: IMAP command {n} is not allowed (read-only)")
        if n == "UID":
            sub = str(args[0]).upper() if args else ""
            if sub not in UID_ALLOWED: raise ReadOnlyViolation(f"refused: UID {sub} is not allowed (read-only)")
            if sub == "FETCH": self._check_fetch(args[2:] if len(args) > 2 else ())
        elif n == "FETCH": self._check_fetch(args[1:])
        if self.sent_commands is not None: self.sent_commands.append((n, str(args[0]) if args else ""))
        return super()._command(name, *args)
    @staticmethod
    def _check_fetch(items):
        spec = " ".join(str(i) for i in items).strip()
        if not spec or not PEEK_OK.match(spec): raise ReadOnlyViolation(f"refused: FETCH item list not read-only safe: {spec!r}")


def clean_credential(v):
    """Keep printable ASCII only: drops spaces, line breaks, tabs, zero-width / non-breaking characters and control characters
    that phones add when a password is copied and pasted (Google shows app passwords as 4 groups of 4 letters)."""
    return re.sub(r"[^\x21-\x7e]", "", str(v or ""))

def friendly_imap_error(exc, provider="", host=""):
    """Plain French sentence for an IMAP / network error. Never returns the raw exception text (it could echo the server's words or a password)."""
    import socket, ssl
    raw = str(exc); low = raw.lower(); prov = (provider or "").lower(); h = (host or "").lower()
    gmail = prov == "gmail" or "gmail" in h or "google" in h
    yahoo = prov == "yahoo" or "yahoo" in h
    outlook = prov == "outlook" or "office365" in h or "outlook" in h or "hotmail" in h
    print("[mail-error]", type(exc).__name__, re.sub(r"\s+", " ", raw)[:120], flush=True)    # class + short message for the server logs (never the password: it is not part of these errors)
    if isinstance(exc, UnicodeError):
        return "L'adresse du serveur ou l'adresse courriel contient un caractère que le courriel n'accepte pas. Effacez-la, réécrivez-la à la main, puis réessayez."
    if isinstance(exc, ReadOnlyViolation) or isinstance(exc, ValueError):
        return "Les informations de ce compte ne sont pas utilisables. Retirez le compte, puis ajoutez-le de nouveau en collant le code de 16 lettres sans espaces."
    if "application-specific password" in low or "app password" in low or "application specific password" in low:
        return "Il faut un mot de passe d'application, pas le mot de passe habituel. Activez d'abord la validation en 2 étapes, puis créez le code de 16 lettres (voir les 3 étapes ci-dessous)."
    if "web login required" in low or "log in via your web browser" in low or "please log in" in low:
        return "Le fournisseur demande d'abord une connexion normale dans son site web, avec ce navigateur. Faites-la, puis réessayez." if not gmail else "Google demande d'abord une connexion normale dans un navigateur. Connectez-vous à Gmail dans le navigateur, puis réessayez."
    if "imap" in low and ("disabled" in low or "not enabled" in low or "not allowed" in low):
        return "L'accès par application (IMAP) est fermé sur ce compte. Il faut l'activer dans les réglages du courriel, puis réessayer."
    if "basicauth" in low or "basic authentication" in low:
        return "Microsoft bloque ce type de connexion pour ce compte. Cette adresse ne peut pas être branchée pour l'instant."
    if any(k in low for k in ("authenticationfailed", "invalid credentials", "login failed", "authentication failed", "invalid login", "[auth", "incorrect", "username and password")) or (isinstance(exc, __import__("imaplib").IMAP4.error) and "login" in low):
        who = "Gmail" if gmail else "Yahoo" if yahoo else "Outlook" if outlook else "Le courriel"
        extra = " Vérifiez aussi que la validation en 2 étapes est activée." if gmail else ""
        return f"{who} refuse ce mot de passe d'application. Vérifiez l'adresse et collez de nouveau le code de 16 lettres (pas le mot de passe habituel).{extra}"
    if isinstance(exc, socket.gaierror):
        return "Le serveur est introuvable. Vérifiez l'adresse du serveur."
    if isinstance(exc, (socket.timeout, TimeoutError)) or "timed out" in low:
        return "Le serveur met trop de temps à répondre. Réessayez dans un moment."
    if isinstance(exc, ssl.SSLError):
        return "La connexion sécurisée avec ce serveur a échoué. Vérifiez l'adresse du serveur."
    if isinstance(exc, (ConnectionError, OSError)):
        return "Impossible de joindre le serveur de courriel. Vérifiez la connexion Internet, puis réessayez."
    return "La connexion n'a pas fonctionné. Vérifiez l'adresse et le mot de passe d'application, puis réessayez."
