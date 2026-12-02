"""Read-only IMAP client class shared by the mail tool and the settings panel connection test.
READ-ONLY mail tools for the agent (IMAP over SSL, several accounts).
Safety by construction:
 - the connection class only lets a short whitelist of IMAP commands leave the process (LOGIN, CAPABILITY, LIST, EXAMINE, SEARCH,
   FETCH with BODY.PEEK only, LOGOUT, NOOP). STORE / COPY / MOVE / APPEND / EXPUNGE / DELETE / CREATE / RENAME / SELECT (read-write)
   / FETCH that would set \\Seen are refused before anything is sent. Folders are always opened with EXAMINE.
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
        for a in args:
            if isinstance(a, (bytes, bytearray)) or (isinstance(a, str) and re.search(r"[\r\n\x00]", a)):
                raise ReadOnlyViolation("refused: literal or control characters in a command")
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
