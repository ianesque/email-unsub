"""Gmail mode against a fake IMAP server on localhost. No real account is contacted."""
import contextlib
import imaplib
import importlib.util
import io
import json
import os
import re
import socketserver
import sys
import tempfile
import threading
import xml.etree.ElementTree as ET
from datetime import UTC, datetime, timedelta
from email.utils import format_datetime
from pathlib import Path

os.environ["EMAIL_UNSUB_HOME"] = tempfile.mkdtemp()
spec = importlib.util.spec_from_file_location("u", Path(__file__).with_name("unsub.py"))
u = importlib.util.module_from_spec(spec)
spec.loader.exec_module(u)
NOW = datetime.now(UTC)


def mail(sender, subject, days_ago, to="me@example.com", unsub=True):
    h = f"From: {sender}\r\nTo: {to}\r\nSubject: {subject}\r\nDate: {format_datetime(NOW - timedelta(days=days_ago))}\r\n"
    if unsub:
        h += "List-Unsubscribe: <https://x.example/u?1>\r\nList-Unsubscribe-Post: List-Unsubscribe=One-Click\r\n"
    return h.encode() + b"\r\n"


ALL = {
    1: mail("Deals <hi@deals.example>", "Sale", 1),
    2: mail("Shop <hi@shop.example>", "Big sale", 1),
    3: mail("Shop <hi@shop.example>", "Your order #12345 has shipped", 200, unsub=False),
    4: mail("Club News <hi@club.example>", "News", 2),
    5: mail("Letter <letter@substack.com>", "Issue 9", 1),
}
FOLDERS = {
    "[Gmail]/Alle Nachrichten": ("\\All", ALL),
    "[Gmail]/Gesendet": ("\\Sent", {1: mail("me@example.com", "Hello", 5, to="Pat <pat@club.example>", unsub=False)}),
    "[Gmail]/Spam": ("\\Junk", {}),
    "INBOX": ("\\HasNoChildren", {
        1: mail("Deals <hi@deals.example>", "Sale", 1),
        2: mail("Deals <hi@deals.example>", "Old, from before the unsubscribe", 30),
        3: mail("Trick <hi@notdeals.example>", "Different sender", 1),
        4: mail("Letter <letter@substack.com>", "Issue 9", 1),
        5: mail("Other <other@substack.com>", "Another newsletter", 1),
        6: mail("Shop <hi@shop.example>", "Big sale", 1),
    }),
}
queries, moved = [], []


class Server(socketserver.StreamRequestHandler):
    def handle(self):
        def send(b):
            self.wfile.write(b + b"\r\n")

        send(b"* OK ready")
        box, readonly = {}, True
        while raw := self.rfile.readline():
            tag, _, rest = raw.decode().strip().partition(" ")
            cmd = rest.upper()
            if cmd.startswith("CAPABILITY"):
                send(b"* CAPABILITY IMAP4REV1 MOVE X-GM-EXT-1")
            elif cmd.startswith("LIST"):
                for name, (flag, _) in FOLDERS.items():
                    send(f'* LIST (\\HasNoChildren {flag}) "/" "{name}"'.encode())
            elif cmd.startswith(("SELECT", "EXAMINE")):
                box, readonly = FOLDERS[rest.split(" ", 1)[1].strip('"')][1], cmd.startswith("EXAMINE")
                send(f"* {len(box)} EXISTS".encode())
            elif cmd.startswith("UID SEARCH"):
                queries.append(rest)
                send(("* SEARCH " + " ".join(map(str, box))).encode())
            elif cmd.startswith("UID FETCH"):
                for n in map(int, rest.split()[2].split(",")):
                    self.wfile.write(f"* {n} FETCH (UID {n} BODY[HEADER.FIELDS (X)] {{{len(box[n])}}}\r\n".encode() + box[n] + b")\r\n")
            elif cmd.startswith("UID MOVE"):
                assert not readonly
                moved.append(rest)
            elif cmd.startswith("LOGOUT"):
                send(b"* BYE")
                send(f"{tag} OK done".encode())
                return
            send(f"{tag} OK done".encode())


srv = socketserver.ThreadingTCPServer(("127.0.0.1", 0), Server)
srv.daemon_threads = True
threading.Thread(target=srv.serve_forever, daemon=True).start()


def connect():
    con = imaplib.IMAP4("127.0.0.1", srv.server_address[1])
    con.login("me@example.com", "x")
    return con


ok = True


def check(name, good):
    global ok
    ok &= bool(good)
    print("PASS" if good else "FAIL", name)


def run(*args):
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        u.cmd_block(*args)
    return out.getvalue()


u._gmail_connect = connect
u.RUN_DIR.mkdir(parents=True)
u.CONFIG_FILE.write_text(json.dumps({"gmail": "me@example.com", "junk_rules": True}))
with contextlib.redirect_stdout(io.StringIO()):
    u.cmd_scan(30)
got = {d: s["bucket"] for d, s in json.loads(u.SCAN_FILE.read_text())["senders"].items()}
check("scan reads list senders", got["deals.example"] == "ambiguous")
check("receipt sender is probably_keep", got["shop.example"] == "probably_keep")
check("someone the user wrote to is probably_keep", got["club.example"] == "probably_keep")

u.REVIEW_FILE.parent.mkdir(exist_ok=True)
dec = u.RUN_DIR / "decisions.json"
dec.write_text(json.dumps({"unsub": ["shop.example", "deals.example"]}))
out = io.StringIO()
with contextlib.redirect_stdout(out):
    u.cmd_apply(str(dec), True)
check("apply refuses probably_keep unless named", "REFUSED shop.example" in out.getvalue() and "Total: 1 senders" in out.getvalue())

day = (NOW - timedelta(days=10)).date().isoformat()
u.save_state({d: {"name": n, "status": "unsubscribed", "date": day}
              for d, n in {"deals.example": "Deals", "substack.com": "Letter", "shop.example": "Shop"}.items()})
check("dry run moves nothing", "would move 2" in run(True) and not moved and not u.FILTER_FILE.exists())
text = run()
check("moves only new mail from exact unsubscribed senders", re.sub(r"\s+", " ", "".join(moved)).upper() == 'UID MOVE 1,4 "[GMAIL]/SPAM"')
froms = [p.get("value") for p in ET.parse(u.FILTER_FILE).iter("{http://schemas.google.com/apps/2006}property") if p.get("name") == "from"]
check("filter file lists the same senders", froms == ["deals.example OR letter@substack.com"])
u.HISTORY_FILE.unlink()
moved.clear()
check("no evidence, no blocking", "WARNING" in run() and not moved)

sent = []


class SMTP:
    def __init__(self, *a, **k): ...
    def __enter__(self): return self
    def __exit__(self, *a): ...
    def login(self, *a): ...
    def send_message(self, m): sent.append((m["From"], m["To"], m["Subject"]))


u.smtplib.SMTP_SSL, u._gmail_password = SMTP, lambda a: "x"
u._mailto("mailto:leave@list.example?subject=remove%20me")
check("unsubscribe email goes out through Gmail", sent == [("me@example.com", "leave@list.example", "remove me")])
print("ALL PASS" if ok else "SOME FAILED")
sys.exit(not ok)
