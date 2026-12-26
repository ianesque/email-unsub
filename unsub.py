#!/usr/bin/env -S uv run --quiet --script
# /// script
# requires-python = ">=3.12"
# dependencies = ["playwright"]
# ///
"""unsub.py — Bulk unsubscribe helper for the email-unsub Claude skill.

Usage (called by the skill, not directly):
  unsub.py setup [--own-domain D]... [--protect D]... [--junk-rules on|off]   # check access, save preferences
  unsub.py scan [--days 180]               # scan Mail.app (all accounts, incl. Gmail), classify the senders
  unsub.py apply <decisions.json> [--dry-run] [--no-browser]  # execute confirmed unsubs, record every decision in the state file
  unsub.py replay <plan.json> [--probe]    # tier 2: run a Sonnet plan for pages the browser could not finish
  unsub.py browse-probe <domain>...        # test: open the named senders' unsubscribe pages, never click
  unsub.py mark <status> <domain>...       # record a status by hand (e.g. kept, spam_no_action)
  unsub.py block [--dry-run]               # make Mail's Junk rules match the unsubscribed senders
  unsub.py extract-senders                 # Gmail-MCP fallback: read search JSON from stdin, return compact sender list
  unsub.py extract-urls                    # Gmail-MCP fallback: read email body from stdin, return unsub URLs as JSON
  unsub.py logged-domains                  # JSON array of domains already in the state file
  unsub.py validate-post <url>             # safety-check a POST URL
  unsub.py validate-mailto <url>           # safety-check a mailto URL
  unsub.py execute-post <url>              # send one RFC 8058 POST unsub
  unsub.py execute-mailto <url>            # send one mailto unsub via Mail.app
  unsub.py report                          # summarize the audit log

Data: ~/.local/share/email-unsub (EMAIL_UNSUB_HOME overrides).
Requires macOS, Mail.app, and Full Disk Access for the calling app to read ~/Library/Mail.
"""
import asyncio
import contextlib
import email
import email.policy
import glob
import ipaddress
import json
import os
import re
import socket
import sqlite3
import subprocess
import sys
import threading
import time
import urllib.parse
import urllib.request
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from email.parser import BytesHeaderParser
from email.utils import getaddresses, parsedate_to_datetime
from pathlib import Path

# Everything the tool writes lives here (private to the user); EMAIL_UNSUB_HOME moves it
DATA_DIR = Path(os.environ.get('EMAIL_UNSUB_HOME') or Path.home() / '.local/share/email-unsub').expanduser()
RUN_DIR = DATA_DIR / 'run'  # working files of the current run
LOG_FILE = DATA_DIR / 'log.jsonl'
STATE_FILE = DATA_DIR / 'state.json'
CONFIG_FILE = DATA_DIR / 'config.json'
MAIL_ROOT = Path.home() / 'Library/Mail'
SCAN_FILE = RUN_DIR / 'scan.json'
AMBIGUOUS_FILE = RUN_DIR / 'ambiguous.tsv'
REVIEW_FILE = RUN_DIR / 'review.txt'
PEOPLE_FILE = RUN_DIR / 'people_charities.txt'
RESULTS_FILE = RUN_DIR / 'results.txt'
OUTLINE_FILE = RUN_DIR / 'outlines.json'
PROBE_OUTLINE_FILE = RUN_DIR / 'outlines_probe.json'
MANUAL_FILE = RUN_DIR / 'manual.txt'
BLOCK_FILE = RUN_DIR / 'blocked.txt'

DEFAULT_CONFIG = {
    'own_domains': [],    # the user's own mail domains: never unsubscribed
    'protect': [],        # extra domains the Junk rules must never block (subdomains included)
    'junk_rules': False,  # True: unsubscribed senders also go to Junk through Mail.app rules
}
STATUSES = {'unsubscribed', 'attempted_failed', 'blocked_validator', 'spam_no_action', 'kept', 'manual_needed'}
LEAK_GRACE = timedelta(days=7)
MAX_PLAN_ROUNDS = 5  # model-planned rounds per page before it goes to the manual list
_LOG_LOCK = threading.Lock()

# ---------------------------------------------------------------------------
# Security: personal email provider domains
# A mailto to one of these is suspicious unless the local-part looks like
# an unsubscribe address (e.g. "list-unsub-xyz@gmail.com" from an ESP).
# We block if it looks like a human address on these domains.
# ---------------------------------------------------------------------------
PERSONAL_EMAIL_DOMAINS = {
    'gmail.com', 'googlemail.com',
    'icloud.com', 'me.com', 'mac.com',
    'yahoo.com', 'yahoo.co.uk', 'ymail.com',
    'hotmail.com', 'hotmail.co.uk', 'hotmail.fr',
    'outlook.com', 'live.com', 'msn.com',
    'aol.com', 'protonmail.com', 'proton.me',
    'fastmail.com', 'hey.com',
}

# Local-part patterns that indicate a real ESP/list unsubscribe address
# even when hosted on a personal provider (rare but valid)
UNSUB_LOCALPART_RE = re.compile(
    r'(unsub|unsubscribe|opt.?out|remove|optout|leave|list-|bounce|noreply|no-reply)',
    re.IGNORECASE,
)

# ---------------------------------------------------------------------------
# Rule-based classification (mirrors the guardrails in SKILL.md)
# ---------------------------------------------------------------------------
RISKY_TLDS = {
    'top', 'shop', 'xyz', 'click', 'link', 'blog', 'icu', 'buzz', 'monster', 'rest',
    'cfd', 'sbs', 'cyou', 'bond', 'quest', 'lol', 'mom', 'beauty', 'hair', 'skin',
    'autos', 'boats', 'homes', 'yachts', 'motorcycles', 'pics', 'gdn', 'loan', 'win',
    'bid', 'date', 'review', 'stream', 'download', 'racing', 'cricket', 'party', 'work', 'id',
}
SAFE_ROOTS = {
    'paypal.com', 'apple.com', 'amazon.com', 'google.com', 'microsoft.com', 'github.com',
    'linkedin.com', 'xbox.com', 'opower.com', 'vrbo.com', 'zillow.com', 'airbnb.com', 'zoom.us',
}
CRITICAL_RE = re.compile(
    r'\b(bank|banking|credit ?union|chase|wells ?fargo|bofa|bankofamerica|capital ?one|capitalone|'
    r'amex|americanexpress|fidelity|vanguard|schwab|etrade|robinhood|paypal|venmo|stripe|coinbase|'
    r'turbotax|intuit|irs|loan|mortgage|insurance|geico|safeco|allstate|statefarm|'
    r'medical|pharmacy|cvs|walgreens|kaiser|mychart|dental|clinic|hospital|labcorp|questdiagnostics|'
    r'unitedhealth|usps|dmv|1password|lastpass|authy|okta|lifelock|pge|pg&e|utility|utilities|'
    r'comcast|xfinity|verizon|t-?mobile|at&t|hoa)\b',
    re.IGNORECASE,
)
CRITICAL_SUBJECT_RE = re.compile(
    r'invoice|receipt|your order|order confirm|billing|renewal|statement is ready|payment (due|received|confirm)|'
    r'password|verification code|security (alert|code)|appointment|prescription',
    re.IGNORECASE,
)
BRAND_WORDS_RE = re.compile(
    r'\b(store|shop|center|centre|corp|inc|llc|group|media|news|times|daily|party|magazine|press|journal|'
    r'network|capital|tech|digital|auto|direct|supply|international|global|national|american|substack|'
    r'beehiiv|team|club|deals|sale|official|support|weekly|update|newsletter|co|company|the)\b',
    re.IGNORECASE,
)
PERSON_RE = re.compile(r"^[A-Z][a-z]+(?: [A-Z]\.?)?(?: [A-Z][a-zA-Z'\-]+){1,2}$")
CHARITY_RE = re.compile(
    r'foundation|relief|rescue|shelter|food bank|hunger|homeless|orphan|\baid\b|mission|ministr|outreach|'
    r'fellowship|compassion|mercy|samaritan|gospel|bible|prayer|church|chapel|habitat|world vision|'
    r'veterans|wounded warrior|community action|legal aid',
    re.IGNORECASE,
)

# Private / loopback ranges for SSRF protection
_PRIVATE_NETS = [
    ipaddress.ip_network('127.0.0.0/8'),
    ipaddress.ip_network('10.0.0.0/8'),
    ipaddress.ip_network('172.16.0.0/12'),
    ipaddress.ip_network('192.168.0.0/16'),
    ipaddress.ip_network('169.254.0.0/16'),  # link-local
    ipaddress.ip_network('::1/128'),
    ipaddress.ip_network('fc00::/7'),
]


def _is_private_ip(host: str) -> bool:
    """Return True only if host *positively* resolves to a private/loopback address.
    DNS failures (timeout, NXDOMAIN, network error) return False — let the HTTP
    request fail naturally rather than blocking a legitimate sender pre-flight."""
    try:
        addr = socket.getaddrinfo(host, None)[0][4][0]
        ip = ipaddress.ip_address(addr)
        return any(ip in net for net in _PRIVATE_NETS)
    except Exception:
        # DNS failure is not evidence of a private address — don't block
        return False


# ---------------------------------------------------------------------------
# Security: validate a POST URL
# ---------------------------------------------------------------------------

def validate_post_url(url: str) -> tuple[bool, str]:
    """
    Return (ok, reason). ok=False means the URL must not be POSTed to.
    Checks:
      - Must be http(s); plain HTTP is allowed (unsub requests carry no credentials)
      - Host must not be a private/loopback IP or hostname
      - Must have a non-empty path (bare domain root is suspicious)
    """
    try:
        p = urllib.parse.urlparse(url)
    except Exception:
        return False, 'URL could not be parsed'

    if p.scheme not in ('https', 'http'):
        return False, f'URL uses {p.scheme!r} — only http(s) can be POSTed to'

    host = p.hostname or ''
    if not host:
        return False, 'URL has no hostname'

    # Block raw IP addresses entirely (legitimate ESPs don't use IPs)
    try:
        ipaddress.ip_address(host)
        return False, f'URL targets a raw IP address ({host}) — legitimate unsubscribe endpoints use domain names'
    except ValueError:
        pass  # it's a hostname, continue

    if _is_private_ip(host):
        return False, f'URL resolves to a private/internal address ({host}) — SSRF blocked'

    # Bare domain with no path AND no query string is suspicious (e.g. https://example.com)
    # But root path with a query string is valid (e.g. https://host?token=abc or https://host/?token=abc)
    if (not p.path or p.path == '/') and not p.query:
        return False, 'URL has no path or query — suspicious for an unsubscribe endpoint'

    return True, 'ok'


# ---------------------------------------------------------------------------
# Security: validate a mailto URL
# ---------------------------------------------------------------------------

def validate_mailto_url(mailto: str) -> tuple[bool, str]:
    """
    Return (ok, reason). ok=False means the mailto must not be sent.
    Checks:
      - Must be a mailto: scheme
      - to_addr must look like a valid email address
      - If recipient domain is a personal email provider, local-part must
        match an unsubscribe pattern (guards against emailing real people)
    """
    try:
        parsed = urllib.parse.urlparse(mailto)
    except Exception:
        return False, 'Could not parse mailto URL'

    if parsed.scheme.lower() != 'mailto':
        return False, f'Expected mailto: scheme, got {parsed.scheme!r}'

    to_addr = parsed.path.strip()

    # Basic email shape check
    if not re.match(r'^[^@\s]+@[^@\s]+\.[^@\s]+$', to_addr):
        return False, f'Recipient {to_addr!r} does not look like a valid email address'

    local, _, domain = to_addr.partition('@')
    domain = domain.lower()

    if domain in PERSONAL_EMAIL_DOMAINS:
        if not UNSUB_LOCALPART_RE.search(local):
            return False, (
                f'Recipient {to_addr!r} appears to be a personal inbox on {domain} '
                f'(local-part {local!r} does not match an unsubscribe pattern). '
                f'Sending here could email a real person.'
            )

    return True, 'ok'


# ---------------------------------------------------------------------------
# Security: sanitize strings for AppleScript interpolation
# ---------------------------------------------------------------------------

def _applescript_safe(value: str, max_len: int = 200) -> str:
    """
    Strip everything except printable ASCII minus AppleScript-dangerous chars.
    AppleScript string delimiters are double-quotes; backslash has no escape
    meaning inside AS strings, but we strip it anyway to be safe.
    Newlines would break the heredoc; curly braces could close property records.
    """
    safe = re.sub(r'[^\x20-\x7E]', '', value)           # non-printable
    safe = re.sub(r'[\"\'\\{}\n\r]', '', safe)            # AS-dangerous
    return safe[:max_len]


# ---------------------------------------------------------------------------
# State file: single source of truth
# { "domain": {"name": "...", "status": "...", "date": "YYYY-MM-DD"} }
# ---------------------------------------------------------------------------

def load_config() -> dict:
    return DEFAULT_CONFIG | (json.loads(CONFIG_FILE.read_text()) if CONFIG_FILE.exists() else {})


def in_domains(domain: str, listed: list[str]) -> bool:
    return any(domain == d or domain.endswith('.' + d) for d in listed)


def load_state() -> dict[str, dict]:
    return json.loads(STATE_FILE.read_text()) if STATE_FILE.exists() else {}


def save_state(state: dict[str, dict]) -> None:
    tmp = STATE_FILE.with_suffix('.tmp')
    tmp.write_text(json.dumps(dict(sorted(state.items())), indent=2, ensure_ascii=False))
    tmp.replace(STATE_FILE)


def kept_match(domain: str, state: dict[str, dict]) -> str | None:
    """Return the kept state key covering domain (exact or parent domain), else None."""
    parts = domain.split('.')
    for i in range(len(parts) - 1):
        key = '.'.join(parts[i:])
        if state.get(key, {}).get('status') == 'kept':
            return key
    return None


def root_domain(domain: str) -> str:
    return '.'.join(domain.split('.')[-2:])


def classify(s: dict, state: dict[str, dict]) -> tuple[str, str]:
    """Rule-based bucket for one sender: (bucket, reason).
    Buckets: kept, processed, own, spam, keep, review, ambiguous."""
    d = s['domain']
    if k := kept_match(d, state):
        return 'kept', f'state: kept ({k})'
    if d in state:
        return 'processed', f"state: {state[d]['status']}"
    if in_domains(d, load_config()['own_domains']):
        return 'own', 'own domain'
    if d in PERSONAL_EMAIL_DOMAINS:
        return 'spam', 'freemail bulk sender'
    if d.rsplit('.', 1)[-1] in RISKY_TLDS and root_domain(d) not in SAFE_ROOTS:
        return 'spam', 'risky TLD'
    if d.endswith(('.gov', '.mil')):
        return 'keep', 'government'
    text = f"{d} {s['name']}"
    if m := CRITICAL_RE.search(d.replace('-', ' ')):
        return 'keep', f'critical service ({m.group(0)})'
    # Critical-sounding name or subject on an unrelated domain: legit service or spoof — needs judgment
    if m := CRITICAL_RE.search(s['name']):
        return 'ambiguous', f'CHECK: critical name ({m.group(0)}) on unrelated domain — keep if real, spam if spoof'
    if any(CRITICAL_SUBJECT_RE.search(x) for x in s['subjects']):
        return 'ambiguous', 'CHECK: transactional subject — keep if a real account, spam if not'
    name = s['name'].strip()
    if PERSON_RE.match(name) and not BRAND_WORDS_RE.search(name):
        return 'review', 'looks like a person'
    if CHARITY_RE.search(text) or (d.endswith(('.org', '.edu')) and not BRAND_WORDS_RE.search(name)):
        return 'review', 'looks like a charity/nonprofit'
    return 'ambiguous', ''


# ---------------------------------------------------------------------------
# Extract unsubscribe URLs from email body text (HTML or plain text)
# Reads from stdin, prints JSON with extracted URLs.
# ---------------------------------------------------------------------------

# Patterns for finding unsubscribe URLs in email bodies
_UNSUB_HREF_RE = re.compile(
    r'<a\s[^>]*href=["\']([^"\']+)["\'][^>]*>([^<]*)</a>',
    re.IGNORECASE | re.DOTALL,
)
_UNSUB_KEYWORDS = re.compile(
    r'unsub|opt[\-_\s]?out|email[\-_\s]?preferences|manage[\-_\s]?subscriptions',
    re.IGNORECASE,
)
_UNSUB_PATH_RE = re.compile(
    r'https?://[^\s"\'<>]+(?:/unsub|/opt[\-_]?out|/unsubscribe|unsubscribe=)[^\s"\'<>]*',
    re.IGNORECASE,
)


def cmd_extract_senders() -> None:
    """Read Gmail MCP search results JSON from stdin, group by sender domain, print compact JSON.

    Filters out domains already in the state file.
    Input: raw MCP tool result JSON (array with text field containing messages JSON)
    Output: JSON array of {domain, name, count, subjects, message_id}
    """
    raw = sys.stdin.read()
    data = json.loads(raw)

    # MCP returns [{type: "text", text: "..."}]
    text = data[0]['text'] if isinstance(data, list) and data else raw
    parsed = json.loads(text)
    messages = parsed.get('messages', [])

    state = load_state()

    senders: dict[str, dict] = {}
    for msg in messages:
        h = msg.get('headers', {})
        from_raw = h.get('From', '')
        domain = sender_domain(from_raw)

        if domain in state or kept_match(domain, state):
            continue

        subject = h.get('Subject', '')
        mid = msg.get('messageId', '')

        if domain not in senders:
            senders[domain] = {
                'domain': domain,
                'name': sender_name(from_raw),
                'count': 0,
                'subjects': [],
                'message_id': mid,
            }
        s = senders[domain]
        s['count'] += 1
        if subject and len(s['subjects']) < 3 and subject not in s['subjects']:
            s['subjects'].append(subject[:80])

    result = sorted(senders.values(), key=lambda x: -x['count'])
    # Compact output: one line per sender for readability
    print(json.dumps(result, separators=(',', ':')))


def cmd_extract_urls() -> None:
    """Read email body from stdin, extract unsubscribe URLs, print JSON."""
    body = sys.stdin.read()
    http_urls: list[str] = []
    mailto_urls: list[str] = []
    seen: set[str] = set()

    # 1. HTML <a href> tags where href or link text contains unsub keywords
    for match in _UNSUB_HREF_RE.finditer(body):
        href, text = match.group(1), match.group(2)
        if _UNSUB_KEYWORDS.search(href) or _UNSUB_KEYWORDS.search(text):
            url = href.strip()
            if url.startswith('mailto:'):
                if url not in seen:
                    mailto_urls.append(url)
                    seen.add(url)
            elif url.startswith('http') and url not in seen:
                http_urls.append(url)
                seen.add(url)

    # 2. Plain-text URLs with unsubscribe in path/query
    for match in _UNSUB_PATH_RE.finditer(body):
        url = match.group(0).rstrip('.,;)>]')
        if url not in seen:
            http_urls.append(url)
            seen.add(url)

    print(json.dumps({
        'http_urls': http_urls[:5],
        'mailto_urls': mailto_urls[:3],
    }))


def cmd_logged_domains() -> None:
    """Print JSON array of domains already recorded in the state file."""
    print(json.dumps(sorted(load_state())))


# ---------------------------------------------------------------------------
# emlx parsing (headers only — ~15x faster than parsing whole messages)
# ---------------------------------------------------------------------------

_HEADER_PARSER = BytesHeaderParser(policy=email.policy.default)


def parse_emlx_headers(path: str) -> email.message.EmailMessage | None:
    try:
        with open(path, 'rb') as f:
            data = f.read(65536)
        start = data.index(b'\n') + 1
        end = data.find(b'\n\n', start)
        return _HEADER_PARSER.parsebytes(data[start:end if end > 0 else None])
    except (OSError, ValueError):
        return None


def extract_unsub(msg: email.message.EmailMessage) -> tuple[list[str], list[str], bool]:
    header = str(msg.get('List-Unsubscribe', '') or '')
    post = str(msg.get('List-Unsubscribe-Post', '') or '')
    is_one_click = 'List-Unsubscribe=One-Click' in post
    http_urls = re.findall(r'<\s*(https?://[^>\s]+)\s*>', header)
    mailto_urls = re.findall(r'<\s*(mailto:[^>\s]+)\s*>', header, re.IGNORECASE)
    return http_urls, mailto_urls, is_one_click


def sender_domain(from_header: str) -> str:
    match = re.search(r'@([\w.\-]+)', from_header)
    return match.group(1).lower() if match else from_header.lower()


def recipient(msg: email.message.EmailMessage) -> str:
    for h in ('Delivered-To', 'X-Original-To', 'To'):
        for _, addr in getaddresses([str(v) for v in (msg.get_all(h) or [])]):
            if '@' in addr:
                return addr.lower()
    return ''


def sender_name(from_header: str) -> str:
    match = re.match(r'^"?([^"<]+)"?\s*<', from_header)
    if match:
        return match.group(1).strip()
    match = re.search(r'[\w.+-]+@[\w.+-]+', from_header)
    return match.group(0) if match else from_header


# ---------------------------------------------------------------------------
# Scan Mac Mail (every account Mail.app syncs)
# ---------------------------------------------------------------------------

def _all_emlx() -> list[str]:
    out = []
    for root, _, files in os.walk(MAIL_ROOT):
        out.extend(os.path.join(root, f) for f in files if f.endswith('.emlx'))
    return out


def _recent_emlx(cutoff: datetime) -> tuple[list[str], str]:
    """Use Mail's Envelope Index to pick only messages received since cutoff.
    emlx files are named <messages.ROWID>[.partial].emlx. Falls back to every file."""
    files = _all_emlx()
    dbs = sorted(glob.glob(str(MAIL_ROOT / 'V*/MailData/Envelope Index')))
    if not dbs:
        return files, 'full walk (no index)'
    try:
        con = sqlite3.connect(f'file:{dbs[-1]}?mode=ro', uri=True)
        rows = {r[0] for r in con.execute(
            'select ROWID from messages where date_received >= ?', (int(cutoff.timestamp()),))}
        con.close()
    except sqlite3.Error as e:
        return files, f'full walk (index error: {e})'
    picked = [p for p in files if os.path.basename(p).split('.', 1)[0].isdigit()
              and int(os.path.basename(p).split('.', 1)[0]) in rows]
    return picked, 'Envelope Index'


def _msg_date(msg: email.message.EmailMessage) -> datetime | None:
    try:
        dt = parsedate_to_datetime(str(msg.get('Date', '')))
        return dt if dt.tzinfo else dt.replace(tzinfo=UTC)
    except (TypeError, ValueError):
        return None


def cmd_scan(days: int) -> None:
    t0 = time.time()
    now = datetime.now(UTC)
    cutoff = now - timedelta(days=days)
    files, source = _recent_emlx(cutoff)
    if not files:
        print(json.dumps({'error': 'no_emlx_files', 'hint': 'Grant Full Disk Access to the app running Claude'}))
        return

    state = load_state()
    unsub_dates = {d: datetime.fromisoformat(v['date']).replace(tzinfo=UTC)
                   for d, v in state.items() if v.get('status') == 'unsubscribed' and v.get('date')}

    senders: dict[str, dict] = {}
    leaks: dict[str, dict] = {}
    scanned = 0
    for path in files:
        msg = parse_emlx_headers(path)
        if not msg:
            continue
        dt = _msg_date(msg)
        if dt and dt < cutoff:
            continue
        scanned += 1
        from_raw = str(msg.get('From', '') or '')
        domain = sender_domain(from_raw)
        subject = str(msg.get('Subject', '') or '')

        if domain in unsub_dates and dt and dt > unsub_dates[domain] + LEAK_GRACE:
            lk = leaks.setdefault(domain, {'domain': domain, 'since': state[domain]['date'], 'count': 0, 'last': ''})
            lk['count'] += 1
            lk['last'] = max(lk['last'], dt.date().isoformat())
            lk.setdefault('subject', subject[:70])

        http_urls, mailto_urls, is_one_click = extract_unsub(msg)
        if not http_urls and not mailto_urls:
            continue

        s = senders.setdefault(domain, {
            'domain': domain, 'name': sender_name(from_raw), 'count': 0, 'subjects': [],
            'http_url': '', 'mailto_url': '', 'one_click': False, 'to': '',
        })
        s['to'] = s['to'] or recipient(msg)
        s['count'] += 1
        if subject and len(s['subjects']) < 2 and subject[:70] not in s['subjects']:
            s['subjects'].append(subject[:70])
        # Prefer a one-click URL; otherwise keep the first seen
        if http_urls and (not s['http_url'] or (is_one_click and not s['one_click'])):
            s['http_url'] = http_urls[0]
        if mailto_urls and not s['mailto_url']:
            s['mailto_url'] = mailto_urls[0]
        s['one_click'] = s['one_click'] or (is_one_click and bool(http_urls))

    buckets: dict[str, list[dict]] = defaultdict(list)
    for s in sorted(senders.values(), key=lambda x: -x['count']):
        s['method'] = 'one-click' if s['one_click'] else 'link' if s['http_url'] else 'mailto'
        s['bucket'], s['reason'] = classify(s, state)
        buckets[s['bucket']].append(s)

    SCAN_FILE.write_text(json.dumps({
        'scanned_at': now.isoformat(), 'days': days, 'senders': {s['domain']: s for s in senders.values()},
        'leaks': sorted(leaks.values(), key=lambda x: -x['count']),
    }, ensure_ascii=False))

    def line(s: dict) -> str:
        subj = ' / '.join(s['subjects'])
        return f"{s['domain']}\t{s['count']}\t{s['method']}\t{s['name']}\t{subj}\t{s['reason']}"

    AMBIGUOUS_FILE.write_text('domain\tcount\tmethod\tname\tsubjects\tflag\n' + '\n'.join(line(s) for s in buckets['ambiguous']) + '\n')
    PEOPLE_FILE.write_text('\n'.join(f"{s['domain']}\t{s['count']}\t{s['name']}\t{s['reason']}" for s in buckets['review']) + '\n')

    print(f'Scanned {scanned} messages from the last {days} days via {source} in {time.time() - t0:.1f}s')
    print(f'Senders with List-Unsubscribe: {len(senders)}')
    for b in ('kept', 'processed', 'own', 'spam', 'keep', 'review', 'ambiguous'):
        print(f'  {b:10} {len(buckets[b])}')
    print(f'Leaks (unsubscribed >7d ago, still sending): {len(leaks)}')
    print(f'Files: {SCAN_FILE}  {AMBIGUOUS_FILE}  {PEOPLE_FILE}')
    if buckets['keep']:
        print('\n--- auto KEEP (critical) ---')
        for s in buckets['keep']:
            print(f"{s['domain']}\t{s['count']}\t{s['name']}\t{s['reason']}")
    if len(buckets['ambiguous']) <= 60:
        print('\n--- ambiguous (domain, count, method, name, subjects) ---')
        for s in buckets['ambiguous']:
            print(line(s))
    else:
        print(f"\n{len(buckets['ambiguous'])} ambiguous senders — too many to print; classify from {AMBIGUOUS_FILE}")
    if leaks:
        print('\n--- leaks ---')
        for lk in sorted(leaks.values(), key=lambda x: -x['count'])[:30]:
            print(f"{lk['domain']}\t{lk['count']} since {lk['since']}\tlast {lk['last']}\t{lk['subject']}")


# ---------------------------------------------------------------------------
# Apply decisions: execute confirmed unsubs and record every decision
# decisions.json: {"unsub": [domains], "keep": [domains], "spam": [domains]}
# Rule-classified spam from the scan is recorded as spam_no_action automatically.
# ---------------------------------------------------------------------------

def _post(url: str) -> bool:
    try:
        req = urllib.request.Request(
            url,
            data=b'List-Unsubscribe=One-Click',
            method='POST',
            # Some providers answer urllib's default User-Agent with 403
            headers={'Content-Type': 'application/x-www-form-urlencoded', 'User-Agent': 'email-unsub'},
        )
        with urllib.request.urlopen(req, timeout=15) as resp:
            ok = resp.status < 400
    except (OSError, ValueError):
        ok = False
    _log_action(url, 'one_click_post', ok)
    return ok


def _mailto(mailto: str) -> bool:
    parsed = urllib.parse.urlparse(mailto)
    to_addr = _applescript_safe(parsed.path.strip())
    params = urllib.parse.parse_qs(parsed.query)
    subject = _applescript_safe(params.get('subject', ['Unsubscribe'])[0])
    if not re.match(r'^[^@\s]+@[^@\s]+\.[^@\s]+$', to_addr):
        _log_action(mailto, 'mailto', False, blocked='invalid to_addr after sanitize')
        return False
    script = (
        'tell application "Mail"\n'
        f'    set m to make new outgoing message with properties {{subject:"{subject}", content:""}}\n'
        '    tell m\n'
        f'        make new to recipient at end of to recipients with properties {{address:"{to_addr}"}}\n'
        '    end tell\n'
        '    send m\n'
        'end tell'
    )
    result = subprocess.run(['osascript', '-e', script], check=False, capture_output=True, timeout=30)
    ok = result.returncode == 0
    _log_action(mailto, 'mailto', ok)
    return ok


def _unsub_one(s: dict, allow_mailto: bool) -> tuple[str, str]:
    """One-click POST (only when the sender supports RFC 8058), then mailto.
    A link-only sender returns needs_browser. Returns (status, detail)."""
    blocked, attempted, link_ok = [], False, False
    if s['http_url']:
        ok, reason = validate_post_url(s['http_url'])
        if not ok:
            blocked.append(reason)
            _log_action(s['http_url'], 'one_click_post', False, blocked=reason)
        else:
            link_ok = True
            if s['one_click']:
                attempted = True
                if _post(s['http_url']):
                    return 'unsubscribed', 'post'
    if s['mailto_url']:
        ok, reason = validate_mailto_url(s['mailto_url'])
        if not ok:
            blocked.append(reason)
            _log_action(s['mailto_url'], 'mailto', False, blocked=reason)
        elif not allow_mailto:
            return 'pending_mailto', ''
        else:
            attempted = True
            if _mailto(s['mailto_url']):
                return 'unsubscribed', 'mailto'
    if link_ok:
        return 'needs_browser', ''
    if attempted:
        return 'attempted_failed', 'server rejected request'
    if blocked:
        return 'blocked_validator', '; '.join(blocked)
    return 'manual_needed', 'no unsubscribe URL'


# ---------------------------------------------------------------------------
# Browser unsubscribe for link-only senders (and one-click/mailto failures)
# Tier 1: Playwright heuristics, no AI. Tier 2: replay a plan written by a
# Sonnet subagent from the saved page outline. Page content is untrusted: the
# script only clicks, ticks boxes, or types the recipient's own address, on
# elements present in the outline, and never leaves the sender's site or ESP.
# ---------------------------------------------------------------------------
ESP_ROOTS = {
    'mailchimp.com', 'list-manage.com', 'mcsv.net', 'campaign-archive.com', 'klaviyo.com', 'klclick.com',
    'klclick1.com', 'klclick2.com', 'klclick3.com', 'exacttarget.com', 'salesforce.com', 'sfmc-content.com',
    'marketingcloudapps.com', 'force.com', 'hubspot.com', 'hs-sites.com', 'hubspotemail.net', 'hubspotlinks.com',
    'constantcontact.com', 'ctctcdn.com', 'braze.com', 'iterable.com', 'sendgrid.net', 'mailgun.org',
    'sparkpostmail.com', 'createsend.com', 'cmail19.com', 'cmail20.com', 'attentivemobile.com', 'omnisend.com',
    'activehosted.com', 'aweber.com', 'convertkit.com', 'ck.page', 'kit.com', 'beehiiv.com', 'substack.com',
    'mailerlite.com', 'sendinblue.com', 'brevo.com', 'emarsys.net', 'responsys.net', 'bluecore.com',
    'listrak.com', 'cordial.io', 'sailthru.com', 'zetaglobal.net', 'acoustic.com', 'silverpop.com', 'e2ma.net',
    'myemma.com', 'getresponse.com', 'icontact.com', 'mailjet.com', 'customer.io', 'marketo.com', 'mktoweb.com',
    'mktomail.com', 'pardot.com', 'eloqua.com', 'shopify.com', 'shopifyemail.com', 'ccsend.com', 'flodesk.com',
    'keap.com', 'infusionsoft.com', 'blackbaud.com', 'everyaction.com', 'ngpvan.com', 'anedot.com', 'winred.com',
}
_SECOND_LEVEL = {'co.uk', 'org.uk', 'ac.uk', 'com.au', 'net.au', 'co.nz', 'com.br', 'co.jp', 'com.mx', 'co.za', 'com.de'}

SUCCESS_RE = re.compile(
    r"you(?:'ve| have)? (?:now )?(?:been |successfully )+(?:unsubscribed|removed|opted[- ]out)"
    r"|you(?:'re| are) (?:now |currently |successfully )*(?:unsubscribed|opted[- ]out|removed from)"
    r"|(?:successfully|has been|have been|was|were|is now) (?:unsubscribed|removed from|opted[- ]out)"
    r"|unsubscri(?:be|ption)d? (?:was |is |has been )?(?:successful|complete|confirmed|processed)"
    r"|already (?:been )?unsubscribed|no longer (?:be )?subscribed|\"event\"\s*:\s*\"unsubscribe\"", re.I)
WEAK_SUCCESS_RE = re.compile(
    r"you(?:'ll| will) no longer (?:receive|get)|(?:preferences|settings|changes) (?:have been |were |are )?(?:saved|updated)", re.I)
PRIMARY_RE = re.compile(
    r"^(?:yes[,!.]?\s*)?(?:please\s+)?(?:unsubscribe|opt[- ]?out|remove me)(?:\s+(?:me|now|anyway))?"
    r"(?:\s+from\s+[\w '&.-]{1,40})?[.!]?$", re.I)
CONFIRM_RE = re.compile(
    r"^(?:yes[,!]?\s*)?(?:confirm|i'm sure|i am sure)(?:\s+(?:unsubscribe|unsubscription|opt[- ]?out|removal))?[.!]?$"
    r"|^(?:unsubscribe|opt[- ]?out) confirm$", re.I)
SUBMIT_RE = re.compile(
    r"^(?:submit|save|save (?:my )?(?:email )?(?:preferences|changes|settings)"
    r"|update(?: (?:my )?(?:email )?(?:preferences|subscriptions?|settings))?|change subscription|continue|done)[.!]?$", re.I)
AVOID_RE = re.compile(
    r"resubscribe|re-subscribe|keep me|\bstay\b|cancel|don't|do not|\bno,|sign ?in|log ?in|\bback\b|(?<!un)subscribe\b|manage", re.I)
OPTOUT_RE = re.compile(
    r"unsubscribe(?: me)? from (?:all|everything)|opt[- ]?out of (?:all|everything)|remove me from all"
    r"|no (?:more |further )?emails|stop all emails|do not send me any|^no,? (?:please )?stop sending", re.I)
EMAIL_AVOID_RE = re.compile(r'change|new e-?mail|friend|forward|re-?enter', re.I)
CAPTCHA_RE = re.compile(r'recaptcha|hcaptcha|turnstile|challenges\.cloudflare\.com|captcha', re.I)
INJECTION_RE = re.compile(
    r"ignore (?:all |any )?(?:previous|prior|above|earlier) (?:instructions|prompts)|system prompt|as an ai\b"
    r"|you are (?:an? )?(?:ai|assistant|language model|llm|agent)\b"
    r"|(?:ai|llm) (?:agent|assistant)s?[,:]? (?:must|should|please)", re.I)
DEAD_RE = re.compile(
    r"method not allowed|\b40[0345]\b|cannot (?:get|post) /|page not found|can.t find that page|page (?:doesn.t|does not) exist"
    r"|invalid unsubscribe|link (?:disabled|expired)|an error (?:has )?occurred|endpoint should not be called|bad request", re.I)

_OUTLINE_JS = """() => {
  const sel = 'a,button,input:not([type=hidden]),select,textarea,[onclick],'
    + '[role=button],[role=link],[role=checkbox],[role=radio],[role=switch]';
  // Lightweight engines have partial layout: where no element has a size, judge visibility by CSS alone
  const sized = x => { const r = x.getBoundingClientRect(); return r.width > 0 && r.height > 0; };
  const layout = [...document.querySelectorAll('body *')].slice(0, 300).some(sized);
  const shown = e => { for (let x = e; x && x.nodeType === 1; x = x.parentElement) {
    const s = getComputedStyle(x);
    if (s.display === 'none' || s.visibility === 'hidden' || x.hidden || x.getAttribute('aria-hidden') === 'true') return false;
  } return true; };
  const vis = e => shown(e) && (!layout || sized(e));
  // element.labels is not reliable in every engine, so look labels up by hand
  const labelsOf = e => {
    const out = e.id ? [...document.querySelectorAll('label[for="' + e.id.replace(/["\\\\]/g, '\\\\$&') + '"]')] : [];
    const c = e.closest('label');
    if (c && !out.includes(c)) out.push(c);
    return out;
  };
  const label = e => {
    let t = e.getAttribute('aria-label') || '';
    if (!t && ['INPUT', 'SELECT', 'TEXTAREA'].includes(e.tagName)) t = labelsOf(e).map(l => l.innerText).join(' ');
    if (!t && e.closest('label')) t = e.closest('label').innerText;
    if (!t) t = e.innerText || (e.tagName === 'INPUT' && ['submit', 'button'].includes(e.type) ? e.value : '')
      || e.getAttribute('placeholder') || e.getAttribute('title') || e.getAttribute('alt') || '';
    return t.replace(/\\s+/g, ' ').trim().slice(0, 80);
  };
  const kind = e => {
    const tag = e.tagName.toLowerCase(), type = (e.getAttribute('type') || '').toLowerCase(), role = e.getAttribute('role') || '';
    if (tag === 'input' && ['checkbox', 'radio'].includes(type)) return type;
    if (['checkbox', 'radio', 'switch'].includes(role)) return role === 'switch' ? 'checkbox' : role;
    if (tag === 'button' || role === 'button' || e.hasAttribute('data-ur-btn')) return 'button';
    if (tag === 'input' && ['submit', 'button', 'image'].includes(type)) return 'button';
    if (tag === 'a' || role === 'link') return 'link';
    if (tag === 'select') return 'select';
    const hint = [type, e.name, e.id, e.getAttribute('placeholder'), e.getAttribute('autocomplete')].join(' ');
    if (type === 'email' || /e-?mail/i.test(hint) || /e-?mail/i.test(label(e))) return 'email';
    return 'text';
  };
  const els = [];
  document.querySelectorAll('[data-ur]').forEach(e => e.removeAttribute('data-ur'));
  const all = [...document.querySelectorAll(sel)].filter(e => vis(e) && !e.disabled);
  // Script-driven "buttons": short pointer-cursor elements not inside or around a real control
  for (const e of document.querySelectorAll('div,span,li,td,p')) {
    const txt = (e.innerText || '').trim();
    if (!txt || txt.length > 40 || getComputedStyle(e).cursor !== 'pointer' || !vis(e)) continue;
    if (e.closest(sel) || e.closest('label') || e.querySelector(sel + ',label')) continue;
    if (all.some(x => x.contains(e) || e.contains(x) || labelsOf(x).some(l => l.contains(e)))) continue;
    e.setAttribute('data-ur-btn', '1');
    all.push(e);
  }
  const rank = e => { const k = kind(e); return k !== 'link' ? 0 : /unsub|opt.?out|remove|preference/i.test(label(e)) ? 1 : 2; };
  const picked = all.map((e, i) => [rank(e), i, e]).sort((x, y) => x[0] - y[0] || x[1] - y[1]).slice(0, 60)
    .sort((x, y) => x[1] - y[1]).map(x => x[2]);
  for (const e of picked) {
    const ref = els.length;
    e.setAttribute('data-ur', String(ref));
    const k = kind(e);
    const el = {ref, kind: k, name: label(e)};
    if (k === 'checkbox' || k === 'radio') el.checked = !!(e.checked || e.getAttribute('aria-checked') === 'true');
    if (k === 'email' || k === 'text') el.filled = !!e.value;
    if (k === 'link') el.host = e.hostname || '';
    els.push(el);
  }
  const body = document.body ? document.body.innerText.replace(/\\s+/g, ' ').trim() : '';
  return {title: (document.title || '').slice(0, 100), text: body.slice(0, 1500), elements: els,
          full: (document.documentElement.textContent || '').slice(0, 30000),
          password: !!document.querySelector('input[type=password]')};
}"""


def _site(host: str) -> str:
    parts = (host or '').lower().rstrip('.').split('.')
    n = 3 if '.'.join(parts[-2:]) in _SECOND_LEVEL else 2
    return '.'.join(parts[-n:])


def _sig(el: dict) -> tuple[str, str]:
    return el['kind'], el['name'].lower()


async def _outline(page) -> dict:
    try:
        o = await page.evaluate(_OUTLINE_JS)
    except Exception:  # noqa: BLE001 — the page navigated while being read; read the new one once
        await _settle(page)
        o = await page.evaluate(_OUTLINE_JS)
    for k in ('text', 'full'):  # curly apostrophes would slip past the patterns
        o[k] = o[k].replace('\u2019', "'")
    for el in o['elements']:
        el['name'] = el['name'].replace('\u2019', "'")
    o['frames'] = [f.url for f in page.frames]
    return o


async def _settle(page) -> None:
    with contextlib.suppress(Exception):  # pages that never go idle are still usable
        await page.wait_for_load_state('networkidle', timeout=6000)
    await page.wait_for_timeout(400)


def _blocked_reason(o: dict, flags: dict) -> str:
    if flags.get('offsite'):
        return f"suspicious page: left the sender's site for {flags['offsite']}"
    if any(CAPTCHA_RE.search(u) for u in o['frames']):
        return 'captcha'
    if o['password']:
        return 'login required'
    if m := INJECTION_RE.search(o['full']):
        snippet = ' '.join(o['full'][max(0, m.start() - 60):m.end() + 60].split())[:140]
        return f'suspicious page: "{snippet}"'
    return ''


def _confirmed(o: dict, acted: bool) -> bool:
    control_left = any(e['kind'] in ('button', 'link') and (PRIMARY_RE.match(e['name']) or CONFIRM_RE.match(e['name']))
                       for e in o['elements'])
    if SUCCESS_RE.search(o['text']):
        return acted or not control_left
    return acted and not control_left and bool(WEAK_SUCCESS_RE.search(o['text']))


def _heuristic(o: dict, can_fill: bool, acted: bool) -> list[tuple[str, dict]]:
    els = o['elements']
    acts: list[tuple[str, dict]] = []
    em = next((e for e in els if e['kind'] == 'email' and not e['filled'] and not EMAIL_AVOID_RE.search(e['name'])), None)
    if can_fill and em:
        acts.append(('fill_email', em))
    opt = next((e for e in els if e['kind'] in ('checkbox', 'radio') and not e['checked']
                and (OPTOUT_RE.search(e['name']) or PRIMARY_RE.match(e['name']))), None)
    if opt:
        acts.append(('check', opt))
    btns = [e for e in els if e['kind'] in ('button', 'link') and not AVOID_RE.search(e['name'])]
    for rx in (PRIMARY_RE, CONFIRM_RE):
        if hit := next((e for e in btns if rx.match(e['name'])), None):
            return [*acts, ('click', hit)]
    submit = next((e for e in btns if e['kind'] == 'button' and SUBMIT_RE.match(e['name'])), None)
    if submit and (acts or acted):
        return [*acts, ('click', submit)]
    return []


async def _do(page, op: str, el: dict, to_addr: str) -> None:
    loc = page.locator(f'[data-ur="{el["ref"]}"]')
    if op == 'fill_email':
        if not re.fullmatch(r'[^@\s]+@[^@\s]+\.[^@\s]+', to_addr):
            raise ValueError('no recipient address to fill')
        await loc.fill(to_addr, timeout=5000)
    elif op == 'check':
        await loc.check(timeout=5000)
    elif op == 'uncheck':
        await loc.uncheck(timeout=5000)
    elif op == 'click':
        await loc.evaluate("e => { e.removeAttribute('target'); const f = e.closest('form'); if (f) f.removeAttribute('target'); }")
        await loc.click(timeout=5000)


def _find(o: dict, sig: tuple[str, str], ref: int | None = None) -> dict | None:
    els = o['elements']
    sig = (sig[0], sig[1].lower())
    if ref is not None and ref < len(els) and _sig(els[ref]) == sig:
        return els[ref]
    return next((e for e in els if _sig(e) == sig), None)


async def _drive(browser, item: dict, mode: str, plan: list[dict] | None = None) -> dict:
    """mode: auto (tier 1), probe (open only, never act), replay (tier 2 plan)."""
    url, to_addr = item['url'], item.get('to', '')
    can_fill = bool(re.fullmatch(r'[^@\s]+@[^@\s]+\.[^@\s]+', to_addr))
    res = {'domain': item['domain'], 'url': url, 'trail': list(item.get('trail', [])), 'round': item.get('round', 1)}
    allowed = {_site(urllib.parse.urlparse(url).hostname or ''), _site(item['domain'])}
    flags: dict = {'locked': False}

    async def route(r) -> None:
        req = r.request
        if req.resource_type in ('image', 'font', 'media'):
            await r.abort()
            return
        if req.is_navigation_request() and req.frame.parent_frame is None:
            p = urllib.parse.urlparse(req.url)
            site = _site(p.hostname or '')
            offsite = flags['locked'] and site not in allowed and site not in ESP_ROOTS
            if p.scheme not in ('http', 'https') or offsite or await asyncio.to_thread(_is_private_ip, p.hostname or ''):
                flags['offsite'] = p.hostname or p.scheme
                await r.abort()
                return
        await r.fallback()

    async def on_dialog(d) -> None:
        if re.search(r'unsubscri|opt.?out|remove', d.message, re.I):
            await d.accept()
        else:
            await d.dismiss()

    ctx = await browser.new_context(accept_downloads=False, service_workers='block')
    try:
        page = await ctx.new_page()
        ctx.on('page', lambda p: None if p == page else asyncio.ensure_future(p.close()))
        page.on('dialog', lambda d: asyncio.ensure_future(on_dialog(d)))
        await page.route('**/*', route)
        try:
            await page.goto(url, wait_until='domcontentloaded', timeout=20000)
        except Exception as e:  # noqa: BLE001 — any load failure goes to manual
            why = _blocked_reason({'frames': [], 'password': False, 'full': ''}, flags)
            return {**res, 'status': 'manual_needed', 'detail': why or f'page failed to load ({type(e).__name__})'}
        await _settle(page)
        # The header link's own redirect chain is the sender's; after it lands, stay on that site.
        allowed.add(_site(urllib.parse.urlparse(page.url).hostname or ''))
        flags['locked'] = True
        o = await _outline(page)
        if not o['text'] and not o['elements']:
            await page.wait_for_timeout(3000)
            o = await _outline(page)
            if not o['text'] and not o['elements']:
                return {**res, 'status': 'manual_needed', 'detail': 'blank page'}

        acted = False
        if mode == 'replay':
            if not can_fill and any(st['op'] == 'fill_email' for st in plan or []):
                return {**res, 'status': 'manual_needed', 'detail': 'plan needs the recipient address, which the scan lacks'}
            for n, t in enumerate(res['trail']):
                o = await _outline(page)
                if reason := _blocked_reason(o, flags):
                    return {**res, 'status': 'manual_needed', 'detail': reason}
                if _confirmed(o, n > 0):
                    return {**res, 'status': 'unsubscribed', 'detail': 'browser+plan'}
                el = _find(o, (t['kind'], t['name']))
                if not el:
                    return {**res, 'status': 'manual_needed', 'detail': 'page changed since outline (replay)'}
                await _do(page, t['op'], el, to_addr)
                await _settle(page)
            o = await _outline(page)
            if reason := _blocked_reason(o, flags):
                return {**res, 'status': 'manual_needed', 'detail': reason}
            if _confirmed(o, bool(res['trail'])):
                return {**res, 'status': 'unsubscribed', 'detail': 'browser+plan'}
            for st in plan or []:
                el = _find(o, (st['kind'], st['name']), st['ref'])
                if not el:
                    return {**res, 'status': 'manual_needed', 'detail': 'page changed since outline (plan)'}
                await _do(page, st['op'], el, to_addr)
                res['trail'].append({'op': st['op'], 'kind': el['kind'], 'name': el['name']})
            acted = True
            await _settle(page)

        last_click = None
        for _ in range(4):
            o = await _outline(page)
            if reason := _blocked_reason(o, flags):
                return {**res, 'status': 'manual_needed', 'detail': reason}
            if _confirmed(o, acted):
                return {**res, 'status': 'probe_confirmed' if mode == 'probe' else 'unsubscribed',
                        'detail': 'browser+plan' if mode == 'replay' else 'browser'}
            acts = _heuristic(o, can_fill, acted)
            if not acts and not acted and DEAD_RE.search(f"{o['title']} {o['text'][:400]}"):
                return {**res, 'status': 'attempted_failed', 'detail': 'dead or POST-only link (error page)'}
            if not acts or (acts[-1][1]['kind'], acts[-1][1]['name']) == last_click:
                break
            if mode == 'probe':
                return {**res, 'status': 'probe_would_act',
                        'detail': ', '.join(f"{op} {e['kind']} '{e['name']}'" for op, e in acts)}
            for op, el in acts:
                await _do(page, op, el, to_addr)
                res['trail'].append({'op': op, 'kind': el['kind'], 'name': el['name']})
            last_click = (acts[-1][1]['kind'], acts[-1][1]['name'])
            acted = True
            await _settle(page)

        o = await _outline(page)
        if reason := _blocked_reason(o, flags):
            return {**res, 'status': 'manual_needed', 'detail': reason}
        if mode != 'probe' and _confirmed(o, acted):
            return {**res, 'status': 'unsubscribed', 'detail': 'browser+plan' if mode == 'replay' else 'browser'}
        out = {'title': o['title'], 'text': o['text'], 'elements': o['elements']}
        why = 'no confirmation after clicking' if acted else 'no obvious control'
        return {**res, 'status': 'needs_plan', 'detail': why, 'outline': out}
    finally:
        for pg in ctx.pages:
            with contextlib.suppress(Exception):
                await pg.unroute_all(behavior='ignoreErrors')
                await pg.close()
        await ctx.close()


def _lightpanda_ws(url: str) -> str:
    """The CDP URL if a Lightpanda server answers there. Anything else (a real Chrome with the
    user's profile on a debug port, say) is refused: this flow must stay unauthenticated."""
    try:
        with urllib.request.urlopen(url.replace('ws://', 'http://', 1).rstrip('/') + '/json/version', timeout=2) as r:
            info = json.loads(r.read())
    except (OSError, ValueError):
        return ''
    return info.get('webSocketDebuggerUrl', url) if str(info.get('Browser', '')).startswith('Lightpanda') else ''


async def _launch(p) -> tuple[object, str]:
    """A local Lightpanda server if one is running (UNSUB_CDP overrides the URL, UNSUB_CDP=chrome
    skips it), else a fresh headless Chrome, else Playwright's own Chromium. Never a user profile."""
    url = os.environ.get('UNSUB_CDP', 'ws://127.0.0.1:9333')
    if url != 'chrome' and (ws := _lightpanda_ws(url)):
        with contextlib.suppress(Exception):
            return await p.chromium.connect_over_cdp(ws, timeout=3000), 'lightpanda'
    try:
        return await p.chromium.launch(channel='chrome', headless=True), 'chrome'
    except Exception:  # noqa: BLE001 — Chrome is not installed
        return await p.chromium.launch(headless=True), 'chromium'


async def _browse_all(items: list[dict], mode: str, plans: dict | None = None) -> list[dict]:
    from playwright.async_api import async_playwright

    sem = asyncio.Semaphore(6)
    async with async_playwright() as p:
        try:
            browser, engine = await _launch(p)
        except Exception:  # noqa: BLE001 — the batch must still record what already succeeded
            return [{'domain': i['domain'], 'url': i['url'], 'status': 'manual_needed', 'trail': i.get('trail', []),
                     'detail': 'no browser found: install Google Chrome or run Lightpanda'} for i in items]
        print(f'browser engine: {engine}', file=sys.stderr)

        async def one(item: dict) -> dict:
            async with sem:
                own = None
                try:
                    if engine == 'lightpanda':  # one context per connection, so each page gets its own
                        own, _ = await _launch(p)
                    return await asyncio.wait_for(_drive(own or browser, item, mode, (plans or {}).get(item['domain'])), timeout=90)
                except Exception as e:  # noqa: BLE001 — one bad page must not stop the batch
                    msg = str(e).splitlines()[0][:100] if str(e) else ''
                    return {'domain': item['domain'], 'url': item['url'], 'status': 'manual_needed',
                            'detail': f'browser error ({type(e).__name__}: {msg})', 'trail': item.get('trail', [])}
                finally:
                    if own:
                        await own.close()

        out = await asyncio.gather(*(one(i) for i in items))
        await browser.close()
    return list(out)


def _write_outlines(stuck: list[dict], path: Path = OUTLINE_FILE) -> None:
    path.write_text(json.dumps({r['domain']: {k: r[k] for k in ('url', 'trail', 'round', 'detail', 'outline')}
                                        for r in stuck}, ensure_ascii=False, indent=1))


def _browser_phase(todo: list[dict], mode: str = 'auto') -> list[dict]:
    items = [{'domain': s['domain'], 'url': s['http_url'], 'to': s.get('to', '')} for s in todo]
    t0 = time.time()
    OUTLINE_FILE.unlink(missing_ok=True)
    results = asyncio.run(_browse_all(items, mode))
    for r in results:
        why = r.get('detail', '') if r['status'] == 'manual_needed' else ''
        _log_action(r['url'], f'browser_{mode}', r['status'] in ('unsubscribed', 'probe_confirmed'), blocked=why)
    stuck = [r for r in results if r['status'] == 'needs_plan']
    if stuck:
        _write_outlines(stuck)
    print(f'Browser ({mode}): {len(items)} pages in {time.time() - t0:.1f}s; {len(stuck)} need a Sonnet plan -> {OUTLINE_FILE}')
    return results


def cmd_apply(decisions_path: str, dry_run: bool, no_browser: bool = False) -> None:
    decisions = json.loads(Path(decisions_path).read_text())
    scan = json.loads(SCAN_FILE.read_text())
    senders = scan['senders']
    state = load_state()
    today = datetime.now().date().isoformat()

    refused, todo = [], []
    for d in dict.fromkeys(decisions.get('unsub', [])):
        s = senders.get(d)
        if not s:
            refused.append((d, 'not in latest scan'))
        elif k := kept_match(d, state):
            refused.append((d, f'on keep list ({k})'))
        elif s['bucket'] == 'review' and d not in decisions.get('approved_review', []):
            refused.append((d, 'person/charity — list it in "approved_review" only after the user names it'))
        elif s['reason'].startswith('CHECK:'):
            refused.append((d, f"flagged: {s['reason'][7:]}"))
        else:
            bucket, reason = classify(s, {})
            if bucket in ('keep', 'spam', 'own'):
                refused.append((d, f'guardrail: {reason}'))
            else:
                todo.append(s)

    keep = [d for d in dict.fromkeys(decisions.get('keep', []))]
    spam = list(dict.fromkeys(decisions.get('spam', []) + [d for d, s in senders.items() if s['bucket'] == 'spam']))
    spam = [d for d in spam if not kept_match(d, state) and d not in keep]

    lines = [
        f"PENDING UNSUBSCRIBES — Mail.app (last {scan['days']} days)",
        f'Total: {len(todo)} senders   keep: {len(keep)}   spam (no interaction): {len(spam)}   refused: {len(refused)}',
        '=' * 98,
        f"{'#':<5} {'Emails':<8} {'Method':<12} {'Domain':<45} Name",
        '-' * 98,
    ]
    def shown(s: dict) -> str:
        return 'browser' if s['method'] == 'link' and not s['mailto_url'] else s['method']

    lines += [f"{i:<5} {s['count']:<8} {shown(s):<12} {s['domain']:<45} {s['name']}"
              for i, s in enumerate(sorted(todo, key=lambda x: -x['count']), 1)]
    if refused:
        lines += ['', 'REFUSED (will not be unsubscribed):'] + [f'  {d} — {r}' for d, r in refused]
    REVIEW_FILE.write_text('\n'.join(lines) + '\n')

    if dry_run:
        print('\n'.join(lines[:2]))
        print(f'Review table: {REVIEW_FILE}')
        for d, r in refused:
            print(f'REFUSED {d} — {r}')
        return

    # POSTs run concurrently across hosts but one at a time per host,
    # so no single ESP sees a burst. mailto runs serially through Mail.app.
    by_host: dict[str, list[dict]] = defaultdict(list)
    for s in todo:
        by_host[urllib.parse.urlparse(s['http_url']).hostname or s['domain']].append(s)

    results: dict[str, tuple[str, str]] = {}

    def run_host(items: list[dict]) -> None:
        for s in items:
            results[s['domain']] = _unsub_one(s, allow_mailto=False)

    with ThreadPoolExecutor(max_workers=8) as pool:
        list(pool.map(run_host, by_host.values()))
    for s in todo:
        if results[s['domain']][0] == 'pending_mailto':
            results[s['domain']] = _unsub_one({**s, 'one_click': False}, allow_mailto=True)
    need = [s for s in todo if results[s['domain']][0] == 'needs_browser']
    if need and no_browser:
        results.update({s['domain']: ('manual_needed', 'needs browser (--no-browser)') for s in need})
    elif need:
        results.update({r['domain']: (r['status'], r['detail']) for r in _browser_phase(need)})

    for s in todo:
        status, _ = results[s['domain']]
        state[s['domain']] = {'name': s['name'], 'status': 'manual_needed' if status == 'needs_plan' else status, 'date': today}
    for d in keep:
        state[d] = {'name': senders.get(d, {}).get('name', state.get(d, {}).get('name', '')), 'status': 'kept', 'date': today}
    for d in spam:
        state[d] = {'name': senders.get(d, {}).get('name', ''), 'status': 'spam_no_action', 'date': today}
    save_state(state)

    counts: dict[str, int] = defaultdict(int)
    out = []
    for s in sorted(todo, key=lambda x: -x['count']):
        status, detail = results[s['domain']]
        counts[f'{status}/{detail}' if status == 'unsubscribed' else status] += 1
        out.append(f"{status:<18} {s['domain']:<45} {s['name']}  {detail if status != 'unsubscribed' else ''}")
    RESULTS_FILE.write_text('\n'.join(out) + '\n')
    MANUAL_FILE.write_text(''.join(f"{s['domain']}\t{results[s['domain']][1]}\t{s['http_url'] or s['mailto_url']}\n"
                                   for s in todo if results[s['domain']][0] in ('manual_needed', 'blocked_validator', 'attempted_failed')))

    print('Unsubscribe complete.')
    for k in sorted(counts):
        print(f'  {k:<28} {counts[k]}')
    print(f'  kept recorded               {len(keep)}')
    print(f'  spam recorded (no action)   {len(spam)}')
    print(f'  refused by guardrails       {len(refused)}')
    print(f'State: {STATE_FILE}   Results: {RESULTS_FILE}')
    cmd_block()
    for line in out:
        if line.startswith(('blocked_validator', 'manual_needed')):
            print(line)
    if any(r[0] == 'needs_plan' for r in results.values()):
        print(f'NEXT: Sonnet plan for {OUTLINE_FILE}, then: unsub.py replay <plan.json>')


def _guard_refusal(d: str, s: dict | None, state: dict[str, dict]) -> str:
    """The same refusals cmd_apply applies; '' means the sender may be contacted."""
    if not s:
        return 'not in latest scan'
    if k := kept_match(d, state):
        return f'on keep list ({k})'
    if s['reason'].startswith('CHECK:'):
        return f"flagged: {s['reason'][7:]}"
    bucket, reason = classify(s, {})
    return f'guardrail: {reason}' if bucket in ('keep', 'spam', 'own') else ''


PLAN_OPS = {'click': ('button', 'link'), 'check': ('checkbox', 'radio'), 'uncheck': ('checkbox',), 'fill_email': ('email', 'text')}


def _validate_plan(entry: dict, saved: dict) -> tuple[list[dict] | None, str]:
    """Turn one Sonnet plan entry into checked steps, or (None, reason)."""
    if not isinstance(entry, dict) or 'give_up' in entry:
        return None, f"planner gave up: {str(entry.get('give_up', '') if isinstance(entry, dict) else entry)[:80]}"
    steps = entry.get('steps')
    if not isinstance(steps, list) or not 1 <= len(steps) <= 4:
        return None, 'plan rejected: 1-4 steps required'
    els = saved['outline']['elements']
    out = []
    for st in steps:
        if not isinstance(st, dict) or set(st) - {'op', 'ref'}:
            return None, 'plan rejected: unknown fields'
        op, ref = st.get('op'), st.get('ref')
        if op not in PLAN_OPS or not isinstance(ref, int) or not 0 <= ref < len(els):
            return None, f'plan rejected: bad step {st}'
        el = els[ref]
        if el['kind'] not in PLAN_OPS[op]:
            return None, f"plan rejected: {op} on a {el['kind']}"
        if op == 'fill_email' and EMAIL_AVOID_RE.search(el['name']):
            return None, f"plan rejected: fill_email into '{el['name'][:40]}'"
        if op == 'click' and el['kind'] == 'link' and el.get('host') and _site(el['host']) not in ESP_ROOTS \
                and _site(el['host']) not in {_site(urllib.parse.urlparse(saved['url']).hostname or '')}:
            return None, f"plan rejected: link leaves the site ({el['host']})"
        out.append({'op': op, 'ref': ref, 'kind': el['kind'], 'name': el['name']})
    if out[-1]['op'] != 'click':
        return None, 'plan rejected: last step must be a click'
    return out, ''


def cmd_replay(plan_path: str, probe: bool) -> None:
    saved = json.loads((PROBE_OUTLINE_FILE if probe and not OUTLINE_FILE.exists() else OUTLINE_FILE).read_text())
    raw = json.loads(Path(plan_path).read_text())
    senders = json.loads(SCAN_FILE.read_text())['senders']
    plans, results = {}, {}
    state = load_state()
    for d, item in saved.items():
        if why := _guard_refusal(d, senders.get(d), state):
            results[d] = ('refused', why)
            continue
        steps, why = _validate_plan(raw.get(d, {'give_up': 'no plan'}), item)
        if steps:
            plans[d] = steps
        else:
            results[d] = ('manual_needed', why)
    if probe:
        for d, steps in plans.items():
            print(f"{d}\t" + ', '.join(f"{s['op']} {s['kind']} '{s['name']}'" for s in steps))
        for d, (_, why) in results.items():
            print(f'{d}\tMANUAL\t{why}')
        print(f'{len(plans)} valid plans, {len(results)} manual (probe: nothing executed)')
        return
    items = [{'domain': d, 'url': saved[d]['url'], 'trail': saved[d]['trail'], 'round': saved[d]['round'],
              'to': senders.get(d, {}).get('to', '')} for d in plans]
    out = asyncio.run(_browse_all(items, 'replay', plans)) if items else []
    stuck = []
    for r in out:
        why = r.get('detail', '') if r['status'] == 'manual_needed' else ''
        _log_action(r['url'], 'browser_replay', r['status'] == 'unsubscribed', blocked=why)
        if r['status'] == 'needs_plan' and r['round'] < MAX_PLAN_ROUNDS:
            stuck.append({**r, 'round': r['round'] + 1})
            results[r['domain']] = ('needs_plan', r['detail'])
        else:
            results[r['domain']] = ('manual_needed', r['detail']) if r['status'] == 'needs_plan' else (r['status'], r['detail'])
    today = datetime.now().date().isoformat()
    for d, (status, _) in results.items():
        if status == 'refused':
            continue
        state[d] = {'name': state.get(d, {}).get('name', senders.get(d, {}).get('name', '')),
                    'status': 'manual_needed' if status == 'needs_plan' else status, 'date': today}
    save_state(state)
    if stuck:
        _write_outlines(stuck)
    else:
        OUTLINE_FILE.unlink(missing_ok=True)
    with RESULTS_FILE.open('a') as f, MANUAL_FILE.open('a') as m:
        for d, (status, detail) in sorted(results.items()):
            f.write(f'{status:<18} {d:<45} {detail}\n')
            if status in ('manual_needed', 'attempted_failed'):
                m.write(f"{d}\t{detail}\t{saved[d]['url']}\n")
    counts: dict[str, int] = defaultdict(int)
    for status, _ in results.values():
        counts[status] += 1
    print('Replay: ' + ', '.join(f'{k} {v}' for k, v in sorted(counts.items())))
    if stuck:
        print(f'NEXT: round {max(s["round"] for s in stuck)} of {MAX_PLAN_ROUNDS} — Sonnet plan for {OUTLINE_FILE}, then replay again')
    print(f'Manual list: {MANUAL_FILE}')
    if any(status == 'unsubscribed' for status, _ in results.values()):
        cmd_block()


def cmd_browse_probe(domains: list[str]) -> None:
    """Test harness: open the unsubscribe pages of senders the user named, never click or type,
    and print what tier 1 would do. Opening a link can itself unsubscribe, so it only takes an
    explicit list the user approved, and still applies apply's refusals. No state writes."""
    state = load_state()
    senders = json.loads(SCAN_FILE.read_text())['senders']
    todo = []
    for d in dict.fromkeys(x.lower() for x in domains):
        s = senders.get(d)
        if why := _guard_refusal(d, s, state) or ('' if s['http_url'] and validate_post_url(s['http_url'])[0] else 'no usable link'):
            print(f'REFUSED {d} — {why}')
        else:
            todo.append(s)
    if not todo:
        print('nothing to probe')
        return
    items = [{'domain': s['domain'], 'url': s['http_url'], 'to': s.get('to', '')} for s in todo]
    t0 = time.time()
    results = asyncio.run(_browse_all(items, 'probe'))
    counts: dict[str, int] = defaultdict(int)
    for r in sorted(results, key=lambda r: r['status']):
        counts[r['status']] += 1
        print(f"{r['status']:<17} {r['domain']:<40} {r.get('detail', '')}")
    stuck = [r for r in results if r['status'] == 'needs_plan']
    if stuck:
        _write_outlines(stuck, PROBE_OUTLINE_FILE)
    print(f'{len(items)} pages in {time.time() - t0:.1f}s: ' + ', '.join(f'{k} {v}' for k, v in sorted(counts.items())))


def cmd_mark(status: str, domains: list[str]) -> None:
    if status not in STATUSES:
        sys.exit(f'status must be one of {sorted(STATUSES)}')
    state = load_state()
    today = datetime.now().date().isoformat()
    for d in domains:
        d = d.lower()
        state[d] = {'name': state.get(d, {}).get('name', ''), 'status': status, 'date': today}
    save_state(state)
    print(f'marked {len(domains)} as {status}')
    cmd_block()


# ---------------------------------------------------------------------------
# Mail.app rules: unsubscribed senders go to Junk
# ---------------------------------------------------------------------------

RULE_PREFIX = 'email-unsub: Junk '
RULE_SIZE = 100
# Subjects the user needs even from a sender whose marketing they left
TRANSACTIONAL_RE = re.compile(
    r"\border\b.{0,50}(#|\d{5}|confirm|shipped|delivered|on the way|preparing)|order confirm|shipment from|your package|"
    r"out for delivery|^shipped|kit shipped|delivery confirmation|verification code|security code|two-step|passkey|"
    r"password|verify your .{0,20}email|(booking|reservation|appointment).{0,40}(confirm|#|cancel|has been set|today)|"
    r"confirm your reservation|invoice|your receipt( \+| from| for|$)|(tax|donation) receipt|giving statement|edelivery|"
    r"your payment|refund|information about your account|policy renewal|retirement plan|account has been created|"
    r"activate .{0,20}account|account deletion|changes were made to your|claim appointment",
    re.IGNORECASE,
)
FREEMAIL_RE = re.compile(r'^(gmail|googlemail|outlook|hotmail|live|msn|yahoo|ymail|icloud|me|mac|aol|gmx|proton|protonmail)\.')
# Health, money and account senders that CRITICAL_RE's word boundaries miss
PROTECT_RE = re.compile(
    r'uhc\.com|unitedhealthcare|labcorp|quest(diagnostics|health)|fullscript|doctorondemand|wellness|dental|health\.amazon|'
    r'wellsfargo|morganstanley|capitalone|progressive\.com|allianz|gemini\.com|bitstamp|binance|principal\.com|experian|'
    r'comcast|support\.facebook', re.IGNORECASE)
SHARED_RE = re.compile(
    r'(^|\.)(mailchimpapp\.com|hs-send\.com|sqspmail\.com|wixemails\.com|wixsiteautomations\.com|judgeme\.email|judge\.me|loox\.io|'
    r'classy-mail\.org|formsite\.com|contact-mailer\.com|edu|gov)$')


def _block_plan(state: dict[str, dict]) -> tuple[list[str], list[tuple[str, str]]]:
    """(rule expressions, [(domain, why it is not blocked)]). Whole domain where that is safe; only the
    newsletter's own address on shared domains; nothing that also sends orders, codes or statements."""
    dbs = sorted(glob.glob(str(MAIL_ROOT / 'V*/MailData/Envelope Index')))
    if not dbs:
        sys.exit('Mail index not found: cannot tell which senders also send receipts, so nothing was blocked')
    con = sqlite3.connect(f'file:{dbs[-1]}?mode=ro', uri=True)
    rows = con.execute('select a.address, a.comment, s.subject from messages m join addresses a on a.ROWID = m.sender '
                       'join subjects s on s.ROWID = m.subject').fetchall()
    # Domains the user has written to (unsubscribe requests aside) are correspondents, not just lists
    wrote_to = {(a or '').lower().rsplit('@', 1)[-1] for (a,) in con.execute(
        "select distinct r.address from messages m join recipients x on x.message = m.ROWID "
        "join addresses r on r.ROWID = x.address join subjects s on s.ROWID = m.subject join mailboxes b on b.ROWID = m.mailbox "
        "where b.url like '%Sent%' and s.subject not like '%unsub%' and r.address not like '%unsub%'")}
    con.close()
    seen: dict[str, list[tuple[str, str, str]]] = defaultdict(list)
    for addr, name, subject in rows:
        addr = (addr or '').lower()
        seen[addr.rsplit('@', 1)[-1]].append((addr, name or '', subject or ''))

    protect = load_config()['protect']
    exprs, skipped = [], []
    for d, v in sorted(state.items()):
        if v['status'] != 'unsubscribed':
            continue
        needed = {a for a, _, s in seen[d] if TRANSACTIONAL_RE.search(s)}
        if not re.fullmatch(r'[a-z0-9-]+(\.[a-z0-9-]+)+', d):
            skipped.append((d, 'odd domain'))
        elif kept_match(d, state):
            skipped.append((d, 'on keep list'))
        elif in_domains(d, protect):
            skipped.append((d, 'protected in config'))
        elif FREEMAIL_RE.match(d):
            skipped.append((d, 'public email provider'))
        elif CRITICAL_RE.search(re.sub(r'[-.]', ' ', d)) or PROTECT_RE.search(d):
            skipped.append((d, 'financial, medical, account or utility'))
        elif d in wrote_to:
            skipped.append((d, 'you have written to them'))
        elif SHARED_RE.search(d) or _site(d) in ESP_ROOTS:
            own = {a for a, n, _ in seen[d] if n and n == v['name']} - needed
            own = {a for a in own if re.fullmatch(r'[a-z0-9._+=-]+@[a-z0-9.-]+', a)}
            exprs += sorted(own)
            if not own:
                skipped.append((d, 'shared domain, sender address unclear'))
        elif needed:
            skipped.append((d, 'also sends orders, codes or statements'))
        else:
            exprs.append('@' + d)
    return sorted(set(exprs)), skipped


_RULE_SCRIPT = '''on run argv
  set prefix to item 1 of argv
  set n to (item 2 of argv) as integer
  tell application "Mail"
    set r to make new rule at end of rules with properties {name:prefix & n & " (new)", enabled:false}
    set all conditions must be met of r to false
    repeat with i from 3 to count of argv
      tell r to make new rule condition at end of rule conditions with properties ¬
        {rule type:from header, qualifier:does contain value, expression:(item i of argv)}
    end repeat
    set move message of r to junk mailbox
    set should move message of r to true
    set stop evaluating rules of r to true
    return (count of rule conditions of r) as string
  end tell
end run'''

_SWAP_SCRIPT = '''on run argv
  set prefix to item 1 of argv
  tell application "Mail"
    repeat with i from (count of rules) to 1 by -1
      set nm to name of rule i
      if nm starts with prefix and nm does not end with " (new)" then delete rule i
    end repeat
    repeat with r in rules
      set nm to name of r
      if nm starts with prefix and nm ends with " (new)" then
        set name of r to text 1 thru -7 of nm
        set enabled of r to true
      end if
    end repeat
  end tell
end run'''

_READ_SCRIPT = '''on run argv
  set out to ""
  tell application "Mail"
    repeat with r in rules
      if name of r starts with (item 1 of argv) and enabled of r then
        repeat with e in (get expression of every rule condition of r)
          set out to out & e & linefeed
        end repeat
      end if
    end repeat
  end tell
  return out
end run'''

_CLEAN_SCRIPT = '''on run argv
  tell application "Mail"
    repeat with i from (count of rules) to 1 by -1
      set nm to name of rule i
      if nm starts with (item 1 of argv) and nm ends with " (new)" then delete rule i
    end repeat
  end tell
end run'''


def _osa(script: str, *argv: str) -> str:
    r = subprocess.run(['osascript', '-', *argv], input=script, capture_output=True, text=True, timeout=300)
    if r.returncode:
        raise RuntimeError(r.stderr.strip()[:200])
    return r.stdout.strip()


def cmd_block(dry_run: bool = False) -> None:
    """Make Mail's Junk rules match the state file. Only rules named RULE_PREFIX* are ever touched.
    Off unless the user turned junk_rules on; a dry run always works."""
    if not dry_run and not load_config()['junk_rules']:
        return
    exprs, skipped = _block_plan(load_state())
    BLOCK_FILE.write_text('BLOCKED (to Junk)\n' + ''.join(f'  {e}\n' for e in exprs)
                          + '\nNOT BLOCKED\n' + ''.join(f'  {d} — {why}\n' for d, why in skipped))
    summary = f'{len(exprs)} blocked, {len(skipped)} left alone. List: {BLOCK_FILE}'
    if dry_run:
        print(f'Mail Junk rules (dry run): {summary}')
        return
    try:
        if sorted(_osa(_READ_SCRIPT, RULE_PREFIX).split()) == exprs:
            print(f'Mail Junk rules already up to date: {summary}')
            return
        _osa(_CLEAN_SCRIPT, RULE_PREFIX)
        for n, i in enumerate(range(0, len(exprs), RULE_SIZE), 1):
            chunk = exprs[i:i + RULE_SIZE]
            if (got := _osa(_RULE_SCRIPT, RULE_PREFIX, str(n), *chunk)) != str(len(chunk)):
                raise RuntimeError(f'rule {n} has {got} of {len(chunk)} senders')
        _osa(_SWAP_SCRIPT, RULE_PREFIX)
        live = sorted(_osa(_READ_SCRIPT, RULE_PREFIX).split())
        if live != exprs:
            raise RuntimeError(f'Mail holds {len(live)} senders, expected {len(exprs)}')
    except (RuntimeError, subprocess.TimeoutExpired, OSError) as e:
        print(f'WARNING: Mail Junk rules not updated ({e}). Run: unsub.py block')
        return
    print(f'Mail Junk rules updated: {summary}')


# ---------------------------------------------------------------------------
# Validate commands
# ---------------------------------------------------------------------------

def cmd_setup(args: list[str]) -> None:
    cfg = load_config()
    for flag, key in (('--own-domain', 'own_domains'), ('--protect', 'protect')):
        for i, a in enumerate(args[:-1]):
            if a == flag:
                cfg[key] = sorted({*cfg[key], args[i + 1].lower().lstrip('@')})
    if '--junk-rules' in args:
        value = args[args.index('--junk-rules') + 1:][:1]
        if value not in (['on'], ['off']):
            sys.exit('--junk-rules takes on or off')
        cfg['junk_rules'] = value == ['on']
    CONFIG_FILE.write_text(json.dumps(cfg, indent=2) + '\n')

    try:
        mail = f'ok ({len(os.listdir(MAIL_ROOT))} entries)'
    except FileNotFoundError:
        mail = 'MISSING: set up at least one account in Mail.app and let it sync'
    except PermissionError:
        mail = 'NO ACCESS: give the app running this Full Disk Access (System Settings > Privacy & Security), then restart it'
    lightpanda = bool(_lightpanda_ws(os.environ.get('UNSUB_CDP', 'ws://127.0.0.1:9333')))
    chrome = any((r / 'Applications/Google Chrome.app').exists() for r in (Path('/'), Path.home()))
    print(f'Mail data:   {mail}')
    print('Browser:     ' + ('Lightpanda' if lightpanda else 'Google Chrome' if chrome
                              else "none found: install Google Chrome, or run Lightpanda"))
    print(f'Data folder: {DATA_DIR}')
    print(f'Config:      {json.dumps(cfg)}')


def cmd_validate_post(url: str) -> None:
    ok, reason = validate_post_url(url)
    print(json.dumps({'ok': ok, 'reason': reason}))


def cmd_validate_mailto(url: str) -> None:
    ok, reason = validate_mailto_url(url)
    print(json.dumps({'ok': ok, 'reason': reason}))


# ---------------------------------------------------------------------------
# Execute commands (single URL)
# ---------------------------------------------------------------------------

def cmd_execute_post(url: str) -> None:
    ok_check, reason = validate_post_url(url)
    if not ok_check:
        print(f'BLOCKED: {reason}', file=sys.stderr)
        print('blocked')
        _log_action(url, 'one_click_post', False, blocked=reason)
        return
    print('ok' if _post(url) else 'fail')


def cmd_execute_mailto(mailto: str) -> None:
    ok_check, reason = validate_mailto_url(mailto)
    if not ok_check:
        print(f'BLOCKED: {reason}', file=sys.stderr)
        print('blocked')
        _log_action(mailto, 'mailto', False, blocked=reason)
        return
    print('ok' if _mailto(mailto) else 'fail')


def _log_action(url: str, method: str, success: bool, blocked: str = '') -> None:
    entry: dict = {
        'ts': datetime.now().isoformat(),
        'method': method,
        'url': url,
        'success': success,
    }
    if blocked:
        entry['blocked'] = blocked
    with _LOG_LOCK, open(LOG_FILE, 'a') as f:
        f.write(json.dumps(entry) + '\n')


# ---------------------------------------------------------------------------
# Report
# ---------------------------------------------------------------------------

def cmd_report() -> None:
    if not LOG_FILE.exists():
        print('No log file found.')
        return
    counts: dict[str, int] = {}
    blocked: list[str] = []
    with open(LOG_FILE) as f:
        for line in f:
            try:
                e = json.loads(line)
                if e.get('blocked'):
                    blocked.append(f"  {e['url']} — {e['blocked']}")
                    continue
                key = f"{e['method']}/{e['success']}"
                counts[key] = counts.get(key, 0) + 1
            except Exception:
                continue
    print(f'Log: {LOG_FILE}\n')
    for k, v in sorted(counts.items()):
        print(f'  {k:35} {v:>5}')
    if blocked:
        print(f'\nBlocked ({len(blocked)}):')
        for b in blocked:
            print(b)


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main() -> None:
    args = sys.argv[1:]
    if not args:
        print(__doc__)
        sys.exit(1)
    cmd = args[0]
    if sys.platform != 'darwin':
        sys.exit('email-unsub reads Mail.app data and needs macOS')
    RUN_DIR.mkdir(parents=True, exist_ok=True)
    DATA_DIR.chmod(0o700)

    if cmd == 'setup':
        cmd_setup(args[1:])
    elif cmd == 'scan':
        cmd_scan(int(args[args.index('--days') + 1]) if '--days' in args else 180)
    elif cmd == 'apply' and len(args) >= 2:
        cmd_apply(args[1], '--dry-run' in args, '--no-browser' in args)
    elif cmd == 'replay' and len(args) >= 2:
        cmd_replay(args[1], '--probe' in args)
    elif cmd == 'browse-probe' and len(args) >= 2:
        cmd_browse_probe(args[1:])
    elif cmd == 'mark' and len(args) >= 3:
        cmd_mark(args[1], args[2:])
    elif cmd == 'block':
        if '--dry-run' not in args and not load_config()['junk_rules']:
            sys.exit('Junk rules are off. Turn them on with: unsub.py setup --junk-rules on')
        cmd_block('--dry-run' in args)
    elif cmd == 'extract-senders':
        cmd_extract_senders()
    elif cmd == 'extract-urls':
        cmd_extract_urls()
    elif cmd == 'logged-domains':
        cmd_logged_domains()
    elif cmd == 'validate-post' and len(args) == 2:
        cmd_validate_post(args[1])
    elif cmd == 'validate-mailto' and len(args) == 2:
        cmd_validate_mailto(args[1])
    elif cmd == 'execute-post' and len(args) == 2:
        cmd_execute_post(args[1])
    elif cmd == 'execute-mailto' and len(args) == 2:
        cmd_execute_mailto(args[1])
    elif cmd == 'report':
        cmd_report()
    else:
        print(f'Unknown command: {cmd}', file=sys.stderr)
        sys.exit(1)


if __name__ == '__main__':
    main()
