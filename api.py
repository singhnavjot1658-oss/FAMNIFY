import os
import re
import json
import time
import random
import string
import imaplib
import email
from email.header import decode_header
from email.utils import parsedate_to_datetime
from datetime import datetime, timezone
from urllib.parse import quote, urlparse, parse_qs
from http.server import BaseHTTPRequestHandler

import firebase_admin
from firebase_admin import credentials, firestore

DEFAULT_EXPIRY_MINUTES = 15
ORDER_PREFIX = "@FAMNIFY"
B36 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"

FAMPAY_SENDER_HINTS = [
    "fampay", "famapp", "fam pay", "fam app", "yesfam", "yes bank",
    "idfc", "upi", "received", "credited", "payment", "credit alert",
    "ord_", "famnify", "money received", "paid to you",
]


def to_base36(n, width):
    n = int(n)
    if n < 0:
        n = 0
    s = ""
    while n:
        s = B36[n % 36] + s
        n //= 36
    if not s:
        s = "0"
    return s.zfill(width)[-width:]


def from_base36(s):
    try:
        return int(str(s).upper(), 36)
    except Exception:
        return None


def random_alnum(n=10):
    alphabet = string.ascii_uppercase + string.digits
    return "".join(random.choice(alphabet) for _ in range(n))


def build_order_id(created_ts, paise, reference_alnum=None):
    """Clean order id: @FAMNIFY + base36(ts,8) + base36(paise,5) + 10 alnum. No underscores."""
    ref = reference_alnum or random_alnum(10)
    ref = re.sub(r"[^A-Z0-9]", "", str(ref).upper())[:10].ljust(10, "0")
    return f"{ORDER_PREFIX}{to_base36(created_ts, 8)}{to_base36(paise, 5)}{ref}"


def get_expiry_minutes(cfg):
    """Get expiry minutes from gateway config, fallback to default. Min 5, max 30."""
    try:
        val = int(cfg.get("expiry_minutes") or DEFAULT_EXPIRY_MINUTES)
        if val < 5:
            val = 5
        if val > 30:
            val = 30
        return val
    except Exception:
        return DEFAULT_EXPIRY_MINUTES


def get_db():
    if firebase_admin._apps:
        return firestore.client()

    sa_json = os.environ.get("FIREBASE_SERVICE_ACCOUNT", "").strip()
    if sa_json:
        cred = credentials.Certificate(json.loads(sa_json))
        firebase_admin.initialize_app(cred)
        return firestore.client()

    project_id = os.environ.get("FIREBASE_PROJECT_ID", "").strip()
    client_email = os.environ.get("FIREBASE_CLIENT_EMAIL", "").strip()
    private_key = os.environ.get("FIREBASE_PRIVATE_KEY", "").replace("\\n", "\n").strip()

    if project_id and client_email and private_key:
        cred = credentials.Certificate({
            "type": "service_account",
            "project_id": project_id,
            "private_key": private_key,
            "client_email": client_email,
            "token_uri": "https://oauth2.googleapis.com/token",
        })
        firebase_admin.initialize_app(cred)
        return firestore.client()

    raise RuntimeError("Firebase Admin env vars missing on Vercel")


def get_gateway_config(api_key):
    if not api_key:
        return None
    db = get_db()
    doc = db.collection("gateways").document(api_key).get()
    if doc.exists:
        return doc.to_dict()
    q = db.collection("gateways").where("api_key", "==", api_key).limit(1).stream()
    for d in q:
        return d.to_dict()
    return None


def is_config_valid(cfg):
    if not cfg:
        return False
    upi = (cfg.get("fampay_upi") or "").strip()
    gmail = (cfg.get("gmail_email") or "").strip()
    pw = re.sub(r"\s+", "", cfg.get("gmail_app_password") or "")
    return bool(upi and "@" in upi and gmail and "@" in gmail and len(pw) >= 12)


def build_upi_link(upi_id, amount, merchant_name, order_id, reference):
    # UPI tn/tr should stay reasonably short; strip leading @ for tn if needed
    tn = order_id[1:] if order_id.startswith("@") else order_id
    return (
        f"upi://pay?pa={quote(upi_id)}"
        f"&pn={quote(merchant_name or 'Merchant')}"
        f"&am={float(amount):.2f}"
        f"&cu=INR"
        f"&tn={quote(tn)}"
        f"&tr={quote(reference)}"
    )


def reconstruct_order(order_id, expiry_minutes=None):
    """
    Parse @FAMNIFY{ts8}{paise5}{ref10+}  (all uppercase alnum after prefix)
    Also accepts legacy ord_TIMESTAMP_PAISE_REF for backward compatibility.
    """
    raw = str(order_id or "").strip()
    mins = expiry_minutes if expiry_minutes is not None else DEFAULT_EXPIRY_MINUTES

    # New format
    m = re.match(r"^@FAMNIFY([0-9A-Z]{8})([0-9A-Z]{5})([0-9A-Z]{8,})$", raw.upper())
    if m:
        created_ts = from_base36(m.group(1))
        paise = from_base36(m.group(2))
        reference = m.group(3)
        if created_ts is None or paise is None:
            return None
        amount = round(paise / 100.0, 2)
        exp_ts = created_ts + int(mins) * 60
        return {
            "id": raw if raw.startswith("@") else f"@{raw.lstrip('@')}",
            "amount": amount,
            "payable_amount": amount,
            "reference": reference,
            "status": "pending",
            "created_ts": created_ts,
            "expires_ts": exp_ts,
            "created_at": datetime.fromtimestamp(created_ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "expires_at": datetime.fromtimestamp(exp_ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "paid_at": None,
        }

    # Legacy format (ord_ts_paise_ref)
    m2 = re.match(r"^ord_(\d{10})_(\d+)_(\d+)$", raw)
    if m2:
        created_ts = int(m2.group(1))
        paise = int(m2.group(2))
        reference = m2.group(3)
        amount = round(paise / 100.0, 2)
        exp_ts = created_ts + int(mins) * 60
        return {
            "id": order_id,
            "amount": amount,
            "payable_amount": amount,
            "reference": reference,
            "status": "pending",
            "created_ts": created_ts,
            "expires_ts": exp_ts,
            "created_at": datetime.fromtimestamp(created_ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "expires_at": datetime.fromtimestamp(exp_ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "paid_at": None,
        }

    return None


def normalize(v):
    return re.sub(r"[^a-z0-9]", "", str(v or "").lower())


def amount_paise(v):
    try:
        return int(round(float(v) * 100))
    except Exception:
        return None


def looks_like_fampay(sender, subject, body_preview):
    hay = f"{sender} {subject} {body_preview[:800]}".lower()
    return any(h in hay for h in FAMPAY_SENDER_HINTS)


def extract_fampay_txn_id(text):
    m = re.search(r"\b(FMP[A-Z0-9]{8,24})\b", text or "", re.I)
    return m.group(1) if m else None


def extract_utr(text):
    if not text:
        return None
    explicit = re.search(
        r"\b(?:UTR|RRN|UPI\s*Ref(?:erence)?(?:\s*No)?|Ref(?:erence)?\s*(?:No|Id|Number|#)?|Txn\s*(?:Id|Ref|Number)?)\s*[:\s#]*([0-9]{12})\b",
        text, re.I
    )
    if explicit:
        return explicit.group(1)
    fmp = extract_fampay_txn_id(text)
    if fmp:
        return fmp
    bare = re.search(r"(?:^|[^A-Za-z0-9])([0-9]{12})(?:[^A-Za-z0-9]|$)", text)
    return bare.group(1) if bare else None


def extract_purpose(text):
    if not text:
        return None
    # New Famnify order ids
    m = re.search(r"(@?FAMNIFY[0-9A-Za-z]{16,40})", text, re.I)
    if m:
        oid = m.group(1)
        if not oid.startswith("@"):
            oid = "@" + oid
        return oid.upper().replace("@FAMNIFY", "@FAMNIFY")
    # Legacy
    direct = re.search(r"\b((?:test_)?ord_?[a-zA-Z0-9]{6,32})\b", text, re.I)
    if direct:
        return direct.group(1)
    m = re.search(r"(?:Purpose|Note|Remark|Remarks|Description|Message)[:\s]+([A-Za-z0-9_\-@]{6,48})", text, re.I)
    return m.group(1) if m else None


def extract_amount(text):
    if not text:
        return None
    patterns = [
        r"(?:Rs\.?|INR|₹)\s*([\d,]+(?:\.\d{1,2})?)",
        r"received\s*(?:Rs\.?|INR|₹)?\s*([\d,]+(?:\.\d{1,2})?)",
        r"credited\s*(?:with|by|for)?\s*(?:Rs\.?|INR|₹)?\s*([\d,]+(?:\.\d{1,2})?)",
        r"paid\s*(?:Rs\.?|INR|₹)?\s*([\d,]+(?:\.\d{1,2})?)",
        r"amount\s*[:\-]?\s*(?:Rs\.?|INR|₹)?\s*([\d,]+(?:\.\d{1,2})?)",
    ]
    for pat in patterns:
        m = re.search(pat, text, re.I)
        if m and m.group(1):
            try:
                val = float(m.group(1).replace(",", ""))
                if val > 0:
                    return val
            except Exception:
                pass
    return None


def decode_mime(v):
    if not v:
        return ""
    out = []
    for content, enc in decode_header(v):
        if isinstance(content, bytes):
            out.append(content.decode(enc or "utf-8", errors="replace"))
        else:
            out.append(str(content))
    return "".join(out)


def extract_body(msg):
    parts = []
    if msg.is_multipart():
        for p in msg.walk():
            if (p.get_content_type() or "").lower() in ("text/plain", "text/html"):
                pl = p.get_payload(decode=True)
                if pl:
                    parts.append(pl.decode(p.get_content_charset() or "utf-8", errors="replace"))
    else:
        pl = msg.get_payload(decode=True)
        if pl:
            parts.append(pl.decode(msg.get_content_charset() or "utf-8", errors="replace"))

    raw = "\n".join(parts)
    raw = re.sub(r"<style[^>]*>[\s\S]*?</style>", " ", raw, flags=re.I)
    raw = re.sub(r"<script[^>]*>[\s\S]*?</script>", " ", raw, flags=re.I)
    raw = re.sub(r"<[^>]+>", " ", raw)
    raw = raw.replace("&#8377;", "₹").replace("&₹;", "₹")
    return re.sub(r"\s+", " ", raw).strip()


def fetch_fampay_emails(cfg):
    user = (cfg.get("gmail_email") or "").strip().lower()
    pw = re.sub(r"\s+", "", cfg.get("gmail_app_password") or "")
    debug = {"connected": False, "scanned": 0, "famMatched": 0, "error": None}
    results = []

    if not user or not pw:
        debug["error"] = "Missing Gmail email or App Password"
        return {"emails": results, "debug": debug}

    try:
        imap = imaplib.IMAP4_SSL("imap.gmail.com", 993, timeout=8)
        imap.login(user, pw)
        debug["connected"] = True
        imap.select("INBOX", readonly=True)
        typ, data = imap.search(None, "ALL")
        ids = data[0].split() if (typ == "OK" and data and data[0]) else []
        newest = list(reversed(ids[-20:]))
        debug["scanned"] = len(newest)

        for mid in newest:
            typ, md = imap.fetch(mid, "(BODY.PEEK[])")
            if typ != "OK" or not md or not md[0]:
                continue
            msg = email.message_from_bytes(md[0][1])
            subj = decode_mime(msg.get("Subject", ""))
            sender = decode_mime(msg.get("From", ""))
            try:
                rec_ts = int(parsedate_to_datetime(msg.get("Date", "")).timestamp())
            except Exception:
                rec_ts = int(time.time())

            body = extract_body(msg)
            if looks_like_fampay(sender, subj, body):
                debug["famMatched"] += 1
                full = f"{subj}\n{body}"
                amt = extract_amount(full)
                utr = extract_utr(full)
                fmp = extract_fampay_txn_id(full)
                oid = extract_purpose(full)
                if any(x is not None for x in (amt, utr, fmp, oid)):
                    results.append({
                        "utr": utr or fmp,
                        "fampayTxnId": fmp,
                        "orderId": oid,
                        "amount": amt,
                        "subject": subj,
                        "from": sender.lower(),
                        "received_ts": rec_ts,
                        "raw": body[:600],
                    })
            if len(results) >= 8:
                break
        imap.logout()
    except Exception as e:
        debug["error"] = str(e)

    return {"emails": results, "debug": debug}


def is_eligible_mail(mail, order):
    ep = amount_paise(mail.get("amount"))
    op = amount_paise(order.get("payable_amount") or order.get("amount"))
    if ep is None or op is None or ep != op:
        return False
    rt = int(mail.get("received_ts") or 0)
    ct = int(order.get("created_ts") or 0)
    et = int(order.get("expires_ts") or (ct + 900))
    if not rt or not ct:
        return False
    return (ct - 300) <= rt <= (et + 300)


def matches_explicit(mail, order):
    if not is_eligible_mail(mail, order):
        return False
    oid = normalize(order.get("id"))
    ref = normalize(order.get("reference") or order.get("utr"))
    m_oid = normalize(mail.get("orderId"))
    m_raw = normalize(mail.get("raw"))
    m_sub = normalize(mail.get("subject"))
    if oid and (m_oid == oid or oid in m_raw or oid in m_sub):
        return True
    # also match without leading at
    oid2 = oid.replace("famnify", "") if oid else ""
    if oid and ("famnify" + oid2 in m_raw or "famnify" + oid2 in m_sub):
        return True
    if ref and len(ref) >= 6 and (ref in m_raw or ref in m_sub):
        return True
    return False


def verify_order(cfg, order):
    scan = fetch_fampay_emails(cfg)
    mails = scan["emails"]
    debug = scan["debug"]

    for m in mails:
        if matches_explicit(m, order):
            return True, m, debug

    for m in mails:
        if is_eligible_mail(m, order):
            return True, m, debug

    return False, None, debug


def build_qr_url(upi_link, logo_url=None):
    base = f"https://quickchart.io/qr?text={quote(upi_link)}&size=320&margin=2&dark=0B1F14&light=FFFFFF"
    if logo_url and str(logo_url).startswith(("http://", "https://")):
        base += f"&centerImageUrl={quote(logo_url)}&centerImageSizeRatio=0.28"
    return base


class handler(BaseHTTPRequestHandler):
    def _send_json(self, payload, status=200):
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type, X-API-Key, Authorization")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_OPTIONS(self):
        self.send_response(204)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type, X-API-Key, Authorization")
        self.end_headers()

    def do_GET(self):
        self._handle("GET")

    def do_POST(self):
        self._handle("POST")

    def _handle(self, method):
        parsed = urlparse(self.path)
        query = {k.lower(): v[0].strip() for k, v in parse_qs(parsed.query).items()}
        raw_len = int(self.headers.get("Content-Length", "0") or "0")
        body = {}
        if raw_len > 0:
            try:
                body = json.loads(self.rfile.read(raw_len).decode("utf-8"))
            except Exception:
                body = {}

        action = (query.get("action") or body.get("action") or "").lower()
        if not action:
            if "/check" in parsed.path:
                action = "check"
            elif "/testmail" in parsed.path:
                action = "testmail"
            elif "/health" in parsed.path:
                action = "health"
            elif query.get("order_id") or body.get("order_id"):
                action = "check"
            else:
                action = "create"

        if action == "health":
            return self._send_json({
                "status": "ok",
                "service": "fampay-upi-gateway",
                "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            })

        req_key = (
            self.headers.get("X-API-Key")
            or query.get("api_key")
            or query.get("apikey")
            or body.get("api_key")
            or body.get("apikey")
            or ""
        ).strip()

        if not req_key:
            return self._send_json({
                "status": "error",
                "message": "API key required (X-API-Key header or api_key param)"
            }, 401)

        try:
            cfg = get_gateway_config(req_key)
        except Exception as e:
            return self._send_json({
                "status": "error",
                "message": f"Firebase config error: {e}"
            }, 500)

        bans = get_db().collection("config").document("blocked").get().to_dict() or {}
        ends = bans.get("until", {}).get((cfg or {}).get("uid"), 0)
        if cfg and cfg.get("uid") in bans.get("uids", []) and (not ends or ends > time.time()):
            return self._send_json({"status": "error", "message": "Account banned"}, 403)

        if action == "testmail":
            if not cfg:
                return self._send_json({"status": "error", "message": "API key not found"}, 404)
            if not is_config_valid(cfg):
                return self._send_json({"status": "error", "message": "Gmail/UPI details incomplete"}, 400)
            scan = fetch_fampay_emails(cfg)
            return self._send_json({
                "status": "ok" if scan["debug"]["connected"] else "error",
                "debug": scan["debug"]
            })

        if not is_config_valid(cfg):
            return self._send_json({
                "status": "error",
                "message": "Gateway not configured. Save your UPI ID and Gmail App Password in the dashboard."
            }, 400)

        upi_id = cfg.get("fampay_upi").strip()
        merchant_name = (cfg.get("merchant_name") or "Merchant").strip()
        logo_url = (cfg.get("logo_url") or "").strip() or None
        if cfg.get("logo_data") and cfg.get("logo_id"):
            logo_url = "https://" + (self.headers.get("host") or "") + "/logo?id=" + quote(str(cfg["logo_id"]))
        expiry_mins = get_expiry_minutes(cfg)

        if action in ("check", "verify"):
            order_id = (query.get("order_id") or body.get("order_id") or "").strip()
            if not order_id:
                return self._send_json({"status": "error", "message": "order_id required"}, 400)

            order = reconstruct_order(order_id, expiry_minutes=expiry_mins)
            if not order:
                return self._send_json({"status": "error", "message": "Invalid order_id"}, 404)

            if int(time.time()) > int(order["expires_ts"]):
                return self._send_json({
                    "status": "expired",
                    "order_id": order["id"],
                    "amount": order["amount"],
                    "expiry_minutes": expiry_mins,
                })

            paid, mail, debug = verify_order(cfg, order)
            if paid:
                order["status"] = "paid"
                order["utr"] = mail.get("utr") or order["reference"]
                order["paid_at"] = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            else:
                order["status"] = "pending"

            return self._send_json({
                "status": order["status"],
                "order_id": order["id"],
                "amount": order["amount"],
                "payable_amount": order["payable_amount"],
                "provider": "fampay",
                "utr": order.get("utr"),
                "paid_at": order.get("paid_at"),
                "expiry_minutes": expiry_mins,
                "debug": debug,
            })

        try:
            amount = round(float(body.get("amount") or query.get("amount") or 0), 2)
        except Exception:
            amount = 0.0

        if amount < 1.0:
            return self._send_json({"status": "error", "message": "Invalid amount. Minimum ₹1"}, 400)

        now_ts = int(time.time())
        exp_ts = now_ts + expiry_mins * 60
        paise_val = int(round(amount * 100))
        reference = random_alnum(10)
        order_id = build_order_id(now_ts, paise_val, reference)
        upi_link = build_upi_link(upi_id, amount, merchant_name, order_id, reference)
        qr_url = build_qr_url(upi_link, logo_url)

        proto = self.headers.get("X-Forwarded-Proto", "https")
        host = self.headers.get("Host", "localhost")
        check_url = f"{proto}://{host}/v1/check?order_id={quote(order_id)}&api_key={quote(req_key)}"

        return self._send_json({
            "status": "success",
            "order_id": order_id,
            "amount": amount,
            "payable_amount": amount,
            "provider": "fampay",
            "upi_id": upi_id,
            "upi_link": upi_link,
            "qr_url": qr_url,
            "logo_url": logo_url,
            "check_status_url": check_url,
            "expiry_minutes": expiry_mins,
            "expires_at": datetime.fromtimestamp(exp_ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        }, 201)
