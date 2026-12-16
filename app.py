#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
UPI Payment Gateway
Credit: @ItsYuvi_LEGACY
"""

import os, re, time, random, secrets, imaplib, email, json
from email.header import decode_header
from email.utils import parsedate_to_datetime
from datetime import datetime, timezone, timedelta
from urllib.parse import quote
import httpx

from fastapi import FastAPI, Request, Form
from fastapi.responses import HTMLResponse, RedirectResponse, JSONResponse
from passlib.context import CryptContext
from jose import JWTError, jwt
from mangum import Mangum

# ==================== CONFIG ====================
SECRET_KEY = os.environ.get("SECRET_KEY", "yuvilegacy-secret-key-change-me")
ALGORITHM = "HS256"
ADMIN_USER = os.environ.get("ADMIN_USERNAME", "admin")
ADMIN_PASS = os.environ.get("ADMIN_PASSWORD", "admin123")
FIREBASE_URL = "https://famnify-4bf1d-default-rtdb.firebaseio.com"
EXPIRY_MINUTES = 15

# 🔥 HARDCODED DEFAULT USER (always works)
DEFAULT_USER = {
    "id": "default_niyar",
    "username": "niyar",
    "password": "0000",
    "api_key": "fp_niyar_default_key_a1b2c3d4e5f6g7h8",
    "upi_id": "",
    "gmail_email": "",
    "gmail_app_password": "",
    "merchant_name": "Merchant",
    "is_active": True,
    "created_at": "2024-01-01T00:00:00"
}

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")
app = FastAPI(docs_url=None, redoc_url=None)

# ==================== FIREBASE HELPERS ====================
def fb_get(path: str):
    try:
        r = httpx.get(f"{FIREBASE_URL}/{path}.json", timeout=10)
        if r.status_code == 200:
            return r.json()
    except:
        pass
    return None

def fb_set(path: str, data):
    try:
        r = httpx.put(f"{FIREBASE_URL}/{path}.json", json=data, timeout=10)
        return r.status_code in (200, 204)
    except:
        return False

def fb_update(path: str, data):
    try:
        r = httpx.patch(f"{FIREBASE_URL}/{path}.json", json=data, timeout=10)
        return r.status_code in (200, 204)
    except:
        return False

def fb_push(path: str, data):
    try:
        r = httpx.post(f"{FIREBASE_URL}/{path}.json", json=data, timeout=10)
        if r.status_code == 200:
            return r.json().get("name")
    except:
        pass
    return None

# ==================== AUTH HELPERS ====================
def get_password_hash(password):
    return pwd_context.hash(password)

def verify_password(plain, hashed):
    try:
        return pwd_context.verify(plain, hashed)
    except:
        return False

def create_access_token(data: dict):
    to_encode = data.copy()
    expire = datetime.utcnow() + timedelta(days=7)
    to_encode.update({"exp": expire})
    return jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)

def set_login_cookie(resp, token):
    """Set cookie properly for Vercel HTTPS"""
    resp.set_cookie(
        "access_token", token,
        httponly=True,
        secure=True,
        samesite="lax",
        max_age=604800,
        path="/"
    )
    return resp

def get_current_user(request: Request):
    token = request.cookies.get("access_token")
    if not token:
        return None
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        username = payload.get("sub")
        if not username:
            return None
    except JWTError:
        return None

    # Default user check first
    if username == DEFAULT_USER["username"]:
        # Load fresh data from Firebase if exists (so setup saves work)
        users = fb_get("users") or {}
        for uid, u in users.items():
            if u.get("username") == DEFAULT_USER["username"]:
                u["id"] = uid
                return u
        return DEFAULT_USER.copy()

    # Regular users from Firebase
    users = fb_get("users") or {}
    for uid, u in users.items():
        if u.get("username") == username:
            u["id"] = uid
            return u
    return None

def get_user_by_api_key(api_key: str):
    # Default user API key
    if api_key == DEFAULT_USER["api_key"]:
        users = fb_get("users") or {}
        for uid, u in users.items():
            if u.get("username") == DEFAULT_USER["username"]:
                u["id"] = uid
                return u
        return DEFAULT_USER.copy()

    users = fb_get("users") or {}
    for uid, u in users.items():
        if u.get("api_key") == api_key and u.get("is_active", True):
            u["id"] = uid
            return u
    return None

def get_setting(key: str, default=""):
    settings = fb_get("settings") or {}
    return settings.get(key, default)

def set_setting(key: str, value: str):
    settings = fb_get("settings") or {}
    settings[key] = value
    fb_set("settings", settings)

# ==================== PAYMENT CORE ====================
FAMPAY_HINTS = ["fampay", "famapp", "fam pay", "yesfam", "yes bank", "idfc", "upi", "received", "credited", "payment", "credit alert", "ord_", "money received", "paid to you"]

def extract_amount(text):
    if not text: return None
    patterns = [
        r"(?:Rs\.?|INR|₹)\s*([\d,]+(?:\.\d{1,2})?)",
        r"received\s*(?:Rs\.?|INR|₹)?\s*([\d,]+(?:\.\d{1,2})?)",
        r"credited\s*(?:with|by|for)?\s*(?:Rs\.?|INR|₹)?\s*([\d,]+(?:\.\d{1,2})?)",
        r"amount\s*[:\-]?\s*(?:Rs\.?|INR|₹)?\s*([\d,]+(?:\.\d{1,2})?)",
    ]
    for pat in patterns:
        m = re.search(pat, text, re.I)
        if m:
            try:
                val = float(m.group(1).replace(",", ""))
                if val > 0: return val
            except: pass
    return None

def extract_utr(text):
    if not text: return None
    m = re.search(r"\b(?:UTR|RRN|UPI\s*Ref(?:erence)?(?:\s*No)?|Ref(?:erence)?\s*(?:No|Id|Number|#)?)\s*[:\s#]*([0-9]{12})\b", text, re.I)
    if m: return m.group(1)
    m = re.search(r"\b(FMP[A-Z0-9]{8,24})\b", text, re.I)
    if m: return m.group(1)
    m = re.search(r"(?:^|[^A-Za-z0-9])([0-9]{12})(?:[^A-Za-z0-9]|$)", text)
    return m.group(1) if m else None

def extract_purpose(text):
    if not text: return None
    m = re.search(r"\b((?:test_)?ord_?[a-zA-Z0-9]{6,32})\b", text, re.I)
    if m: return m.group(1)
    m = re.search(r"(?:Purpose|Note|Remark|Remarks|Description|Message)[:\s]+([A-Za-z0-9_\-]{6,40})", text, re.I)
    return m.group(1) if m else None

def decode_header_str(value):
    if not value: return ""
    parts = decode_header(value)
    out = []
    for content, enc in parts:
        if isinstance(content, bytes):
            out.append(content.decode(enc or "utf-8", errors="replace"))
        else:
            out.append(str(content))
    return "".join(out)

def get_body(msg):
    collected = []
    if msg.is_multipart():
        for part in msg.walk():
            if (part.get_content_type() or "").lower() in ("text/plain", "text/html"):
                payload = part.get_payload(decode=True)
                if payload:
                    collected.append(payload.decode(part.get_content_charset() or "utf-8", errors="replace"))
    else:
        payload = msg.get_payload(decode=True)
        if payload:
            collected.append(payload.decode(msg.get_content_charset() or "utf-8", errors="replace"))
    text = "\n".join(collected)
    text = re.sub(r"<style[^>]*>[\s\S]*?</style>", " ", text, flags=re.I)
    text = re.sub(r"<script[^>]*>[\s\S]*?</script>", " ", text, flags=re.I)
    text = re.sub(r"<[^>]+>", " ", text)
    return re.sub(r"\s+", " ", text).strip()

def looks_like_fampay(sender, subject, body):
    return any(h in f"{sender} {subject} {body[:800]}".lower() for h in FAMPAY_HINTS)

def fetch_emails(gmail, app_pass):
    results = []
    try:
        imap = imaplib.IMAP4_SSL("imap.gmail.com", 993, timeout=8)
        imap.login(gmail.strip().lower(), re.sub(r"\s+", "", app_pass))
        imap.select("INBOX", readonly=True)
        typ, data = imap.search(None, "ALL")
        ids = list(reversed((data[0].split() if typ == "OK" and data and data[0] else [])[-12:]))
        for mid in ids:
            typ, msg_data = imap.fetch(mid, "(BODY.PEEK[])")
            if typ != "OK" or not msg_data or not msg_data[0]: continue
            msg = email.message_from_bytes(msg_data[0][1])
            subj = decode_header_str(msg.get("Subject", ""))
            sender = decode_header_str(msg.get("From", ""))
            try:
                rec_ts = int(parsedate_to_datetime(msg.get("Date", "")).timestamp())
            except:
                rec_ts = int(time.time())
            body = get_body(msg)
            if looks_like_fampay(sender, subj, body):
                full = f"{subj}\n{body}"
                amt = extract_amount(full)
                utr = extract_utr(full)
                oid = extract_purpose(full)
                if amt or utr or oid:
                    results.append({"utr": utr, "orderId": oid, "amount": amt, "received_ts": rec_ts, "raw": body[:500]})
            if len(results) >= 5: break
        imap.logout()
    except:
        pass
    return results

def build_upi(upi_id, amount, name, order_id, ref):
    return f"upi://pay?pa={quote(upi_id)}&pn={quote(name or 'Merchant')}&am={amount:.2f}&cu=INR&tn={quote(order_id)}&tr={quote(ref)}"

# ==================== API ====================
@app.api_route("/v1/create", methods=["GET", "POST"])
async def create_order(request: Request):
    api_key = request.headers.get("X-API-Key") or request.query_params.get("api_key") or ""
    if not api_key and request.headers.get("Authorization", "").lower().startswith("bearer "):
        api_key = request.headers.get("Authorization")[7:].strip()

    user = get_user_by_api_key(api_key)
    if not user:
        return JSONResponse({"status": "error", "message": "Invalid API Key"}, 401)
    if not user.get("upi_id") or not user.get("gmail_email") or not user.get("gmail_app_password"):
        return JSONResponse({"status": "error", "message": "Gateway not configured"}, 400)

    try:
        if request.method == "POST":
            body = await request.json()
            amount = round(float(body.get("amount", 0)), 2)
        else:
            amount = round(float(request.query_params.get("amount", 0)), 2)
    except:
        amount = 0.0
    if amount < 1:
        return JSONResponse({"status": "error", "message": "Minimum ₹1"}, 400)

    now = int(time.time())
    exp = now + EXPIRY_MINUTES * 60
    paise = int(round(amount * 100))
    ref = str(random.randint(100000000000, 999999999999))
    order_id = f"ord_{now}_{paise}_{ref}"
    upi_link = build_upi(user["upi_id"], amount, user.get("merchant_name", "Merchant"), order_id, ref)
    qr = f"https://quickchart.io/qr?text={quote(upi_link)}&size=300"
    base = get_setting("base_url", str(request.base_url)).rstrip("/")

    order_data = {
        "order_id": order_id,
        "user_id": user["id"],
        "amount": amount,
        "status": "pending",
        "reference": ref,
        "created_ts": now,
        "expires_ts": exp,
        "utr": None,
        "paid_at": None
    }
    fb_set(f"orders/{order_id}", order_data)

    return {
        "status": "success",
        "order_id": order_id,
        "amount": amount,
        "upi_id": user["upi_id"],
        "upi_link": upi_link,
        "qr_url": qr,
        "check_status_url": f"{base}/v1/check?order_id={order_id}&api_key={api_key}",
        "expires_at": datetime.fromtimestamp(exp, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "credit": "@ItsYuvi_LEGACY"
    }

@app.api_route("/v1/check", methods=["GET", "POST"])
async def check_order(request: Request):
    api_key = request.headers.get("X-API-Key") or request.query_params.get("api_key") or ""
    order_id = request.query_params.get("order_id") or ""
    if request.method == "POST":
        try:
            body = await request.json()
            api_key = api_key or body.get("api_key", "")
            order_id = order_id or body.get("order_id", "")
        except: pass

    user = get_user_by_api_key(api_key)
    if not user:
        return JSONResponse({"status": "error", "message": "Invalid API Key"}, 401)

    order = fb_get(f"orders/{order_id}")
    if not order or order.get("user_id") != user["id"]:
        return JSONResponse({"status": "error", "message": "Order not found"}, 404)

    if order.get("status") == "pending" and int(time.time()) > order.get("expires_ts", 0):
        order["status"] = "expired"
        fb_set(f"orders/{order_id}", order)

    if order.get("status") == "pending":
        emails = fetch_emails(user["gmail_email"], user["gmail_app_password"])
        target = int(round(float(order["amount"]) * 100))
        for mail in emails:
            mail_paise = int(round(float(mail["amount"] or 0) * 100)) if mail.get("amount") else None
            if mail_paise != target: continue
            oid_n = re.sub(r"[^a-z0-9]", "", order_id.lower())
            raw_n = re.sub(r"[^a-z0-9]", "", (mail.get("raw") or "").lower())
            matched = False
            if oid_n and (oid_n in raw_n or re.sub(r"[^a-z0-9]", "", (mail.get("orderId") or "").lower()) == oid_n):
                matched = True
            if matched:
                order["status"] = "paid"
                order["utr"] = mail.get("utr")
                order["paid_at"] = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
                fb_set(f"orders/{order_id}", order)
                break

    return {
        "status": order.get("status"),
        "order_id": order_id,
        "amount": order.get("amount"),
        "utr": order.get("utr"),
        "paid_at": order.get("paid_at"),
        "credit": "@ItsYuvi_LEGACY"
    }

# ==================== HTML PAGES ====================
def page(title, body):
    return f"""<!DOCTYPE html>
<html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{title}</title><script src="https://cdn.tailwindcss.com"></script></head>
<body class="bg-gray-100 min-h-screen">{body}
<footer class="text-center text-xs text-gray-400 py-4">Credit: @ItsYuvi_LEGACY</footer>
</body></html>"""

@app.get("/", response_class=HTMLResponse)
async def home():
    return page("UPI Gateway", """
    <div class="min-h-screen flex items-center justify-center">
      <div class="bg-white p-8 rounded-xl shadow-lg max-w-md w-full text-center">
        <h1 class="text-3xl font-bold mb-2">UPI Payment Gateway</h1>
        <p class="text-gray-600 mb-6">Apna khud ka payment gateway banaye</p>
        <a href="/register" class="block w-full bg-blue-600 text-white py-3 rounded-lg font-medium mb-3">Create Account</a>
        <a href="/login" class="block w-full bg-gray-200 py-3 rounded-lg font-medium">Login</a>
        <p class="mt-6 text-xs text-gray-400"><a href="/admin" class="underline">Admin</a></p>
      </div>
    </div>""")

@app.get("/register", response_class=HTMLResponse)
async def register_page(request: Request):
    err = request.query_params.get("error", "")
    msg = ""
    if err == "taken": msg = "<p class='text-red-600 text-sm mb-3'>Username already taken</p>"
    elif err == "invalid": msg = "<p class='text-red-600 text-sm mb-3'>Username: 3-32 chars, a-z 0-9 _ only</p>"
    elif err == "short": msg = "<p class='text-red-600 text-sm mb-3'>Password min 6 chars</p>"
    return page("Register", f"""
    <div class="min-h-screen flex items-center justify-center">
      <form method="POST" action="/register" class="bg-white p-8 rounded-xl shadow-lg max-w-md w-full">
        <h1 class="text-2xl font-bold mb-6">Create Account</h1>
        {msg}
        <input type="text" name="username" placeholder="Username" required minlength="3" maxlength="32" pattern="[A-Za-z0-9_]+" class="w-full border p-3 rounded mb-4">
        <input type="password" name="password" placeholder="Password (min 6)" required minlength="6" class="w-full border p-3 rounded mb-4">
        <button class="w-full bg-blue-600 text-white py-3 rounded font-medium">Register</button>
        <p class="mt-4 text-center text-sm"><a href="/login" class="text-blue-600">Login</a></p>
      </form>
    </div>""")

@app.post("/register")
async def register(username: str = Form(...), password: str = Form(...)):
    username = username.strip().lower()
    if username == "niyar":
        return RedirectResponse("/register?error=taken", 303)
    if not re.match(r"^[a-z0-9_]{3,32}$", username):
        return RedirectResponse("/register?error=invalid", 303)
    if len(password) < 6:
        return RedirectResponse("/register?error=short", 303)
    users = fb_get("users") or {}
    for u in users.values():
        if u.get("username") == username:
            return RedirectResponse("/register?error=taken", 303)
    api_key = "fp_" + secrets.token_hex(16)
    user_data = {
        "username": username,
        "password_hash": get_password_hash(password),
        "api_key": api_key,
        "upi_id": "",
        "gmail_email": "",
        "gmail_app_password": "",
        "merchant_name": "Merchant",
        "is_active": True,
        "created_at": datetime.utcnow().isoformat()
    }
    fb_push("users", user_data)
    return RedirectResponse("/login?msg=ok", 303)

@app.get("/login", response_class=HTMLResponse)
async def login_page(request: Request):
    err = request.query_params.get("error", "")
    msg = request.query_params.get("msg", "")
    banner = ""
    if err: banner = "<p class='text-red-600 text-sm mb-3'>Invalid username or password</p>"
    elif msg == "ok": banner = "<p class='text-green-600 text-sm mb-3'>Account created. Please login.</p>"
    return page("Login", f"""
    <div class="min-h-screen flex items-center justify-center">
      <form method="POST" action="/login" class="bg-white p-8 rounded-xl shadow-lg max-w-md w-full">
        <h1 class="text-2xl font-bold mb-6">Login</h1>
        {banner}
        <input type="text" name="username" placeholder="Username" required class="w-full border p-3 rounded mb-4">
        <input type="password" name="password" placeholder="Password" required class="w-full border p-3 rounded mb-4">
        <button class="w-full bg-blue-600 text-white py-3 rounded font-medium">Login</button>
        <p class="mt-4 text-center text-sm"><a href="/register" class="text-blue-600">Register</a></p>
      </form>
    </div>""")

@app.post("/login")
async def login(username: str = Form(...), password: str = Form(...)):
    username = username.strip().lower()

    # 🔥 DEFAULT USER CHECK FIRST (NIYAR / 0000)
    if username == "niyar" and password == "0000":
        token = create_access_token({"sub": "niyar"})
        resp = RedirectResponse("/dashboard", 303)
        return set_login_cookie(resp, token)

    # Firebase users
    users = fb_get("users") or {}
    user = None
    for u in users.values():
        if u.get("username") == username:
            user = u
            break
    if not user or not verify_password(password, user.get("password_hash", "")):
        return RedirectResponse("/login?error=1", 303)
    token = create_access_token({"sub": user["username"]})
    resp = RedirectResponse("/dashboard", 303)
    return set_login_cookie(resp, token)

@app.get("/logout")
async def logout():
    resp = RedirectResponse("/", 303)
    resp.delete_cookie("access_token", path="/")
    return resp

@app.get("/dashboard", response_class=HTMLResponse)
async def dashboard(request: Request):
    user = get_current_user(request)
    if not user: return RedirectResponse("/login", 303)
    return page("Dashboard", f"""
    <nav class="bg-white shadow p-4 flex justify-between">
      <span class="font-bold">UPI Gateway</span>
      <div><a href="/docs" class="mr-4 text-blue-600">Docs</a><a href="/logout" class="text-red-600">Logout</a></div>
    </nav>
    <div class="max-w-xl mx-auto mt-10 bg-white p-8 rounded-xl shadow">
      <h1 class="text-2xl font-bold mb-2">Hi, {user.get('username','')}</h1>
      <p class="text-sm text-gray-500 mb-6">Gateway Setup</p>
      <div class="mb-6 p-4 bg-gray-50 rounded">
        <p class="text-sm text-gray-500">Your API Key</p>
        <code class="text-sm break-all">{user.get('api_key')}</code>
      </div>
      <form method="POST" action="/dashboard/setup" class="space-y-4">
        <div><label class="text-sm font-medium">FamPay UPI ID</label>
        <input name="upi_id" value="{user.get('upi_id','')}" required class="w-full border p-3 rounded mt-1" placeholder="name@fam"></div>
        <div><label class="text-sm font-medium">Gmail Email</label>
        <input name="gmail_email" type="email" value="{user.get('gmail_email','')}" required class="w-full border p-3 rounded mt-1"></div>
        <div><label class="text-sm font-medium">Gmail App Password</label>
        <input name="gmail_app_password" value="{user.get('gmail_app_password','')}" required class="w-full border p-3 rounded mt-1" placeholder="16 digit app password"></div>
        <div><label class="text-sm font-medium">Merchant Name</label>
        <input name="merchant_name" value="{user.get('merchant_name','Merchant')}" class="w-full border p-3 rounded mt-1"></div>
        <button class="w-full bg-green-600 text-white py-3 rounded font-medium">Save & Activate</button>
      </form>
    </div>""")

@app.post("/dashboard/setup")
async def setup(request: Request, upi_id: str = Form(...), gmail_email: str = Form(...),
                gmail_app_password: str = Form(...), merchant_name: str = Form("Merchant")):
    user = get_current_user(request)
    if not user: return RedirectResponse("/login", 303)
    update_data = {
        "upi_id": upi_id.strip(),
        "gmail_email": gmail_email.strip().lower(),
        "gmail_app_password": re.sub(r"\s+", "", gmail_app_password),
        "merchant_name": merchant_name.strip() or "Merchant"
    }
    if user.get("id") == "default_niyar":
        # Save default user to Firebase so it persists
        users = fb_get("users") or {}
        found_id = None
        for uid, u in users.items():
            if u.get("username") == "niyar":
                found_id = uid
                break
        if found_id:
            fb_update(f"users/{found_id}", update_data)
        else:
            new_user = DEFAULT_USER.copy()
            new_user.pop("password", None)
            new_user.update(update_data)
            new_user["password_hash"] = get_password_hash("0000")
            fb_push("users", new_user)
    else:
        fb_update(f"users/{user['id']}", update_data)
    return RedirectResponse("/dashboard?msg=saved", 303)

@app.get("/docs", response_class=HTMLResponse)
async def docs(request: Request):
    user = get_current_user(request)
    if not user: return RedirectResponse("/login", 303)
    base = get_setting("base_url", str(request.base_url)).rstrip("/")
    return page("Documentation", f"""
    <nav class="bg-white shadow p-4 flex justify-between">
      <span class="font-bold">API Docs</span>
      <a href="/dashboard" class="text-blue-600">Dashboard</a>
    </nav>
    <div class="max-w-3xl mx-auto mt-8 bg-white p-8 rounded-xl shadow space-y-6">
      <div>
        <h1 class="text-2xl font-bold">Your Gateway Documentation</h1>
        <p class="text-gray-600 mt-2">Base URL: <code class="bg-gray-100 px-2 py-1 rounded">{base}</code></p>
        <p class="text-gray-600">API Key: <code class="bg-gray-100 px-2 py-1 rounded break-all">{user.get('api_key')}</code></p>
      </div>
      <div>
        <h2 class="font-bold text-lg mb-2">Create Order</h2>
        <pre class="bg-gray-900 text-green-400 p-4 rounded text-sm overflow-x-auto">POST {base}/v1/create
Header: X-API-Key: {user.get('api_key')}
Body: {{"amount": 100}}</pre>
      </div>
      <div>
        <h2 class="font-bold text-lg mb-2">Check Status</h2>
        <pre class="bg-gray-900 text-green-400 p-4 rounded text-sm overflow-x-auto">GET {base}/v1/check?order_id=ord_xxx&api_key={user.get('api_key')}</pre>
      </div>
      <div>
        <h2 class="font-bold text-lg mb-2">Python Example</h2>
        <pre class="bg-gray-900 text-green-400 p-4 rounded text-sm overflow-x-auto">import requests
r = requests.post("{base}/v1/create", headers={{"X-API-Key": "{user.get('api_key')}"}}, json={{"amount": 50}})
print(r.json())</pre>
      </div>
    </div>""")

# ==================== ADMIN ====================
@app.get("/admin", response_class=HTMLResponse)
async def admin_page(request: Request):
    if request.cookies.get("admin_token") != "ok":
        return page("Admin Login", """
        <div class="min-h-screen flex items-center justify-center">
          <form method="POST" action="/admin/login" class="bg-white p-8 rounded-xl shadow max-w-md w-full">
            <h1 class="text-2xl font-bold mb-6">Admin Login</h1>
            <input name="username" placeholder="Username" class="w-full border p-3 rounded mb-4">
            <input name="password" type="password" placeholder="Password" class="w-full border p-3 rounded mb-4">
            <button class="w-full bg-black text-white py-3 rounded">Login</button>
          </form>
        </div>""")
    users = fb_get("users") or {}
    base = get_setting("base_url", "")
    rows = "<tr><td class='p-2 border'>niyar</td><td class='p-2 border text-xs'>" + DEFAULT_USER["api_key"][:18] + "...</td><td class='p-2 border'>DEFAULT</td></tr>"
    for uid, u in users.items():
        rows += f"<tr><td class='p-2 border'>{u.get('username') or u.get('email','-')}</td><td class='p-2 border text-xs'>{str(u.get('api_key',''))[:18]}...</td><td class='p-2 border'>{u.get('upi_id') or '-'}</td></tr>"
    return page("Admin", f"""
    <div class="max-w-4xl mx-auto mt-10 bg-white p-8 rounded-xl shadow">
      <h1 class="text-2xl font-bold mb-6">Admin Panel</h1>
      <form method="POST" action="/admin/set-url" class="mb-8 flex gap-3">
        <input name="base_url" value="{base}" placeholder="https://your-website.vercel.app" class="flex-1 border p-3 rounded">
        <button class="bg-blue-600 text-white px-6 rounded">Save Base URL</button>
      </form>
      <h2 class="font-bold mb-3">Users ({len(users) + 1})</h2>
      <table class="w-full text-sm border"><tr class="bg-gray-100"><th class="p-2 border">Username</th><th class="p-2 border">API Key</th><th class="p-2 border">UPI</th></tr>{rows}</table>
    </div>""")

@app.post("/admin/login")
async def admin_login(username: str = Form(...), password: str = Form(...)):
    if username == ADMIN_USER and password == ADMIN_PASS:
        resp = RedirectResponse("/admin", 303)
        resp.set_cookie("admin_token", "ok", httponly=True, secure=True, samesite="lax", path="/")
        return resp
    return RedirectResponse("/admin?error=1", 303)

@app.post("/admin/set-url")
async def admin_set_url(base_url: str = Form(...)):
    set_setting("base_url", base_url.strip().rstrip("/"))
    return RedirectResponse("/admin?msg=saved", 303)

# Vercel
handler = Mangum(app)

if __name__ == "__main__":
    import uvicorn
    uvicorn.run("app:app", host="0.0.0.0", port=8000, reload=True)