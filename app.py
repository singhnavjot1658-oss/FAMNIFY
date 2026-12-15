#!/usr/bin/env python3
# -*- coding: utf-8 -*-
import os, re, time, random, secrets, imaplib, email, json
from email.header import decode_header
from email.utils import parsedate_to_datetime
from datetime import datetime, timezone, timedelta
from urllib.parse import quote
from typing import Optional

from fastapi import FastAPI, Request, Form, Depends, HTTPException
from fastapi.responses import HTMLResponse, RedirectResponse, JSONResponse
from fastapi.security import HTTPBearer
from pydantic import BaseModel
from sqlalchemy import create_engine, Column, Integer, String, Float, Boolean, DateTime, Text
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.orm import sessionmaker, Session
from passlib.context import CryptContext
from jose import JWTError, jwt

# ==================== CONFIG ====================
SECRET_KEY = os.environ.get("SECRET_KEY", "super-secret-change-me-please-123456")
ALGORITHM = "HS256"
ADMIN_USER = os.environ.get("ADMIN_USERNAME", "admin")
ADMIN_PASS = os.environ.get("ADMIN_PASSWORD", "admin123")
DATABASE_URL = "sqlite:///./gateway.db"
EXPIRY_MINUTES = 15

# ==================== DB ====================
engine = create_engine(DATABASE_URL, connect_args={"check_same_thread": False})
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()
pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")

class User(Base):
    __tablename__ = "users"
    id = Column(Integer, primary_key=True)
    email = Column(String, unique=True, index=True)
    password_hash = Column(String)
    api_key = Column(String, unique=True, index=True)
    upi_id = Column(String, default="")
    gmail_email = Column(String, default="")
    gmail_app_password = Column(String, default="")
    merchant_name = Column(String, default="Merchant")
    is_active = Column(Boolean, default=True)
    created_at = Column(DateTime, default=datetime.utcnow)

class Order(Base):
    __tablename__ = "orders"
    id = Column(Integer, primary_key=True)
    order_id = Column(String, unique=True, index=True)
    user_id = Column(Integer)
    amount = Column(Float)
    status = Column(String, default="pending")
    utr = Column(String, nullable=True)
    reference = Column(String)
    created_ts = Column(Integer)
    expires_ts = Column(Integer)
    paid_at = Column(String, nullable=True)

class Settings(Base):
    __tablename__ = "settings"
    id = Column(Integer, primary_key=True)
    key = Column(String, unique=True)
    value = Column(Text)

Base.metadata.create_all(bind=engine)

app = FastAPI(docs_url=None, redoc_url=None)

def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()

def get_setting(db, key, default=""):
    row = db.query(Settings).filter(Settings.key == key).first()
    return row.value if row else default

def set_setting(db, key, value):
    row = db.query(Settings).filter(Settings.key == key).first()
    if row:
        row.value = value
    else:
        db.add(Settings(key=key, value=value))
    db.commit()

def verify_password(plain, hashed):
    return pwd_context.verify(plain, hashed)

def get_password_hash(password):
    return pwd_context.hash(password)

def create_access_token(data: dict):
    to_encode = data.copy()
    expire = datetime.utcnow() + timedelta(days=7)
    to_encode.update({"exp": expire})
    return jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)

def get_current_user(request: Request, db: Session):
    token = request.cookies.get("access_token")
    if not token:
        return None
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        email = payload.get("sub")
        if not email:
            return None
    except JWTError:
        return None
    return db.query(User).filter(User.email == email).first()

# ==================== PAYMENT CORE ====================
FAMPAY_HINTS = ["fampay", "famapp", "fam pay", "yesfam", "yes bank", "idfc", "upi", "received", "credited", "payment", "credit alert", "ord_", "money received", "paid to you"]

def extract_amount(text):
    if not text: return None
    for pat in [
        r"(?:Rs\.?|INR|₹)\s*([\d,]+(?:\.\d{1,2})?)",
        r"received\s*(?:Rs\.?|INR|₹)?\s*([\d,]+(?:\.\d{1,2})?)",
        r"credited\s*(?:with|by|for)?\s*(?:Rs\.?|INR|₹)?\s*([\d,]+(?:\.\d{1,2})?)",
        r"amount\s*[:\-]?\s*(?:Rs\.?|INR|₹)?\s*([\d,]+(?:\.\d{1,2})?)",
    ]:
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
    except Exception as e:
        pass
    return results

def build_upi(upi_id, amount, name, order_id, ref):
    return f"upi://pay?pa={quote(upi_id)}&pn={quote(name or 'Merchant')}&am={amount:.2f}&cu=INR&tn={quote(order_id)}&tr={quote(ref)}"

# ==================== API ====================
@app.api_route("/v1/create", methods=["GET", "POST"])
async def create_order(request: Request, db: Session = Depends(get_db)):
    api_key = request.headers.get("X-API-Key") or request.query_params.get("api_key") or ""
    if not api_key and request.headers.get("Authorization", "").lower().startswith("bearer "):
        api_key = request.headers.get("Authorization")[7:].strip()

    user = db.query(User).filter(User.api_key == api_key, User.is_active == True).first()
    if not user:
        return JSONResponse({"status": "error", "message": "Invalid API Key"}, 401)
    if not user.upi_id or not user.gmail_email or not user.gmail_app_password:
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
    upi_link = build_upi(user.upi_id, amount, user.merchant_name, order_id, ref)
    qr = f"https://quickchart.io/qr?text={quote(upi_link)}&size=300"
    base = get_setting(db, "base_url", str(request.base_url)).rstrip("/")

    order = Order(order_id=order_id, user_id=user.id, amount=amount, status="pending",
                  reference=ref, created_ts=now, expires_ts=exp)
    db.add(order)
    db.commit()

    return {
        "status": "success",
        "order_id": order_id,
        "amount": amount,
        "upi_id": user.upi_id,
        "upi_link": upi_link,
        "qr_url": qr,
        "check_status_url": f"{base}/v1/check?order_id={order_id}&api_key={api_key}",
        "expires_at": datetime.fromtimestamp(exp, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    }

@app.api_route("/v1/check", methods=["GET", "POST"])
async def check_order(request: Request, db: Session = Depends(get_db)):
    api_key = request.headers.get("X-API-Key") or request.query_params.get("api_key") or ""
    order_id = request.query_params.get("order_id") or ""
    if request.method == "POST":
        try:
            body = await request.json()
            api_key = api_key or body.get("api_key", "")
            order_id = order_id or body.get("order_id", "")
        except: pass

    user = db.query(User).filter(User.api_key == api_key, User.is_active == True).first()
    if not user:
        return JSONResponse({"status": "error", "message": "Invalid API Key"}, 401)

    order = db.query(Order).filter(Order.order_id == order_id, Order.user_id == user.id).first()
    if not order:
        return JSONResponse({"status": "error", "message": "Order not found"}, 404)

    if order.status == "pending" and int(time.time()) > order.expires_ts:
        order.status = "expired"
        db.commit()

    if order.status == "pending":
        emails = fetch_emails(user.gmail_email, user.gmail_app_password)
        target = int(round(order.amount * 100))
        for mail in emails:
            mail_paise = int(round(float(mail["amount"] or 0) * 100)) if mail.get("amount") else None
            if mail_paise != target: continue
            oid_n = re.sub(r"[^a-z0-9]", "", order.order_id.lower())
            raw_n = re.sub(r"[^a-z0-9]", "", (mail.get("raw") or "").lower())
            if oid_n and (oid_n in raw_n or re.sub(r"[^a-z0-9]", "", (mail.get("orderId") or "").lower()) == oid_n):
                matched = True
            else:
                matched = db.query(Order).filter(Order.user_id == user.id, Order.status == "pending", Order.amount == order.amount).count() == 1
            if matched:
                order.status = "paid"
                order.utr = mail.get("utr")
                order.paid_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
                db.commit()
                break

    return {"status": order.status, "order_id": order.order_id, "amount": order.amount, "utr": order.utr, "paid_at": order.paid_at}

# ==================== HTML PAGES (embedded) ====================
def page(title, body):
    return f"""<!DOCTYPE html>
<html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{title}</title><script src="https://cdn.tail