import os, json, time, hmac, hashlib, secrets, base64
from datetime import datetime, timezone, timedelta
from http.server import BaseHTTPRequestHandler
from urllib.parse import urlparse, parse_qs
from firebase_admin import auth, firestore
from api import get_db

DEFAULT = {"user": "jubaraj", "salt": "famnify-admin-v1", "hash": "8909aaca2f67c92edc56b8395e59f162f49e82515225eb6b96943900ccc4066c"}


def pw_hash(pw, salt):
    return hashlib.pbkdf2_hmac("sha256", pw.encode(), salt.encode(), 300000).hex()


def sign(data, cred):
    secret = (os.environ.get("ADMIN_SECRET") or os.environ.get("FIREBASE_SERVICE_ACCOUNT")
              or os.environ.get("FIREBASE_PRIVATE_KEY") or "")
    if not secret:
        raise RuntimeError("server secret missing")
    return hmac.new(secret.encode(), (data + cred["hash"]).encode(), hashlib.sha256).hexdigest()


def lift(conf, uid):
    auth.update_user(uid, disabled=False)
    conf.document("blocked").set({"uids": firestore.ArrayRemove([uid])}, merge=True)
    conf.document("blocked").set({"until": {uid: 0}}, merge=True)


def run(action, body, token, ip):
    db = get_db()
    conf = db.collection("config")
    cred = conf.document("admin").get().to_dict() or DEFAULT
    if action == "public":
        site = conf.document("site").get().to_dict() or {}
        return {"base_url": site.get("base_url", ""), "broadcast": site.get("broadcast")}, 200
    if action == "unlock":
        bans = conf.document("blocked").get().to_dict() or {}
        try:
            u = auth.get_user_by_email(str(body.get("email", "")))
        except Exception:
            return {"ok": False}, 200
        until = bans.get("until", {}).get(u.uid, 0)
        if u.uid in bans.get("uids", []) and until and until <= time.time():
            lift(conf, u.uid)
            return {"ok": True}, 200
        return {"ok": False, "until": until}, 200
    if action == "login":
        hour = int(time.time() // 900)
        keys = [(f"lock_{hashlib.sha256(ip.encode()).hexdigest()[:20]}_{hour}", 5), (f"lock_all_{hour}", 30)]
        for key, limit in keys:
            ref = conf.document(key)
            ref.set({"n": firestore.Increment(1)}, merge=True)
            if ref.get().to_dict()["n"] > limit:
                return {"error": "Too many attempts. Try again in 15 minutes."}, 429
        user = str(body.get("username", "")).strip().lower()
        good = hmac.compare_digest(pw_hash(str(body.get("password", "")), cred["salt"]), cred["hash"])
        if not (good and user == cred["user"]):
            return {"error": "Wrong password"}, 401
        exp = str(int(time.time()) + 3600)
        return {"token": exp + "." + sign(exp, cred)}, 200

    exp, _, mac = token.partition(".")
    if not (exp.isdigit() and int(exp) > time.time() and hmac.compare_digest(mac, sign(exp, cred))):
        return {"error": "Login again"}, 401
    site_ref = conf.document("site")
    site = site_ref.get().to_dict() or {}
    bans = conf.document("blocked").get().to_dict() or {}
    ends = bans.get("until", {})
    blocked = []
    for uid in bans.get("uids", []):
        if ends.get(uid) and ends[uid] <= time.time():
            lift(conf, uid)
        else:
            blocked.append(uid)

    if action == "data":
        gates = {d.to_dict().get("uid"): d.to_dict() for d in db.collection("gateways").stream()}
        ist = timezone(timedelta(hours=5, minutes=30))
        today = int(datetime.now(ist).replace(hour=0, minute=0, second=0, microsecond=0).timestamp() * 1000)
        users = []
        for u in auth.list_users().iterate_all():
            m = u.user_metadata
            seen = max(m.last_sign_in_timestamp or 0, m.last_refresh_timestamp or 0)
            g = gates.get(u.uid) or {}
            users.append({"uid": u.uid, "email": u.email, "joined": m.creation_timestamp, "seen": seen,
                          "today": seen >= today, "gateway": bool(g.get("active")), "upi": g.get("fampay_upi", ""),
                          "blocked": u.uid in blocked, "until": ends.get(u.uid, 0)})
        return {"users": users, "base_url": site.get("base_url", ""), "history": site.get("url_history", []),
                "username": cred["user"]}, 200
    if action in ("block", "unblock"):
        u = auth.get_user_by_email(str(body.get("email", "")))
        if action == "unblock":
            lift(conf, u.uid)
        else:
            secs = max(0, int(body.get("seconds") or 0))
            auth.update_user(u.uid, disabled=True)
            auth.revoke_refresh_tokens(u.uid)
            conf.document("blocked").set({"uids": firestore.ArrayUnion([u.uid])}, merge=True)
            conf.document("blocked").set({"until": {u.uid: int(time.time()) + secs if secs else 0}}, merge=True)
        return {"ok": True}, 200
    if action in ("delete", "gateway_off"):
        u = auth.get_user_by_email(str(body.get("email", "")))
        for g in db.collection("gateways").where("uid", "==", u.uid).stream():
            g.reference.delete()
        if action == "delete":
            db.collection("users").document(u.uid).delete()
            auth.delete_user(u.uid)
        return {"ok": True}, 200
    if action == "broadcast":
        text = str(body.get("text", "")).strip()[:300]
        secs = max(3, min(86400, int(body.get("seconds") or 10)))
        msg = {"id": secrets.token_hex(6), "text": text, "seconds": secs, "sent": int(time.time())} if text else None
        site_ref.set({"broadcast": msg}, merge=True)
        return {"ok": True}, 200
    if action == "url":
        url = str(body.get("url", "")).strip().rstrip("/")
        p = urlparse(url)
        if p.scheme != "https" or not p.netloc or any(c in url for c in " \"'<>\\"):
            return {"error": "Enter a valid https:// URL"}, 400
        old = [h for h in [site.get("base_url")] + site.get("url_history", []) if h and h != url]
        site_ref.set({"base_url": url, "url_history": old[:10]}, merge=True)
        return {"ok": True}, 200
    if action == "creds":
        user = str(body.get("username", "")).strip().lower()
        pw = str(body.get("password", ""))
        if len(user) < 4 or "@" in user or len(pw) < 6:
            return {"error": "Username: 4+ characters without @. Password: 6+ characters"}, 400
        salt = secrets.token_hex(16)
        conf.document("admin").set({"user": user, "salt": salt, "hash": pw_hash(pw, salt)})
        return {"ok": True}, 200
    return {"error": "unknown action"}, 404


class handler(BaseHTTPRequestHandler):
    def _go(self, body, action):
        ip = (self.headers.get("x-real-ip") or self.headers.get("x-forwarded-for") or "?").split(",")[0]
        token = (self.headers.get("Authorization") or "").replace("Bearer ", "")
        try:
            out, code = run(action, body, token, ip)
        except Exception as e:
            print("admin error:", repr(e))
            out, code = {"error": "Server error"}, 500
        data = json.dumps(out).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def _logo(self, logo_id):
        data = ""
        if len(logo_id) == 24 and logo_id.isalnum():
            for g in get_db().collection("gateways").where("logo_id", "==", logo_id).limit(1).stream():
                data = g.to_dict().get("logo_data", "")
        head = "data:image/png;base64,"
        if not data.startswith(head) or len(data) > 700000:
            self.send_response(404)
            self.end_headers()
            return
        img = base64.b64decode(data[len(head):])
        self.send_response(200)
        self.send_header("Content-Type", "image/png")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Cache-Control", "public, max-age=300")
        self.end_headers()
        self.wfile.write(img)

    def do_GET(self):
        logo_id = parse_qs(urlparse(self.path).query).get("id", [""])[0]
        if logo_id:
            return self._logo(logo_id)
        self._go({}, "public")

    def do_POST(self):
        try:
            n = min(int(self.headers.get("Content-Length") or 0), 4000)
            body = json.loads(self.rfile.read(n) or b"{}")
            action = str(body.get("action", ""))
        except Exception:
            body, action = {}, ""
        self._go(body, action)
