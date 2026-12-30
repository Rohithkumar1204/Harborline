import hashlib
import hmac
import http.cookies
import json
import logging
import os
import re
import secrets
import smtplib
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qs, quote, urlencode, urlsplit
from email.message import EmailMessage
from urllib.request import Request, urlopen


ROOT = Path(__file__).resolve().parent
COOKIE_NAME = "harborline_session"
SESSION_TTL = 8 * 60 * 60
MAX_BODY_SIZE = 64 * 1024
SESSIONS = {}
LOGIN_ATTEMPTS = {}
RESET_TOKENS = {}
LOCK = threading.Lock()
LOG = logging.getLogger("harborline")


class AppError(Exception):
    def __init__(self, message, status=400):
        super().__init__(message)
        self.status = status


def load_env_file():
    env_path = ROOT / ".env"
    if not env_path.exists():
        return
    for line in env_path.read_text(encoding="utf-8").splitlines():
        value_line = line.strip()
        if not value_line or value_line.startswith("#") or "=" not in value_line:
            continue
        key, value = value_line.split("=", 1)
        key = key.strip()
        value = value.strip().strip("\"'")
        if key and key not in os.environ:
            os.environ[key] = value


def env(name, default=""):
    return os.environ.get(name, default).strip()


def meta_version():
    version = env("META_GRAPH_VERSION", "v27.0")
    if not re.fullmatch(r"v\d{1,2}\.\d", version):
        raise AppError("META_GRAPH_VERSION must look like v27.0.", 500)
    return version


def meta_configured():
    return bool(env("META_APP_ID") and env("META_APP_SECRET"))


def whatsapp_configured():
    return all((
        env("WHATSAPP_ACCESS_TOKEN"),
        env("WHATSAPP_PHONE_NUMBER_ID"),
        env("WHATSAPP_TEMPLATE_NAME"),
        env("WHATSAPP_TEMPLATE_LANGUAGE"),
    ))


def read_provider_response(request):
    try:
        with urlopen(request, timeout=25) as response:
            raw = response.read(2_000_000)
            headers = response.headers
    except HTTPError as error:
        raw = error.read(64_000)
        try:
            payload = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            payload = {}
        detail = provider_error(payload) or f"HTTP {error.code}"
        raise AppError(f"Provider request failed: {detail}", 502) from None
    except (URLError, TimeoutError) as error:
        raise AppError(f"Could not reach the social provider: {error}", 502) from None

    if not raw:
        return {}, headers
    try:
        return json.loads(raw.decode("utf-8")), headers
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise AppError("The social provider returned an invalid response.", 502) from None


def provider_error(payload):
    if not isinstance(payload, dict):
        return ""
    error = payload.get("error")
    if isinstance(error, dict):
        return str(error.get("message") or error.get("error_description") or "")
    return str(payload.get("error_description") or payload.get("message") or "")


def request_json(url, method="GET", form=None, body=None, headers=None):
    request_headers = {"Accept": "application/json"}
    request_headers.update(headers or {})
    data = None
    if form is not None:
        data = urlencode(form).encode("utf-8")
        request_headers.setdefault("Content-Type", "application/x-www-form-urlencoded")
    elif body is not None:
        data = json.dumps(body).encode("utf-8")
        request_headers.setdefault("Content-Type", "application/json")
    request = Request(url, data=data, headers=request_headers, method=method)
    return read_provider_response(request)


def meta_request(path, access_token, method="GET", params=None, body=None):
    app_secret = env("META_APP_SECRET")
    query = dict(params or {})
    form = None
    if method == "GET":
        query["access_token"] = access_token
        if app_secret:
            query["appsecret_proof"] = hmac.new(
                app_secret.encode("utf-8"),
                access_token.encode("utf-8"),
                hashlib.sha256,
            ).hexdigest()
        url = f"https://graph.facebook.com/{meta_version()}/{path}?{urlencode(query)}"
    else:
        form = dict(body or {})
        form["access_token"] = access_token
        if app_secret:
            form["appsecret_proof"] = hmac.new(
                app_secret.encode("utf-8"),
                access_token.encode("utf-8"),
                hashlib.sha256,
            ).hexdigest()
        url = f"https://graph.facebook.com/{meta_version()}/{path}"
    return request_json(url, method=method, form=form)


def session_cookie(sid, secure, clear=False):
    cookie = http.cookies.SimpleCookie()
    cookie[COOKIE_NAME] = sid
    cookie[COOKIE_NAME]["path"] = "/"
    cookie[COOKIE_NAME]["httponly"] = True
    cookie[COOKIE_NAME]["samesite"] = "Lax"
    cookie[COOKIE_NAME]["max-age"] = "0" if clear else str(SESSION_TTL)
    if secure:
        cookie[COOKIE_NAME]["secure"] = True
    return cookie[COOKIE_NAME].OutputString()


class HarborlineHandler(BaseHTTPRequestHandler):
    server_version = "HarborlinePreview/1.0"

    def log_message(self, fmt, *args):
        LOG.info("%s %s", self.client_address[0], self.command)

    def request_is_secure(self):
        return self.headers.get("X-Forwarded-Proto", "").split(",")[0].strip().lower() == "https"

    def request_origin(self):
        forwarded = self.headers.get("X-Forwarded-Proto", "").split(",")[0].strip().lower()
        scheme = forwarded or "http"
        return f"{scheme}://{self.headers.get('Host', '')}"

    def check_same_origin(self):
        origin = self.headers.get("Origin")
        if not origin or origin.rstrip("/") not in (self.request_origin().rstrip("/"), env("PUBLIC_BASE_URL").rstrip("/")):
            raise AppError("Request origin was not accepted.", 403)

    def get_session(self):
        sid = None
        cookies = http.cookies.SimpleCookie()
        try:
            cookies.load(self.headers.get("Cookie", ""))
            if COOKIE_NAME in cookies:
                sid = cookies[COOKIE_NAME].value
        except http.cookies.CookieError:
            sid = None

        now = time.time()
        with LOCK:
            expired = [key for key, value in SESSIONS.items() if now - value["last_seen"] > SESSION_TTL]
            for key in expired:
                del SESSIONS[key]
            session_record = SESSIONS.get(sid) if sid else None
            if session_record:
                session_record["last_seen"] = now
                return sid, session_record["data"], False
            sid = secrets.token_urlsafe(32)
            SESSIONS[sid] = {"data": {}, "last_seen": now}
            return sid, SESSIONS[sid]["data"], True

    def rotate_session(self, old_sid):
        now = time.time()
        new_sid = secrets.token_urlsafe(32)
        with LOCK:
            if old_sid:
                SESSIONS.pop(old_sid, None)
            SESSIONS[new_sid] = {"data": {"authenticated": True}, "last_seen": now}
        return new_sid, SESSIONS[new_sid]["data"]

    def require_auth(self, session):
        if not session.get("authenticated"):
            raise AppError("Sign in to Harborline before using social integrations.", 401)

    def send_json(self, status, payload, sid=None):
        encoded = json.dumps(payload, ensure_ascii=True).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(encoded)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        if sid is not None:
            self.send_header("Set-Cookie", session_cookie(sid, self.request_is_secure(), clear=sid == ""))
        self.end_headers()
        self.wfile.write(encoded)

    def send_redirect(self, location, sid=None):
        self.send_response(302)
        self.send_header("Location", location)
        self.send_header("Cache-Control", "no-store")
        if sid:
            self.send_header("Set-Cookie", session_cookie(sid, self.request_is_secure()))
        self.send_header("Content-Length", "0")
        self.end_headers()

    def send_reset_page(self, token, status=None, message=None):
        with LOCK:
            record = RESET_TOKENS.get(token)
            valid = bool(record and record["expires"] > time.time())
        if not valid:
            status = 400
            message = "This reset link is invalid or has expired."
        page = f"""<!doctype html>
<html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Harborline Password Reset</title><style>
body{{font-family:Arial,sans-serif;background:#eef3f7;display:grid;place-items:center;min-height:100vh;margin:0}}
main{{width:min(420px,calc(100% - 32px));background:white;padding:28px;border-radius:14px;box-shadow:0 12px 40px #1c2a3a20}}
label{{display:block;margin:12px 0 6px}}input{{box-sizing:border-box;width:100%;padding:12px;border:1px solid #ccd5df;border-radius:8px}}
button{{width:100%;margin-top:16px;padding:12px;border:0;border-radius:8px;background:#1b8a91;color:white;font-weight:bold}}
p{{min-height:20px;color:#a36536}}
</style></head><body><main>
<h1>Reset Harborline password</h1>
<form id="reset-form">
<label for="password">New password</label><input id="password" type="password" minlength="16" required>
<label for="confirm">Confirm password</label><input id="confirm" type="password" minlength="16" required>
<button type="submit">Update password</button></form><p id="message">{message or ""}</p>
</main><script>
const token={json.dumps(token)};
const form=document.querySelector("#reset-form");
const message=document.querySelector("#message");
form.addEventListener("submit",async event=>{{event.preventDefault();const password=document.querySelector("#password").value;const confirm=document.querySelector("#confirm").value;if(password!==confirm){{message.textContent="The passwords do not match.";return}}if(password.length<16){{message.textContent="Use at least 16 characters.";return}}const response=await fetch("/api/auth/reset/confirm",{{method:"POST",headers:{{"Content-Type":"application/json"}},body:JSON.stringify({{token,password}})}});let result={{}};try{{result=await response.json()}}catch{{}}message.textContent=response.ok?"Password updated. You can now sign in.":(result.error||"Password reset failed.");if(response.ok)form.remove();}});
</script></body></html>"""
        encoded = page.encode("utf-8")
        self.send_response(status or 200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(encoded)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(encoded)

    def api_error(self, error):
        self.send_json(error.status, {"error": str(error)})

    def read_json_body(self):
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            raise AppError("Invalid request length.", 400) from None
        if length < 1 or length > MAX_BODY_SIZE:
            raise AppError("Request body is empty or too large.", 413)
        if "application/json" not in self.headers.get("Content-Type", "").lower():
            raise AppError("Content-Type must be application/json.", 415)
        try:
            payload = json.loads(self.rfile.read(length).decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise AppError("Request body must contain valid JSON.", 400) from None
        if not isinstance(payload, dict):
            raise AppError("Request body must be a JSON object.", 400)
        return payload

    def run_guarded(self, action):
        try:
            action()
        except AppError as error:
            self.api_error(error)
        except (BrokenPipeError, ConnectionResetError):
            return
        except Exception:
            LOG.exception("Unhandled Harborline request failure")
            self.api_error(AppError("Unexpected backend error. Check the server log.", 500))

    def do_GET(self):
        self.run_guarded(self.handle_get)

    def handle_get(self):
        parsed = urlsplit(self.path)
        if parsed.path == "/healthz":
            self.send_json(200, {"ok": True})
            return
        if parsed.path == "/auth/reset":
            token = parse_qs(parsed.query).get("token", [""])[0]
            self.send_reset_page(token)
            return
        if parsed.path == "/api/auth/status":
            sid, session, is_new = self.get_session()
            self.send_json(200, {"authenticated": bool(session.get("authenticated"))}, sid=sid if is_new else None)
            return
        if parsed.path == "/api/social/providers":
            sid, session, is_new = self.get_session()
            self.require_auth(session)
            self.send_json(200, {"providers": self.provider_status(session)}, sid=sid if is_new else None)
            return
        if parsed.path == "/api/social/connect":
            self.start_oauth(parse_qs(parsed.query),)
            return
        if parsed.path.startswith("/oauth/callback/"):
            provider = parsed.path.rsplit("/", 1)[-1]
            self.finish_oauth(provider, parse_qs(parsed.query))
            return
        if parsed.path in ("/", "/index.html"):
            page = (ROOT / "index.html").read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(page)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(page)
            return
        self.send_json(404, {"error": "Not found."})

    def do_POST(self):
        self.run_guarded(self.handle_post)

    def handle_post(self):
        self.check_same_origin()
        parsed = urlsplit(self.path)
        payload = self.read_json_body()
        sid, session, is_new = self.get_session()

        if parsed.path == "/api/auth/reset/request":
            email = str(payload.get("email", "")).strip().lower()
            admin_email = env("HARBORLINE_ADMIN_EMAIL").lower()
            if not admin_email or not secrets.compare_digest(email, admin_email):
                self.send_json(200, {"ok": True})
                return
            smtp_host = env("SMTP_HOST")
            smtp_port = env("SMTP_PORT", "587")
            smtp_user = env("SMTP_USER")
            smtp_password = env("SMTP_PASSWORD")
            if not smtp_host or not smtp_user or not smtp_password:
                raise AppError("Email reset is not configured. Set SMTP_HOST, SMTP_USER, and SMTP_PASSWORD in .env.", 503)
            token = secrets.token_urlsafe(32)
            with LOCK:
                RESET_TOKENS[token] = {"email": admin_email, "expires": time.time() + 30 * 60}
            base_url = self.public_base_url()
            reset_url = f"{base_url}/auth/reset?token={quote(token)}"
            message = EmailMessage()
            message["Subject"] = "Reset your Harborline password"
            message["From"] = smtp_user
            message["To"] = admin_email
            message.set_content(f"Use this link within 30 minutes to reset your Harborline password:\n\n{reset_url}\n")
            try:
                with smtplib.SMTP(smtp_host, int(smtp_port), timeout=20) as smtp:
                    smtp.starttls()
                    smtp.login(smtp_user, smtp_password)
                    smtp.send_message(message)
            except (smtplib.SMTPException, OSError, ValueError) as error:
                LOG.error("Harborline reset email failed: %s", error)
                raise AppError("Could not send the reset email. Check the SMTP configuration.", 502)
            self.send_json(200, {"ok": True})
            return

        if parsed.path == "/api/auth/reset/confirm":
            token = str(payload.get("token", ""))
            password = str(payload.get("password", ""))
            with LOCK:
                record = RESET_TOKENS.pop(token, None)
            if not record or record["expires"] <= time.time():
                raise AppError("This reset link is invalid or has expired.", 400)
            if len(password) < 16:
                raise AppError("Use at least 16 characters for the new password.", 400)
            os.environ["HARBORLINE_ADMIN_PASSWORD"] = password
            env_path = ROOT / ".env"
            lines = env_path.read_text(encoding="utf-8").splitlines() if env_path.exists() else []
            updated = False
            for index, line in enumerate(lines):
                if line.strip().startswith("HARBORLINE_ADMIN_PASSWORD="):
                    lines[index] = f"HARBORLINE_ADMIN_PASSWORD={password}"
                    updated = True
            if not updated:
                lines.append(f"HARBORLINE_ADMIN_PASSWORD={password}")
            env_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
            os.chmod(env_path, 0o600)
            self.send_json(200, {"ok": True})
            return

        if parsed.path == "/api/auth/login":
            email = str(payload.get("email", "")).strip().lower()
            password = str(payload.get("password", ""))
            admin_email = env("HARBORLINE_ADMIN_EMAIL").lower()
            admin_password = env("HARBORLINE_ADMIN_PASSWORD")
            if not admin_email or len(admin_password) < 16:
                raise AppError("Set HARBORLINE_ADMIN_EMAIL and a 16-character HARBORLINE_ADMIN_PASSWORD in .env.", 503)
            address = self.client_address[0]
            now = time.time()
            with LOCK:
                attempts = [attempt for attempt in LOGIN_ATTEMPTS.get(address, []) if now - attempt < 900]
                LOGIN_ATTEMPTS[address] = attempts
                if len(attempts) >= 5:
                    raise AppError("Too many sign-in attempts. Wait 15 minutes and try again.", 429)
            if not secrets.compare_digest(email, admin_email) or not secrets.compare_digest(password, admin_password):
                with LOCK:
                    LOGIN_ATTEMPTS.setdefault(address, []).append(now)
                raise AppError("Email or password is incorrect.", 401)
            with LOCK:
                LOGIN_ATTEMPTS.pop(address, None)
            sid, session = self.rotate_session(sid)
            session["authenticated"] = True
            session["email"] = admin_email
            self.send_json(200, {"ok": True}, sid=sid)
            return

        self.require_auth(session)
        if parsed.path == "/api/auth/logout":
            with LOCK:
                SESSIONS.pop(sid, None)
            self.send_json(200, {"ok": True}, sid="")
            return
        if parsed.path == "/api/social/publish":
            result = self.publish(payload, session)
            self.send_json(200, result, sid=sid if is_new else None)
            return
        self.send_json(404, {"error": "Not found."})

    def provider_status(self, session):
        linkedin = session.get("linkedin")
        meta = session.get("meta")
        pages = meta.get("pages", []) if meta else []
        facebook_pages = [{"id": page["id"], "name": page["name"]} for page in pages]
        instagram_pages = [
            {"id": page["id"], "name": page["name"], "instagramId": page["instagram_id"]}
            for page in pages if page.get("instagram_id")
        ]
        return {
            "linkedin": {
                "configured": bool(env("LINKEDIN_CLIENT_ID") and env("LINKEDIN_CLIENT_SECRET")),
                "connected": bool(linkedin),
                "account": linkedin.get("name", "") if linkedin else "",
            },
            "facebook": {
                "configured": meta_configured(),
                "connected": bool(meta and facebook_pages),
                "accounts": facebook_pages,
            },
            "instagram": {
                "configured": meta_configured(),
                "connected": bool(meta and instagram_pages),
                "accounts": instagram_pages,
            },
            "whatsapp": {
                "configured": whatsapp_configured(),
                "connected": whatsapp_configured(),
            },
        }

    def public_base_url(self):
        configured = env("PUBLIC_BASE_URL").rstrip("/")
        if configured:
            return configured
        return self.request_origin()

    def start_oauth(self, query):
        sid, session, is_new = self.get_session()
        try:
            self.require_auth(session)
            provider = query.get("provider", [""])[0]
            state = secrets.token_urlsafe(32)
            if provider == "linkedin":
                client_id = env("LINKEDIN_CLIENT_ID")
                if not client_id or not env("LINKEDIN_CLIENT_SECRET"):
                    raise AppError("LinkedIn app credentials are not configured on the server.", 503)
                redirect_uri = f"{self.public_base_url()}/oauth/callback/linkedin"
                location = "https://www.linkedin.com/oauth/v2/authorization?" + urlencode({
                    "response_type": "code",
                    "client_id": client_id,
                    "redirect_uri": redirect_uri,
                    "state": state,
                    "scope": "openid profile w_member_social",
                })
            elif provider in ("facebook", "instagram"):
                if not meta_configured():
                    raise AppError("Meta app credentials are not configured on the server.", 503)
                redirect_uri = f"{self.public_base_url()}/oauth/callback/{provider}"
                location = f"https://www.facebook.com/{meta_version()}/dialog/oauth?" + urlencode({
                    "client_id": env("META_APP_ID"),
                    "redirect_uri": redirect_uri,
                    "response_type": "code",
                    "state": state,
                    "scope": "pages_show_list,pages_read_engagement,pages_manage_posts,instagram_basic,instagram_content_publish",
                })
            else:
                raise AppError("Choose LinkedIn, Facebook, or Instagram to connect with OAuth.", 400)
            session["oauth_state"] = {"value": state, "provider": provider, "created": time.time()}
            self.send_redirect(location, sid=sid if is_new else None)
        except AppError as error:
            self.api_error(error)

    def finish_oauth(self, provider, query):
        sid, session, is_new = self.get_session()
        self.require_auth(session)
        error = query.get("error_description", query.get("error", [""]))[0]
        if error:
            raise AppError(f"Social account authorization failed: {error[:240]}", 400)
        state_data = session.pop("oauth_state", None)
        state = query.get("state", [""])[0]
        if (
            not state_data
            or state_data["provider"] != provider
            or time.time() - state_data["created"] > 600
            or not secrets.compare_digest(state_data["value"], state)
        ):
            raise AppError("OAuth state is missing, expired, or invalid. Start the connection again.", 400)
        code = query.get("code", [""])[0]
        if not code:
            raise AppError("The social provider did not return an authorization code.", 400)
        redirect_uri = f"{self.public_base_url()}/oauth/callback/{provider}"
        if provider == "linkedin":
            token, _ = request_json(
                "https://www.linkedin.com/oauth/v2/accessToken",
                method="POST",
                form={
                    "grant_type": "authorization_code",
                    "code": code,
                    "redirect_uri": redirect_uri,
                    "client_id": env("LINKEDIN_CLIENT_ID"),
                    "client_secret": env("LINKEDIN_CLIENT_SECRET"),
                },
            )
            access_token = str(token.get("access_token", ""))
            if not access_token:
                raise AppError("LinkedIn did not return an access token.", 502)
            profile, _ = request_json(
                "https://api.linkedin.com/v2/userinfo",
                headers={"Authorization": f"Bearer {access_token}"},
            )
            subject = str(profile.get("sub", "")).strip()
            if not subject:
                raise AppError("LinkedIn did not return a member profile ID.", 502)
            session["linkedin"] = {
                "access_token": access_token,
                "author": f"urn:li:person:{subject}",
                "name": str(profile.get("name") or profile.get("given_name") or "LinkedIn member"),
            }
        elif provider in ("facebook", "instagram"):
            self.finish_meta_oauth(provider, code, redirect_uri, session)
        else:
            raise AppError("Unknown OAuth provider.", 400)
        self.send_redirect("/?social=connected", sid=sid if is_new else None)

    def finish_meta_oauth(self, provider, code, redirect_uri, session):
        short_token, _ = request_json(
            f"https://graph.facebook.com/{meta_version()}/oauth/access_token?" + urlencode({
                "client_id": env("META_APP_ID"),
                "client_secret": env("META_APP_SECRET"),
                "redirect_uri": redirect_uri,
                "code": code,
            })
        )
        short_access_token = str(short_token.get("access_token", ""))
        if not short_access_token:
            raise AppError("Meta did not return an access token.", 502)
        long_token, _ = request_json(
            f"https://graph.facebook.com/{meta_version()}/oauth/access_token?" + urlencode({
                "grant_type": "fb_exchange_token",
                "client_id": env("META_APP_ID"),
                "client_secret": env("META_APP_SECRET"),
                "fb_exchange_token": short_access_token,
            })
        )
        access_token = str(long_token.get("access_token", ""))
        if not access_token:
            raise AppError("Meta did not return a long-lived access token.", 502)
        accounts, _ = meta_request(
            "me/accounts",
            access_token,
            params={"fields": "id,name,access_token,instagram_business_account{id,username}"},
        )
        account_list = accounts.get("data", [])
        if not isinstance(account_list, list):
            raise AppError("Meta returned an invalid Page list.", 502)
        pages = []
        for page in account_list:
            if not isinstance(page, dict) or not page.get("id") or not page.get("access_token"):
                continue
            instagram = page.get("instagram_business_account") or {}
            pages.append({
                "id": str(page.get("id", "")),
                "name": str(page.get("name") or "Facebook Page"),
                "access_token": str(page.get("access_token", "")),
                "instagram_id": str(instagram.get("id", "")),
                "instagram_username": str(instagram.get("username", "")),
            })
        session["meta"] = {"access_token": access_token, "pages": pages, "provider": provider}

    def publish(self, payload, session):
        provider = str(payload.get("provider", "")).lower()
        copy = str(payload.get("copy", "")).strip()
        if not copy or len(copy) > 1000:
            raise AppError("Post copy must contain between 1 and 1000 characters.", 400)

        if provider == "linkedin":
            account = session.get("linkedin")
            if not account:
                raise AppError("Connect LinkedIn before publishing.", 409)
            version = env("LINKEDIN_API_VERSION", "202611")
            if not re.fullmatch(r"\d{6}", version):
                raise AppError("LINKEDIN_API_VERSION must use YYYYMM format.", 500)
            result, headers = request_json(
                "https://api.linkedin.com/rest/posts",
                method="POST",
                body={
                    "author": account["author"],
                    "commentary": copy,
                    "visibility": "PUBLIC",
                    "distribution": {
                        "feedDistribution": "MAIN_FEED",
                        "targetEntities": [],
                        "thirdPartyDistributionChannels": [],
                    },
                    "lifecycleState": "PUBLISHED",
                    "isReshareDisabledByAuthor": False,
                },
                headers={
                    "Authorization": f"Bearer {account['access_token']}",
                    "Linkedin-Version": version,
                    "X-Restli-Protocol-Version": "2.0.0",
                },
            )
            post_id = str(headers.get("x-restli-id", ""))
            if not post_id:
                raise AppError("LinkedIn did not confirm the post ID. Check the account before retrying.", 502)
            return {"ok": True, "provider": provider, "postId": post_id}

        if provider in ("facebook", "instagram"):
            meta = session.get("meta")
            if not meta:
                raise AppError("Connect a Meta account before publishing.", 409)
            page_id = str(payload.get("accountId", ""))
            page = next((item for item in meta["pages"] if item["id"] == page_id), None)
            if not page or not page.get("access_token"):
                raise AppError("Select a connected Facebook Page.", 400)
            if provider == "facebook":
                result, _ = meta_request(
                    f"{page_id}/feed",
                    page["access_token"],
                    method="POST",
                    body={"message": copy},
                )
                post_id = str(result.get("id", ""))
                if not post_id:
                    raise AppError("Facebook did not confirm the post ID. Check the Page before retrying.", 502)
                return {"ok": True, "provider": provider, "postId": post_id}

            instagram_id = page.get("instagram_id")
            if not instagram_id:
                raise AppError("The selected Page has no connected Instagram professional account.", 400)
            image_url = str(payload.get("imageUrl", "")).strip()
            parsed_image = urlsplit(image_url)
            if parsed_image.scheme != "https" or not parsed_image.hostname or parsed_image.username or parsed_image.password:
                raise AppError("Instagram publishing requires a public HTTPS image URL.", 400)
            container, _ = meta_request(
                f"{instagram_id}/media",
                page["access_token"],
                method="POST",
                body={"image_url": image_url, "caption": copy},
            )
            creation_id = str(container.get("id", ""))
            if not creation_id:
                raise AppError("Instagram did not create a media container.", 502)
            published, _ = meta_request(
                f"{instagram_id}/media_publish",
                page["access_token"],
                method="POST",
                body={"creation_id": creation_id},
            )
            post_id = str(published.get("id", ""))
            if not post_id:
                raise AppError("Instagram did not confirm the published post ID. Check the account before retrying.", 502)
            return {"ok": True, "provider": provider, "postId": post_id}

        if provider == "whatsapp":
            if not whatsapp_configured():
                raise AppError("WhatsApp Cloud API settings are incomplete on the server.", 503)
            if payload.get("optIn") is not True:
                raise AppError("Confirm that this recipient opted in to WhatsApp marketing messages.", 400)
            recipient = re.sub(r"[+\s()-]", "", str(payload.get("recipient", "")))
            if not re.fullmatch(r"[1-9]\d{7,14}", recipient):
                raise AppError("Enter the opted-in recipient's phone number in international format.", 400)
            body = {
                "messaging_product": "whatsapp",
                "recipient_type": "individual",
                "to": recipient,
                "type": "template",
                "template": {
                    "name": env("WHATSAPP_TEMPLATE_NAME"),
                    "language": {"code": env("WHATSAPP_TEMPLATE_LANGUAGE")},
                    "components": [{
                        "type": "body",
                        "parameters": [{"type": "text", "text": copy}],
                    }],
                },
            }
            result, _ = request_json(
                f"https://graph.facebook.com/{meta_version()}/{env('WHATSAPP_PHONE_NUMBER_ID')}/messages",
                method="POST",
                body=body,
                headers={"Authorization": f"Bearer {env('WHATSAPP_ACCESS_TOKEN')}"},
            )
            messages = result.get("messages", [])
            if not isinstance(messages, list):
                raise AppError("WhatsApp returned an invalid message response.", 502)
            message_id = str(messages[0].get("id", "")) if messages and isinstance(messages[0], dict) else ""
            if not message_id:
                raise AppError("WhatsApp did not confirm the message ID. Check the recipient before retrying.", 502)
            return {
                "ok": True,
                "provider": provider,
                "postId": message_id,
            }

        raise AppError("Choose LinkedIn, Facebook, Instagram, or WhatsApp.", 400)


def main():
    load_env_file()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    port = int(env("PORT", "8000"))
    server = ThreadingHTTPServer(("0.0.0.0", port), HarborlineHandler)
    LOG.info("Harborline backend listening on port %s", port)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        LOG.info("Shutting down Harborline backend")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
