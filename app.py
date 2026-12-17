#!/usr/bin/env python3
"""Jenkins Cloudflare Access Cookie Sync & Expiry Monitor.

A lightweight, zero-dependency Python 3.12 service (paired with official `cloudflared`)
that runs via Docker Compose on a VPS to:
1. Monitor Cloudflare Access `CF_Authorization` cookie expiry and target app reachability 24/7.
2. Send Webhook alerts before expiry (< WARN_BEFORE_HOURS) or upon expiration with a direct link
   to the renew panel.
3. Provide a Basic-Auth-protected Web UI & API to renew via:
   - Official `cloudflared access login` interactive link (open on phone or any browser;
     once you approve login, the VPS container receives the official JWT and syncs it to Jenkins),
   - Direct cookie paste, or
   - Permanent Cloudflare Zero Trust Service Token (CF-Access-Client-Id / CF-Access-Client-Secret).
"""

import base64
import datetime
import hmac
import http.cookiejar
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import shutil
import ssl
import subprocess
import tempfile
import threading
import time
from urllib import error, parse, request
from xml.sax.saxutils import escape


URL_RE = re.compile(r"https://[^\s\"'<>]+")


def env_str(name, default=""):
    return (os.environ.get(name) or default).strip()


def env_float(name, default):
    raw = env_str(name)
    return float(raw) if raw else float(default)


def env_bool(name, default=False):
    raw = env_str(name).lower()
    if not raw:
        return default
    return raw in ("1", "true", "yes", "on")


def utc_now():
    return datetime.datetime.now(datetime.timezone.utc)


def utc_iso():
    return utc_now().strftime("%Y-%m-%dT%H:%M:%SZ")


def normalize_cookie(raw_cookie):
    """Return (cookie_header_value, cf_authorization_jwt) from a JWT or Cookie string."""
    s = (raw_cookie or "").strip()
    if not s or "\r" in s or "\n" in s:
        raise ValueError("Cookie 不能为空且不能包含换行符")
    if s.lower().startswith("cookie:"):
        s = s[7:].strip()
    if "=" not in s:
        return f"CF_Authorization={s}", s
    jwt_val = ""
    for part in s.split(";"):
        part = part.strip()
        if part.startswith("CF_Authorization="):
            jwt_val = part.split("=", 1)[1].strip()
            break
    return s, jwt_val


def decode_jwt_exp(jwt_val, tz_offset_hours=7):
    """Decode JWT `exp` claim without verifying signature. Returns dict or None."""
    if not jwt_val or jwt_val.count(".") < 2:
        return None
    try:
        seg = jwt_val.split(".")[1]
        payload = json.loads(base64.urlsafe_b64decode(seg + "=" * (-len(seg) % 4)))
    except Exception:
        return None
    exp = payload.get("exp")
    if not isinstance(exp, (int, float)):
        return None
    now_ts = utc_now().timestamp()
    rem_hours = (exp - now_ts) / 3600.0
    exp_utc = datetime.datetime.fromtimestamp(exp, tz=datetime.timezone.utc)
    exp_local = exp_utc + datetime.timedelta(hours=tz_offset_hours)
    return {
        "exp": int(exp),
        "remaining_hours": round(rem_hours, 2),
        "expired": rem_hours <= 0,
        "exp_utc": exp_utc.strftime("%Y-%m-%d %H:%M UTC"),
        "exp_local": exp_local.strftime(f"%Y-%m-%d %H:%M (UTC+{int(tz_offset_hours)})"),
        "email": payload.get("email", ""),
    }


def extract_login_url(line):
    """Extract the Cloudflare Access login URL printed by `cloudflared access login`."""
    for match in URL_RE.findall(line or ""):
        if "/cdn-cgi/access/" in match or "cloudflareaccess.com" in match or match.startswith("https://"):
            return match.rstrip(".,);")
    return None


class NoRedirect(request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


class JenkinsClient:
    """Minimal Jenkins REST client (Basic Auth + CookieJar + CSRF Crumb) for Secret Text credentials."""

    def __init__(self, base_url, username, password_or_token, verify_tls=True):
        self.base = base_url.rstrip("/")
        self.username = username
        self.password = password_or_token
        self.verify_tls = verify_tls

    def _opener(self):
        handlers = [request.HTTPCookieProcessor(http.cookiejar.CookieJar())]
        if not self.verify_tls:
            handlers.append(request.HTTPSHandler(context=ssl._create_unverified_context()))
        return request.build_opener(*handlers)

    def _auth_header(self):
        tok = base64.b64encode(f"{self.username}:{self.password}".encode("utf-8")).decode("ascii")
        return "Basic " + tok

    def _req_json(self, opener, path):
        req = request.Request(
            self.base + path,
            headers={"Authorization": self._auth_header(), "Accept": "application/json"},
        )
        with opener.open(req, timeout=20) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))

    def _post_xml(self, opener, path, xml_str):
        _, crumb_data = self._req_json(opener, "/crumbIssuer/api/json")
        headers = {
            "Authorization": self._auth_header(),
            crumb_data["crumbRequestField"]: crumb_data["crumb"],
            "Content-Type": "application/xml; charset=utf-8",
        }
        req = request.Request(self.base + path, data=xml_str.encode("utf-8"), headers=headers, method="POST")
        with opener.open(req, timeout=25) as resp:
            return resp.status, resp.read().decode("utf-8", errors="replace")

    @staticmethod
    def build_secret_text_xml(cred_id, secret_value, description):
        return (
            "<org.jenkinsci.plugins.plaincredentials.impl.StringCredentialsImpl>"
            "<scope>GLOBAL</scope>"
            f"<id>{escape(cred_id)}</id>"
            f"<description>{escape(description)}</description>"
            f"<secret>{escape(secret_value)}</secret>"
            "</org.jenkinsci.plugins.plaincredentials.impl.StringCredentialsImpl>"
        )

    def upsert_secret_text(self, cred_id, secret_value, description):
        opener = self._opener()
        xml_body = self.build_secret_text_xml(cred_id, secret_value, description)
        exists = False
        try:
            st, _ = self._req_json(opener, f"/credentials/store/system/domain/_/credential/{parse.quote(cred_id, safe='')}/api/json")
            exists = (st == 200)
        except error.HTTPError as exc:
            if exc.code != 404:
                raise
        if exists:
            self._post_xml(opener, f"/credentials/store/system/domain/_/credential/{parse.quote(cred_id, safe='')}/config.xml", xml_body)
            return "updated"
        self._post_xml(opener, "/credentials/store/system/domain/_/createCredentials", xml_body)
        return "created"


def probe_target_app(app_url, probe_path="/system_stats", cookie=None, cf_client_id=None, cf_client_secret=None, timeout=15):
    """Probe the target ComfyUI app behind Cloudflare Access without following login redirects."""
    url = app_url.rstrip("/") + probe_path
    headers = {"Accept": "application/json", "User-Agent": "Jenkins-CF-Cookie-Sync/1.0"}
    if cf_client_id and cf_client_secret:
        headers["CF-Access-Client-Id"] = cf_client_id
        headers["CF-Access-Client-Secret"] = cf_client_secret
    elif cookie:
        headers["Cookie"] = cookie
    opener = request.build_opener(NoRedirect())
    req = request.Request(url, headers=headers)
    try:
        with opener.open(req, timeout=timeout) as resp:
            raw = resp.read(256 * 1024)
            info = {}
            try:
                data = json.loads(raw.decode("utf-8", errors="ignore"))
                sys_info = data.get("system", {})
                info["comfyui_version"] = sys_info.get("comfyui_version")
                if sys_info.get("ram_free"):
                    info["ram_free_gib"] = round(sys_info["ram_free"] / 2**30, 1)
            except Exception:
                pass
            return {"ok": True, "http_status": resp.status, "detail": info}
    except error.HTTPError as exc:
        return {
            "ok": False,
            "http_status": exc.code,
            "auth_failed": exc.code in (302, 401, 403),
            "error": f"HTTP {exc.code}: {exc.reason}",
        }
    except Exception as exc:
        return {"ok": False, "http_status": 0, "auth_failed": False, "error": f"{type(exc).__name__}: {exc}"}


def send_webhook_alert(webhook_url, title, message, panel_url=""):
    if not webhook_url:
        return False
    full_text = f"{title}\n{message}" + (f"\n续期入口: {panel_url}" if panel_url else "")
    payload = json.dumps({
        "msg_type": "text",
        "content": {"text": full_text},
        "text": full_text,
        "title": title,
        "panel_url": panel_url,
    }, ensure_ascii=False).encode("utf-8")
    req = request.Request(webhook_url, data=payload, headers={"Content-Type": "application/json"}, method="POST")
    try:
        with request.urlopen(req, timeout=10) as resp:
            return 200 <= resp.status < 300
    except Exception:
        return False


class SyncService:
    """Core state machine coordinating cloudflared login, Jenkins sync, and periodic monitoring."""

    def __init__(self, config):
        self.cfg = config
        self.data_dir = Path(config["DATA_DIR"])
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.state_file = self.data_dir / "state.json"
        self.secret_file = self.data_dir / "active_secret.json"
        self.lock = threading.Lock()
        self.jenkins = JenkinsClient(
            config["JENKINS_URL"],
            config["JENKINS_USER"],
            config["JENKINS_PASSWORD"],
            verify_tls=config["JENKINS_VERIFY_TLS"],
        )
        self.state = self._load_json(self.state_file, {
            "auth_mode": "cookie",
            "last_synced_at": None,
            "last_sync_source": None,
            "jwt_info": None,
            "last_probe": None,
            "last_checked_at": None,
            "alerted_stage": None,
        })
        self.secrets = self._load_json(self.secret_file, {})
        self.login_session = {
            "state": "idle",
            "login_url": None,
            "started_at": None,
            "finished_at": None,
            "message": "",
        }
        self._login_proc = None

    @staticmethod
    def _load_json(path, default):
        if path.is_file():
            try:
                return json.loads(path.read_text(encoding="utf-8"))
            except Exception:
                pass
        return dict(default)

    def _save_state(self):
        self.state_file.write_text(json.dumps(self.state, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    def _save_secrets(self):
        self.secret_file.write_text(json.dumps(self.secrets, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        try:
            os.chmod(self.secret_file, 0o600)
        except OSError:
            pass

    def public_status(self):
        """Return safe status payload (NEVER includes raw cookies or secrets)."""
        with self.lock:
            st = dict(self.state)
            # Recompute live remaining_hours from stored exp
            if st.get("jwt_info") and st["jwt_info"].get("exp"):
                now_ts = utc_now().timestamp()
                rem_h = round((st["jwt_info"]["exp"] - now_ts) / 3600.0, 2)
                st["jwt_info"] = dict(st["jwt_info"], remaining_hours=rem_h, expired=(rem_h <= 0))
            return {
                "target_app_url": self.cfg["TARGET_APP_URL"],
                "jenkins_url": self.cfg["JENKINS_URL"],
                "cookie_credential_id": self.cfg["COOKIE_CREDENTIAL_ID"],
                "cloudflared_available": bool(shutil.which("cloudflared")),
                "warn_before_hours": self.cfg["WARN_BEFORE_HOURS"],
                "check_interval_minutes": self.cfg["CHECK_INTERVAL_MINUTES"],
                "state": st,
                "login_session": dict(self.login_session),
            }

    def sync_cookie(self, raw_cookie, source="manual"):
        cookie_hdr, jwt_val = normalize_cookie(raw_cookie)
        jwt_info = decode_jwt_exp(jwt_val, tz_offset_hours=self.cfg["TZ_OFFSET_HOURS"])
        if jwt_info and jwt_info["expired"]:
            raise ValueError(f"该 Cookie 已于 {jwt_info['exp_local']} 过期，拒绝同步")
        probe = probe_target_app(self.cfg["TARGET_APP_URL"], self.cfg["TARGET_PROBE_PATH"], cookie=cookie_hdr)
        if probe.get("auth_failed"):
            raise ValueError(f"新 Cookie 探活目标应用被拒（{probe.get('error')}），未写入 Jenkins")
        action = self.jenkins.upsert_secret_text(
            self.cfg["COOKIE_CREDENTIAL_ID"],
            cookie_hdr,
            "ComfyUI Cloudflare Access Cookie (CF_Authorization)",
        )
        with self.lock:
            self.secrets["cookie"] = cookie_hdr
            self._save_secrets()
            self.state.update({
                "auth_mode": "cookie",
                "last_synced_at": utc_iso(),
                "last_sync_source": source,
                "jwt_info": jwt_info,
                "last_probe": probe,
                "last_checked_at": utc_iso(),
                "alerted_stage": None,
            })
            self._save_state()
        return {"action": action, "jwt_info": jwt_info, "probe": probe}

    def sync_service_token(self, client_id, client_secret):
        cid, csec = (client_id or "").strip(), (client_secret or "").strip()
        if not cid or not csec or any(c in cid + csec for c in ("\r", "\n")):
            raise ValueError("CF-Access-Client-Id 和 CF-Access-Client-Secret 均不能为空")
        probe = probe_target_app(
            self.cfg["TARGET_APP_URL"], self.cfg["TARGET_PROBE_PATH"],
            cf_client_id=cid, cf_client_secret=csec,
        )
        if probe.get("auth_failed"):
            raise ValueError(f"Service Token 探活被拒（{probe.get('error')}），请确认已在 Cloudflare Access Policy 中放行该 Token")
        a1 = self.jenkins.upsert_secret_text(self.cfg["CF_CLIENT_ID_CREDENTIAL_ID"], cid, "Cloudflare Zero Trust CF-Access-Client-Id")
        a2 = self.jenkins.upsert_secret_text(self.cfg["CF_CLIENT_SECRET_CREDENTIAL_ID"], csec, "Cloudflare Zero Trust CF-Access-Client-Secret")
        with self.lock:
            self.secrets["cf_client_id"] = cid
            self.secrets["cf_client_secret"] = csec
            self._save_secrets()
            self.state.update({
                "auth_mode": "service_token",
                "last_synced_at": utc_iso(),
                "last_sync_source": "service_token",
                "jwt_info": None,
                "last_probe": probe,
                "last_checked_at": utc_iso(),
                "alerted_stage": None,
            })
            self._save_state()
        return {"client_id_action": a1, "client_secret_action": a2, "probe": probe}

    def run_health_check(self, send_alerts=True):
        with self.lock:
            mode = self.state.get("auth_mode", "cookie")
            cookie = self.secrets.get("cookie")
            cid = self.secrets.get("cf_client_id")
            csec = self.secrets.get("cf_client_secret")
            jwt_info = self.state.get("jwt_info")
            prev_alert = self.state.get("alerted_stage")

        if mode == "service_token" and cid and csec:
            probe = probe_target_app(self.cfg["TARGET_APP_URL"], self.cfg["TARGET_PROBE_PATH"], cf_client_id=cid, cf_client_secret=csec)
            stage = "expired" if probe.get("auth_failed") else None
        elif cookie:
            _, jwt_val = normalize_cookie(cookie)
            jwt_info = decode_jwt_exp(jwt_val, tz_offset_hours=self.cfg["TZ_OFFSET_HOURS"])
            probe = probe_target_app(self.cfg["TARGET_APP_URL"], self.cfg["TARGET_PROBE_PATH"], cookie=cookie)
            if (jwt_info and jwt_info["expired"]) or probe.get("auth_failed"):
                stage = "expired"
            elif jwt_info and jwt_info["remaining_hours"] < self.cfg["WARN_BEFORE_HOURS"]:
                stage = "expiring_soon"
            else:
                stage = None
        else:
            probe = {"ok": False, "error": "尚未在同步服务中配置或续期过凭据"}
            stage = "uninitialized"

        with self.lock:
            self.state["jwt_info"] = jwt_info
            self.state["last_probe"] = probe
            self.state["last_checked_at"] = utc_iso()
            if stage is None:
                self.state["alerted_stage"] = None
            elif send_alerts and stage in ("expiring_soon", "expired") and prev_alert != stage:
                title = (
                    "[CF_COOKIE_EXPIRED] ComfyUI Cloudflare Cookie 已失效"
                    if stage == "expired"
                    else "[CF_COOKIE_EXPIRING_SOON] ComfyUI Cloudflare Cookie 即将过期"
                )
                rem_txt = f"剩余 {jwt_info['remaining_hours']} 小时（过期时间 {jwt_info['exp_local']}）" if jwt_info else str(probe.get("error", ""))
                msg = f"目标应用: {self.cfg['TARGET_APP_URL']}\n状态: {rem_txt}\n请点击下方续期入口，通过官方 cloudflared 一键登录同步至 Jenkins。"
                send_webhook_alert(self.cfg["ALERT_WEBHOOK_URL"], title, msg, self.cfg["PUBLIC_PANEL_URL"])
                self.state["alerted_stage"] = stage
            self._save_state()
        return self.public_status()

    def start_cloudflared_login(self):
        """Launch official `cloudflared access login <app>` so the user can approve login in any browser."""
        if not shutil.which("cloudflared"):
            raise RuntimeError("容器内未安装 cloudflared 二进制")
        with self.lock:
            if self._login_proc and self._login_proc.poll() is None:
                return dict(self.login_session)
            self.login_session = {
                "state": "starting",
                "login_url": None,
                "started_at": utc_iso(),
                "finished_at": None,
                "message": "正在向 Cloudflare 请求官方授权登录链接...",
            }

        url_ready = threading.Event()
        app_url = self.cfg["TARGET_APP_URL"]

        def _worker():
            proc = None
            tmp_home = None
            try:
                # Pass BROWSER=true so cloudflared prints the URL cleanly without failing on missing GUI browser
                env = dict(os.environ)
                env["BROWSER"] = "/bin/true"
                # Ensure cloudflared has a writable ~/.cloudflared directory (falls back to /tmp if tmpfs is root-owned)
                cf_dir = Path(env.get("HOME") or str(Path.home())) / ".cloudflared"
                if not (cf_dir.is_dir() and os.access(cf_dir, os.W_OK | os.X_OK)):
                    tmp_home = tempfile.TemporaryDirectory(prefix="cf-login-")
                    env["HOME"] = tmp_home.name
                    (Path(tmp_home.name) / ".cloudflared").mkdir(mode=0o700, exist_ok=True)
                proc = subprocess.Popen(
                    ["cloudflared", "access", "login", app_url],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                    text=True,
                    bufsize=1,
                    env=env,
                )
                with self.lock:
                    self._login_proc = proc

                lines = []
                assert proc.stdout is not None
                for raw_line in proc.stdout:
                    line = raw_line.strip()
                    if not line:
                        continue
                    lines.append(line)
                    url = extract_login_url(line)
                    if url:
                        with self.lock:
                            if not self.login_session["login_url"]:
                                self.login_session["login_url"] = url
                                self.login_session["state"] = "waiting_for_browser"
                                self.login_session["message"] = "请点击上方官方链接完成 Cloudflare 登录授权，授权后将自动同步至 Jenkins..."
                        url_ready.set()

                rc = proc.wait(timeout=300)
                if rc != 0:
                    raise RuntimeError(f"cloudflared access login 退出码 {rc}: {' | '.join(lines[-3:])}")
                token = subprocess.check_output(
                    ["cloudflared", "access", "token", f"-app={app_url}"],
                    text=True,
                    timeout=15,
                    env=env,
                ).strip()
                res = self.sync_cookie(token, source="cloudflared")
                with self.lock:
                    self.login_session["state"] = "synced"
                    self.login_session["finished_at"] = utc_iso()
                    rem = res["jwt_info"]["remaining_hours"] if res.get("jwt_info") else "?"
                    self.login_session["message"] = f"登录成功并已同步至 Jenkins（{res['action']}，剩余有效期 {rem} 小时）！"
            except Exception as exc:
                with self.lock:
                    self.login_session["state"] = "failed"
                    self.login_session["finished_at"] = utc_iso()
                    self.login_session["message"] = str(exc)
            finally:
                if tmp_home is not None:
                    tmp_home.cleanup()
                url_ready.set()
                with self.lock:
                    if self._login_proc is proc:
                        self._login_proc = None

        threading.Thread(target=_worker, daemon=True).start()
        url_ready.wait(timeout=12.0)
        with self.lock:
            return dict(self.login_session)


INDEX_HTML = """<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Jenkins Cloudflare Access 凭据续期面板</title>
<style>
  body { font-family: -apple-system, BlinkMacSystemFont, "PingFang SC", sans-serif; background: #F4F5F7; color: #172B4D; margin: 0; padding: 20px; }
  .wrap { max-width: 720px; margin: 0 auto; }
  .card { background: #fff; border: 1px solid #DFE1E6; border-radius: 8px; padding: 20px; margin-bottom: 16px; box-shadow: 0 1px 2px rgba(9,30,66,.06); }
  h1 { font-size: 20px; margin: 0 0 6px; }
  h2 { font-size: 15px; margin: 0 0 12px; color: #253858; }
  .sub { font-size: 13px; color: #5E6C84; margin-bottom: 14px; }
  .badge { display: inline-block; padding: 3px 8px; border-radius: 4px; font-size: 12px; font-weight: 600; }
  .ok { background: #E3FCEF; color: #006644; }
  .warn { background: #FFFAE6; color: #974F0C; }
  .err { background: #FFEBE6; color: #BF2600; }
  .mono { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12.5px; word-break: break-all; }
  button { background: #0052CC; color: #fff; border: 0; border-radius: 5px; padding: 9px 16px; font-size: 13.5px; font-weight: 600; cursor: pointer; }
  button:hover { background: #0747A6; }
  button.sec { background: #EBECF0; color: #172B4D; }
  button.sec:hover { background: #DFE1E6; }
  input, textarea { width: 100%; box-sizing: border-box; padding: 9px 10px; border: 1px solid #C1C7D0; border-radius: 5px; font-size: 13px; margin-bottom: 10px; font-family: ui-monospace, monospace; }
  .kv { display: grid; grid-template-columns: 130px 1fr; gap: 6px 12px; font-size: 13px; }
  .k { color: #5E6C84; }
  .login-box { margin-top: 12px; padding: 12px; background: #DEEBFF; border-radius: 6px; display: none; }
  .login-box a { color: #0747A6; font-weight: 700; word-break: break-all; }
  .msg { margin-top: 10px; font-size: 13px; }
</style>
</head>
<body>
<div class="wrap">
  <div class="card">
    <h1>Jenkins · Cloudflare Access 凭据同步面板</h1>
    <div class="sub">每 30 分钟自动巡检 Cookie 有效期；支持通过官方 cloudflared 一键登录续期或配置永久 Service Token。</div>
    <div id="statusArea" class="kv">加载中...</div>
    <div style="margin-top:14px; display:flex; gap:8px; flex-wrap:wrap;">
      <button onclick="checkNow()" class="sec">立即探活检查</button>
    </div>
  </div>

  <div class="card">
    <h2>方式一：官方 cloudflared 远程 5 秒续期（手机 / 任意电脑可用）</h2>
    <div class="sub">点击按钮生成 Cloudflare 官方登录链接，你在浏览器完成登录授权后，VPS 将自动接收最新 Cookie 并写入 Jenkins。</div>
    <button onclick="startLogin()">发起 Cloudflare 官方登录</button>
    <div id="loginBox" class="login-box"></div>
  </div>

  <div class="card">
    <h2>方式二：直接粘贴 CF_Authorization Cookie 同步</h2>
    <textarea id="cookieInput" rows="3" placeholder="粘贴 CF_Authorization=eyJ... 或纯 JWT 字符串"></textarea>
    <button onclick="syncCookie()">校验并同步到 Jenkins</button>
    <div id="cookieMsg" class="msg"></div>
  </div>

  <div class="card">
    <h2>方式三（推荐永久免维护）：写入 Cloudflare Service Token</h2>
    <div class="sub">配置后在 Jenkins 参数将 AUTH_MODE 切换为 service_token，彻底告别 24h 过期。</div>
    <input id="cfId" placeholder="CF-Access-Client-Id (xxx.access)">
    <input id="cfSec" type="password" placeholder="CF-Access-Client-Secret">
    <button onclick="syncServiceToken()">校验并写入 Jenkins Service Token</button>
    <div id="stMsg" class="msg"></div>
  </div>
</div>
<script>
let pollTimer = null;

async function api(path, method='GET', body=null) {
  const opts = { method, headers: {} };
  if (body !== null) {
    opts.headers['Content-Type'] = 'application/json';
    opts.body = JSON.stringify(body);
  }
  const r = await fetch(path, opts);
  const j = await r.json().catch(() => ({ error: 'HTTP ' + r.status }));
  if (!r.ok) throw new Error(j.error || ('HTTP ' + r.status));
  return j;
}

function renderStatus(d) {
  const st = d.state || {};
  const jwt = st.jwt_info;
  const probe = st.last_probe || {};
  let badge = '<span class="badge warn">未初始化</span>';
  if (probe.ok) {
    if (jwt && jwt.remaining_hours < d.warn_before_hours) {
      badge = `<span class="badge warn">即将过期 (${jwt.remaining_hours}h)</span>`;
    } else {
      badge = '<span class="badge ok">健康可用</span>';
    }
  } else if (probe.error) {
    badge = `<span class="badge err">${probe.error}</span>`;
  }
  const expLine = jwt ? `剩余 ${jwt.remaining_hours} 小时 · 过期时间 ${jwt.exp_local}` : (st.auth_mode === 'service_token' ? 'Service Token（长期有效）' : '—');
  const probeDetail = probe.detail && probe.detail.comfyui_version ? `ComfyUI ${probe.detail.comfyui_version} · RAM空闲 ${probe.detail.ram_free_gib || '?'} GiB` : (probe.error || '—');
  document.getElementById('statusArea').innerHTML = `
    <div class="k">当前状态</div><div>${badge}</div>
    <div class="k">目标 ComfyUI</div><div class="mono">${d.target_app_url}</div>
    <div class="k">Jenkins 凭据</div><div class="mono">${d.cookie_credential_id} (${st.auth_mode || 'cookie'})</div>
    <div class="k">有效期</div><div>${expLine}</div>
    <div class="k">探活结果</div><div>${probeDetail}</div>
    <div class="k">最近同步</div><div class="mono">${st.last_synced_at || '—'} (${st.last_sync_source || '—'})</div>
    <div class="k">最近巡检</div><div class="mono">${st.last_checked_at || '—'}</div>
  `;
  const ls = d.login_session || {};
  if (ls.state && ls.state !== 'idle') renderLogin(ls);
}

function renderLogin(ls) {
  const box = document.getElementById('loginBox');
  box.style.display = 'block';
  let html = `<div><strong>状态：</strong>${ls.state} — ${ls.message || ''}</div>`;
  if (ls.login_url && (ls.state === 'waiting_for_browser' || ls.state === 'starting')) {
    html += `<div style="margin-top:8px;"><a href="${ls.login_url}" target="_blank" rel="noopener">👉 点此打开 Cloudflare 官方登录授权页</a></div>`;
  }
  box.innerHTML = html;
  if (ls.state === 'synced' || ls.state === 'failed') {
    if (pollTimer) { clearInterval(pollTimer); pollTimer = null; }
    if (ls.state === 'synced') loadStatus();
  }
}

async function loadStatus() {
  try { renderStatus(await api('/api/status')); } catch (e) { document.getElementById('statusArea').textContent = e.message; }
}

async function checkNow() {
  try { renderStatus(await api('/api/check', 'POST', {})); } catch (e) { alert(e.message); }
}

async function startLogin() {
  try {
    const ls = await api('/api/login/start', 'POST', {});
    renderLogin(ls);
    if (!pollTimer) {
      pollTimer = setInterval(async () => {
        try { renderLogin(await api('/api/login/status')); } catch (_) {}
      }, 2000);
    }
  } catch (e) { alert(e.message); }
}

async function syncCookie() {
  const el = document.getElementById('cookieMsg');
  el.textContent = '校验并同步中...';
  try {
    const r = await api('/api/sync-cookie', 'POST', { cookie: document.getElementById('cookieInput').value });
    el.innerHTML = `<span class="badge ok">已同步 (${r.action})</span> 剩余 ${r.jwt_info ? r.jwt_info.remaining_hours + 'h' : '有效'}`;
    document.getElementById('cookieInput').value = '';
    loadStatus();
  } catch (e) { el.innerHTML = `<span class="badge err">${e.message}</span>`; }
}

async function syncServiceToken() {
  const el = document.getElementById('stMsg');
  el.textContent = '校验并写入中...';
  try {
    await api('/api/sync-service-token', 'POST', {
      client_id: document.getElementById('cfId').value,
      client_secret: document.getElementById('cfSec').value,
    });
    el.innerHTML = '<span class="badge ok">Service Token 已写入 Jenkins！请将构建参数 AUTH_MODE 切换为 service_token。</span>';
    document.getElementById('cfSec').value = '';
    loadStatus();
  } catch (e) { el.innerHTML = `<span class="badge err">${e.message}</span>`; }
}

loadStatus();
</script>
</body>
</html>
"""


def make_handler(service, ui_user, ui_pass):
    expected_auth = "Basic " + base64.b64encode(f"{ui_user}:{ui_pass}".encode("utf-8")).decode("ascii")

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            print(f"[{utc_iso()}] {self.address_string()} {fmt % args}", flush=True)

        def _send_json(self, code, obj):
            raw = json.dumps(obj, ensure_ascii=False).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(raw)

        def _check_auth(self):
            hdr = self.headers.get("Authorization", "")
            if hmac.compare_digest(hdr, expected_auth):
                return True
            self.send_response(401)
            self.send_header("WWW-Authenticate", 'Basic realm="Jenkins CF Cookie Sync"')
            self.send_header("Content-Length", "0")
            self.end_headers()
            return False

        def _read_json(self):
            length = int(self.headers.get("Content-Length") or "0")
            if length <= 0 or length > 1024 * 1024:
                return {}
            return json.loads(self.rfile.read(length).decode("utf-8"))

        def do_GET(self):
            path = parse.urlsplit(self.path).path
            if path == "/healthz":
                return self._send_json(200, {"status": "ok", "ts": utc_iso()})
            if not self._check_auth():
                return
            if path == "/":
                raw = INDEX_HTML.encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
                return
            if path == "/api/status":
                return self._send_json(200, service.public_status())
            if path == "/api/login/status":
                return self._send_json(200, service.public_status()["login_session"])
            return self._send_json(404, {"error": "not_found"})

        def do_POST(self):
            path = parse.urlsplit(self.path).path
            if not self._check_auth():
                return
            try:
                body = self._read_json()
                if path == "/api/check":
                    return self._send_json(200, service.run_health_check(send_alerts=False))
                if path == "/api/login/start":
                    return self._send_json(200, service.start_cloudflared_login())
                if path == "/api/sync-cookie":
                    return self._send_json(200, service.sync_cookie(body.get("cookie", ""), source="web_paste"))
                if path == "/api/sync-service-token":
                    return self._send_json(200, service.sync_service_token(body.get("client_id", ""), body.get("client_secret", "")))
                return self._send_json(404, {"error": "not_found"})
            except ValueError as exc:
                return self._send_json(400, {"error": str(exc)})
            except Exception as exc:
                return self._send_json(500, {"error": f"{type(exc).__name__}: {exc}"})

    return Handler


def load_config():
    cfg = {
        "LISTEN_HOST": env_str("LISTEN_HOST", "0.0.0.0"),
        "LISTEN_PORT": int(env_str("LISTEN_PORT", "8088")),
        "PANEL_USER": env_str("PANEL_USER", "admin"),
        "PANEL_PASSWORD": env_str("PANEL_PASSWORD"),
        "TARGET_APP_URL": env_str("TARGET_APP_URL"),
        "TARGET_PROBE_PATH": env_str("TARGET_PROBE_PATH", "/system_stats"),
        "JENKINS_URL": env_str("JENKINS_URL"),
        "JENKINS_USER": env_str("JENKINS_USER"),
        "JENKINS_PASSWORD": env_str("JENKINS_PASSWORD"),
        "JENKINS_VERIFY_TLS": env_bool("JENKINS_VERIFY_TLS", True),
        "COOKIE_CREDENTIAL_ID": env_str("COOKIE_CREDENTIAL_ID", "comfyui-cf-cookie"),
        "CF_CLIENT_ID_CREDENTIAL_ID": env_str("CF_CLIENT_ID_CREDENTIAL_ID", "comfyui-cf-client-id"),
        "CF_CLIENT_SECRET_CREDENTIAL_ID": env_str("CF_CLIENT_SECRET_CREDENTIAL_ID", "comfyui-cf-client-secret"),
        "WARN_BEFORE_HOURS": env_float("WARN_BEFORE_HOURS", 4.0),
        "CHECK_INTERVAL_MINUTES": env_float("CHECK_INTERVAL_MINUTES", 30.0),
        "TZ_OFFSET_HOURS": env_float("TZ_OFFSET_HOURS", 7.0),
        "ALERT_WEBHOOK_URL": env_str("ALERT_WEBHOOK_URL"),
        "PUBLIC_PANEL_URL": env_str("PUBLIC_PANEL_URL"),
        "DATA_DIR": env_str("DATA_DIR", "/data"),
    }
    missing = [k for k in ("PANEL_PASSWORD", "TARGET_APP_URL", "JENKINS_URL", "JENKINS_USER", "JENKINS_PASSWORD") if not cfg[k]]
    if missing:
        raise SystemExit(f"缺少必填环境变量: {', '.join(missing)}")
    return cfg


def main():
    cfg = load_config()
    service = SyncService(cfg)

    def _monitor_loop():
        interval = max(60.0, cfg["CHECK_INTERVAL_MINUTES"] * 60.0)
        while True:
            try:
                service.run_health_check(send_alerts=True)
            except Exception as exc:
                print(f"[{utc_iso()}] [MONITOR_ERROR] {type(exc).__name__}: {exc}", flush=True)
            time.sleep(interval)

    threading.Thread(target=_monitor_loop, daemon=True).start()
    server = ThreadingHTTPServer((cfg["LISTEN_HOST"], cfg["LISTEN_PORT"]), make_handler(service, cfg["PANEL_USER"], cfg["PANEL_PASSWORD"]))
    print(f"[{utc_iso()}] jenkins-cf-cookie-sync listening on http://{cfg['LISTEN_HOST']}:{cfg['LISTEN_PORT']}", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
