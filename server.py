import asyncio
import hashlib
import json
import logging
import os
import re
from contextlib import asynccontextmanager
from typing import Optional

from fastapi import FastAPI, Request
from playwright.async_api import async_playwright, Browser, Playwright
from pydantic import BaseModel

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger("waf-solver")

UA_STRING = (
    "Mozilla/5.0 (Linux; Android 15; SM-A055F Build/AP3A.240905.015.A2; wv) "
    "AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/151.0.7922.199 "
    "Mobile Safari/537.36;UniWebView;mtakit"
)

LOGIN_URL = "https://mtacc.mobilelegends.com/v2.1/inapp/login-new"
API_URL = "https://accountmtapi.mobilelegends.com/"

VERDICT_LIST = [
    "Error_PasswdError",
    "Error_PasswordError",
    "Error_NeedEmailCode",
    "Error_InvalidAccount",
    "Error_AccountNotFound",
    "Error_PassWordNeedReset",
]

STEALTH_JS = """
Object.defineProperty(navigator, 'webdriver', { get: () => undefined });
Object.defineProperty(navigator, 'languages', { get: () => ['en-US','en'] });
Object.defineProperty(navigator, 'plugins', {
    get: () => [1,2,3,4,5].map(() => ({ name: 'Chrome PDF Plugin' }))
});
window.navigator.chrome = { runtime: {}, loadTimes: () => {}, csi: () => {}, app: {} };
const origQuery = window.navigator.permissions.query;
window.navigator.permissions.query = (p) => (
    p.name === 'notifications'
        ? Promise.resolve({ state: Notification.permission })
        : origQuery(p)
);
"""

LAUNCH_ARGS = [
    "--no-sandbox",
    "--disable-dev-shm-usage",
    "--disable-blink-features=AutomationControlled",
    "--disable-gpu",
    "--window-size=412,915",
]

CONTEXT_KWARGS = dict(
    user_agent=UA_STRING,
    viewport={"width": 412, "height": 915},
    locale="en-US",
    timezone_id="Asia/Jakarta",
    is_mobile=True,
    has_touch=True,
    device_scale_factor=2.625,
)

CONCURRENCY = int(os.environ.get("WAF_CONCURRENCY", "4"))
_sem = asyncio.Semaphore(CONCURRENCY)
_playwright: Optional[Playwright] = None
_browser: Optional[Browser] = None
_browser_lock = asyncio.Lock()


async def _ensure_browser() -> Browser:
    global _playwright, _browser
    async with _browser_lock:
        if _browser is not None and _browser.is_connected():
            return _browser
        if _playwright is None:
            _playwright = await async_playwright().start()
        _browser = await _playwright.chromium.launch(headless=True, args=LAUNCH_ARGS)
        log.info("browser launched")
        return _browser


@asynccontextmanager
async def lifespan(app: FastAPI):
    try:
        await _ensure_browser()
    except Exception as e:
        log.error(f"initial browser launch failed: {e}")
    yield
    global _browser, _playwright
    if _browser is not None:
        try:
            await _browser.close()
        except Exception as e:
            log.warning(f"browser close failed: {e}")
        _browser = None
    if _playwright is not None:
        try:
            await _playwright.stop()
        except Exception as e:
            log.warning(f"playwright stop failed: {e}")
        _playwright = None


app = FastAPI(lifespan=lifespan)


class SolveRequest(BaseModel):
    login: str
    password: str


def _md5(s: str) -> str:
    return hashlib.md5(s.encode("utf-8")).hexdigest().lower()


def _build_login_payload(login: str, password: str) -> dict:
    md5pwd = _md5(password)
    params = {"account": login, "country": "", "md5pwd": md5pwd}
    sign_input = f"account={login}&country=&md5pwd={md5pwd}&op=new_login_pwd"
    sign = _md5(sign_input)
    return {"op": "new_login_pwd", "sign": sign, "params": params, "lang": "en"}


def _classify_response(body_text: str) -> dict:
    try:
        data = json.loads(body_text)
    except Exception:
        return {
            "status": "error",
            "error": "bad_json",
            "message": (body_text or "empty response")[:200],
        }
    if not isinstance(data, dict):
        return {"status": "error", "error": "bad_json",
                "message": "response is not a JSON object"}

    code = data.get("code")
    msg = data.get("message")
    msg_str = msg if isinstance(msg, str) else ("" if msg is None else str(msg))
    inner = data.get("data") if isinstance(data.get("data"), dict) else {}

    if code == 0 or msg_str == "Error_Success":
        guid = data.get("guid") or inner.get("guid") or ""
        session = data.get("session") or inner.get("session") or ""
        if not session:
            return {
                "status": "error",
                "error": "no_session_in_response",
                "message": f"code={code} msg={msg_str} no session",
            }
        if not guid:
            return {
                "status": "error",
                "error": "no_guid_in_response",
                "message": f"code={code} msg={msg_str} no guid",
            }
        return {
            "status": "valid",
            "guid": str(guid),
            "session": str(session),
            "message": msg_str,
        }

    lowered = msg_str.lower()
    for v in VERDICT_LIST:
        if v.lower() in lowered:
            return {"status": "invalid", "message": msg_str or v}

    if code == 1013 or "captcha" in lowered or "ecaptcha" in lowered:
        return {
            "status": "error",
            "error": "captcha_unexpected",
            "message": f"{msg_str} (code {code})"[:200],
        }

    return {
        "status": "error",
        "error": "server_code",
        "message": f"{msg_str} (code {code})"[:200],
    }


def _build_api_url(u_atoken: Optional[str], u_asig: Optional[str]) -> str:
    if u_atoken and u_asig:
        return f"{API_URL}?u_atoken={u_atoken}&u_asig={u_asig}"
    if u_asig:
        return f"{API_URL}?u_asig={u_asig}"
    return API_URL


async def _extract_tokens(context, page) -> tuple:
    try:
        cookies = await context.cookies()
    except Exception:
        cookies = []
    u_atoken = next((c["value"] for c in cookies if c["name"] == "u_atoken"), None)
    u_asig = next((c["value"] for c in cookies if c["name"] == "u_asig"), None)
    if u_atoken and u_asig:
        return u_atoken, u_asig

    try:
        storage_vals = await page.evaluate("""() => {
            const out = {token: null, sig: null};
            const scan = (s) => {
                for (let i = 0; i < s.length; i++) {
                    const k = s.key(i);
                    if (!k) continue;
                    const kl = k.toLowerCase();
                    const v = s.getItem(k);
                    if (!v) continue;
                    if (!out.token && (kl.includes('u_atoken') || (kl.includes('aliyun') && kl.includes('token')))) out.token = v;
                    if (!out.sig && (kl.includes('u_asig') || (kl.includes('aliyun') && kl.includes('sig')))) out.sig = v;
                }
            };
            try { scan(window.localStorage); } catch (e) {}
            try { scan(window.sessionStorage); } catch (e) {}
            return out;
        }""")
        if isinstance(storage_vals, dict):
            u_atoken = u_atoken or storage_vals.get("token")
            u_asig = u_asig or storage_vals.get("sig")
            if u_atoken and u_asig:
                return u_atoken, u_asig
    except Exception:
        pass

    try:
        html = await page.content()
        if not u_atoken:
            m = re.search(r"""u_atoken["']?\s*[:=]\s*["']([^"']+)["']""", html)
            if m:
                u_atoken = m.group(1)
        if not u_asig:
            m = re.search(r"""u_asig["']?\s*[:=]\s*["']([^"']+)["']""", html)
            if m:
                u_asig = m.group(1)
    except Exception:
        pass

    return u_atoken, u_asig


async def _solve(req: SolveRequest, proxy: Optional[dict]) -> dict:
    browser = await _ensure_browser()
    ctx_kwargs = dict(CONTEXT_KWARGS)
    if proxy:
        ctx_kwargs["proxy"] = proxy

    context = await browser.new_context(**ctx_kwargs)
    try:
        await context.add_init_script(STEALTH_JS)
        page = await context.new_page()

        try:
            await page.goto(LOGIN_URL, wait_until="domcontentloaded", timeout=45000)
        except Exception as e:
            log.info(f"goto continued after error: {e}")

        u_atoken = None
        u_asig = None
        for _ in range(10):
            await asyncio.sleep(1)
            try:
                cookies = await context.cookies()
            except Exception:
                cookies = []
            u_atoken = next((c["value"] for c in cookies if c["name"] == "u_atoken"), None)
            u_asig = next((c["value"] for c in cookies if c["name"] == "u_asig"), None)
            if u_atoken or u_asig:
                break

        if not u_atoken and not u_asig:
            u_atoken, u_asig = await _extract_tokens(context, page)

        no_tokens = not u_atoken and not u_asig

        api_url = _build_api_url(u_atoken, u_asig)
        payload = _build_login_payload(req.login, req.password)

        try:
            cookie_list = await context.cookies()
        except Exception:
            cookie_list = []
        cookie_header = "; ".join(f"{c['name']}={c['value']}" for c in cookie_list)

        headers = {
            "Content-Type": "application/json; charset=UTF-8",
            "Accept": "application/json, text/plain, */*",
            "Accept-Language": "en-US,en;q=0.9",
            "Origin": "https://mtacc.mobilelegends.com",
            "Referer": "https://mtacc.mobilelegends.com/",
            "User-Agent": UA_STRING,
            "X-Requested-With": "com.mobile.legends",
            "Cookie": cookie_header,
        }

        try:
            resp = await context.request.post(
                api_url,
                data=json.dumps(payload),
                headers=headers,
                timeout=30000,
            )
        except Exception as e:
            if no_tokens:
                return {
                    "status": "error",
                    "error": "no_waf_token",
                    "message": f"no tokens after extraction; POST failed: {str(e)[:160]}",
                }
            return {"status": "error", "error": "fetch_fail",
                    "message": str(e)[:200]}

        try:
            body = await resp.text()
        except Exception as e:
            return {"status": "error", "error": "fetch_fail",
                    "message": f"read body failed: {str(e)[:160]}"}

        result = _classify_response(body)

        if no_tokens and result.get("error") == "bad_json":
            return {
                "status": "error",
                "error": "no_waf_token",
                "message": "no tokens after extraction; POST rejected with non-JSON body",
            }

        return result
    finally:
        try:
            await context.close()
        except Exception as e:
            log.warning(f"context close failed: {e}")


def _err_response(error: str, message: str, login: str, password: str) -> dict:
    return {
        "status": "error",
        "error": error,
        "message": message[:200],
        "login": login,
        "password": password,
        "via": "waf",
    }


@app.get("/api/health")
async def health():
    try:
        browser = await _ensure_browser()
        if not browser.is_connected():
            return {"status": "error", "error": "browser disconnected"}
        return {"status": "ok", "concurrency": CONCURRENCY}
    except Exception as e:
        return {"status": "error", "error": str(e)[:80]}


@app.post("/api/solve")
async def solve(request: Request):
    try:
        body_json = await request.json()
    except Exception:
        return _err_response("bad_input", "invalid JSON body", "", "")
    if not isinstance(body_json, dict):
        return _err_response("bad_input", "body must be a JSON object", "", "")

    login_raw = body_json.get("login")
    password_raw = body_json.get("password")
    login = "" if login_raw is None else str(login_raw)
    password = "" if password_raw is None else str(password_raw)

    if not login or not password:
        return _err_response("bad_input", "login and password required", login, password)

    proxy = body_json.get("proxy") if isinstance(body_json.get("proxy"), dict) else None

    async with _sem:
        try:
            result = await asyncio.wait_for(_solve(SolveRequest(login=login, password=password), proxy), timeout=87)
        except asyncio.TimeoutError:
            result = {"status": "error", "error": "solver_exception",
                      "message": "overall 87s timeout exceeded"}
        except Exception as e:
            log.exception("solver_exception")
            result = {"status": "error", "error": "solver_exception",
                      "message": str(e)[:200]}

    out = dict(result)
    out["login"] = login
    out["password"] = password
    out["via"] = "waf"
    log.info(f"solve done login={login} status={out.get('status')} error={out.get('error', '')}")
    return out
