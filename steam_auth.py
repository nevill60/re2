import httpx
import json
import base64
import time
import os
from typing import Optional, Dict, Tuple
import rsa

STEAM_LOGIN_URL = "https://steamcommunity.com/login/dologin/"
STEAM_RSA_URL = "https://steamcommunity.com/login/getrsakey/"


async def get_rsa_key(username: str) -> Optional[Dict]:
    async with httpx.AsyncClient() as client:
        try:
            r = await client.post(STEAM_RSA_URL, data={"username": username}, timeout=30)
            data = r.json()
            if data.get("success"):
                return data
        except Exception:
            pass
    return None


def encrypt_password(password: str, rsa_key: Dict) -> str:
    mod = int(rsa_key["publickey_mod"], 16)
    exp = int(rsa_key["publickey_exp"], 16)
    pub_key = rsa.PublicKey(mod, exp)
    encrypted = rsa.encrypt(password.encode("utf-8"), pub_key)
    return base64.b64encode(encrypted).decode()


async def steam_login(
        username: str,
        password: str,
        twofactorcode: str = "",
        emailauth: str = "",
        captchagid: str = "-1",
        captcha_text: str = "",
        rsatimestamp: str = ""
) -> Dict:
    data = {
        "username": username,
        "password": password,
        "rsatimestamp": rsatimestamp,
        "remember_login": "true",
        "twofactorcode": twofactorcode,
        "emailauth": emailauth,
        "emailsteamid": "",
        "captchagid": captchagid,
        "captcha_text": captcha_text,
        "donotcache": str(int(time.time() * 1000)),
        "loginfriendlyname": "Steam Panel"
    }

    async with httpx.AsyncClient(follow_redirects=True) as client:
        r = await client.post(STEAM_LOGIN_URL, data=data, timeout=30)
        return r.json()


async def finalize_session(login_response: Dict) -> Tuple[bool, Dict]:
    if not login_response.get("login_complete"):
        return False, {}

    transfer_params = login_response.get("transfer_parameters", {})
    steamid = str(transfer_params.get("steamid", ""))
    token_secure = transfer_params.get("token_secure", "")
    webcookie = transfer_params.get("webcookie", "")

    if not steamid or not token_secure:
        return False, {}

    sessionid = webcookie if webcookie else os.urandom(12).hex()

    cookies = {
        "sessionid": sessionid,
        "steamLoginSecure": f"{steamid}||{token_secure}"
    }

    transfer_urls = login_response.get("transfer_urls", [])
    async with httpx.AsyncClient(follow_redirects=True, cookies=cookies) as client:
        for entry in transfer_urls:
            url = entry.get("url", "")
            params = entry.get("params", {})
            if url and params:
                try:
                    await client.post(url, data=params, timeout=30)
                except Exception:
                    pass

    return True, {"steamid": steamid, "cookies": cookies}


async def validate_steam_credentials(
        username: str,
        password: str,
        twofactorcode: str = "",
        emailauth: str = ""
) -> Dict:
    rsa_key = await get_rsa_key(username)
    if not rsa_key:
        return {"valid": False, "error": "Steam RSA error", "needs_guard": False, "needs_email": False}

    encrypted = encrypt_password(password, rsa_key)

    login_resp = await steam_login(
        username=username,
        password=encrypted,
        twofactorcode=twofactorcode,
        emailauth=emailauth,
        rsatimestamp=rsa_key.get("timestamp", "")
    )

    if not login_resp.get("success"):
        msg = login_resp.get("message", "Unknown error")
        if "guard" in msg.lower() or "two-factor" in msg.lower() or "authenticator" in msg.lower():
            if twofactorcode:
                return {"valid": False, "error": "Invalid Steam Guard code", "needs_guard": True, "needs_email": False,
                        "bad_code": True}
        return {"valid": False, "error": msg, "needs_guard": False, "needs_email": False}

    if login_resp.get("requires_twofactor"):
        if twofactorcode:
            return {"valid": False, "error": "Invalid Steam Guard code", "needs_guard": True, "needs_email": False,
                    "bad_code": True}
        return {"valid": False, "error": "Steam Guard required", "needs_guard": True, "needs_email": False}

    if login_resp.get("emailauth_needed"):
        if emailauth:
            return {"valid": False, "error": "Invalid email code", "needs_guard": False, "needs_email": True,
                    "bad_code": True}
        return {"valid": False, "error": "Email code required", "needs_guard": False, "needs_email": True}

    if login_resp.get("captcha_needed"):
        return {"valid": False, "error": "Captcha required", "needs_guard": False, "needs_email": False,
                "captcha_gid": login_resp.get("captcha_gid", "-1")}

    if not login_resp.get("login_complete"):
        msg = login_resp.get("message", "Login incomplete")
        if "guard" in msg.lower() or "two-factor" in msg.lower() or "authenticator" in msg.lower():
            return {"valid": False, "error": msg, "needs_guard": True, "needs_email": False, "bad_code": True}
        return {"valid": False, "error": msg, "needs_guard": False, "needs_email": False}

    success, session_data = await finalize_session(login_resp)
    if not success:
        return {"valid": False, "error": "Session finalization failed", "needs_guard": False, "needs_email": False}

    return {
        "valid": True,
        "steamid": session_data["steamid"],
        "cookies": session_data["cookies"],
        "needs_guard": False,
        "needs_email": False
    }