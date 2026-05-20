import httpx
import json
import time
import hmac
import hashlib
import base64
import urllib.parse
from typing import Optional, List, Dict, Tuple


class SteamBotClient:
    def __init__(self, bot):
        self.bot = bot
        self.steam_id = bot.steam_id or ""
        self.account_id = int(self.steam_id) - 76561197960265728 if self.steam_id and self.steam_id.isdigit() else 0
        self.cookies = {}
        if bot.session_cookie:
            try:
                self.cookies = json.loads(bot.session_cookie)
            except:
                pass

    def _client(self):
        return httpx.AsyncClient(cookies=self.cookies, timeout=30, follow_redirects=True)

    async def is_session_valid(self) -> bool:
        """Проверка сессии через профиль — надёжнее маркета."""
        if not self.steam_id:
            return False
        async with self._client() as client:
            try:
                r = await client.get(f"https://steamcommunity.com/profiles/{self.steam_id}/")
                text = r.text
                # Признаки залогиненного пользователя
                return r.status_code == 200 and any(x in text for x in [
                    "steamAccountName", "Logout", "playerAvatar",
                    "profile_header", "account_pulldown", "responsive_page_menu"
                ])
            except Exception:
                return False

    async def get_inventory(self, appid: int = 570, context: int = 2) -> Tuple[List[Dict], float]:
        url = f"https://steamcommunity.com/inventory/{self.steam_id}/{appid}/{context}?l=english&count=5000"
        async with self._client() as client:
            r = await client.get(url)
            data = r.json()

        if not data.get("success") or "assets" not in data:
            return [], 0.0

        descriptions = {d["classid"] + "_" + d["instanceid"]: d for d in data.get("descriptions", [])}
        items = []
        total = 0.0

        async with httpx.AsyncClient(limits=httpx.Limits(max_connections=10)) as price_client:
            for asset in data.get("assets", [])[:50]:
                key = asset["classid"] + "_" + asset["instanceid"]
                desc = descriptions.get(key, {})
                mhash = desc.get("market_hash_name", "")

                item = {
                    "assetid": asset.get("assetid"),
                    "name": desc.get("name", "Unknown"),
                    "market_hash": mhash,
                    "icon_url": desc.get("icon_url", "")
                }

                if mhash:
                    try:
                        pr = await price_client.get(
                            "https://steamcommunity.com/market/priceoverview/",
                            params={"currency": 1, "appid": appid, "market_hash_name": mhash},
                            timeout=10
                        )
                        pdata = pr.json()
                        if pdata.get("success") and pdata.get("lowest_price"):
                            price = float(pdata["lowest_price"].replace("$", "").replace(",", ""))
                            item["price"] = price
                            total += price
                    except Exception:
                        item["price"] = 0.0
                else:
                    item["price"] = 0.0

                items.append(item)

        return items, round(total, 2)

    def _generate_guard_code(self) -> Optional[str]:
        if not self.bot.shared_secret:
            return None
        try:
            key = base64.b64decode(self.bot.shared_secret)
            timestamp = int(time.time()) // 30
            data = timestamp.to_bytes(8, byteorder="big")
            h = hmac.new(key, data, hashlib.sha1).digest()
            offset = h[-1] & 0x0F
            code = (int.from_bytes(h[offset:offset + 4], byteorder="big") & 0x7FFFFFFF) % 1000000
            return f"{code:06d}"
        except Exception:
            return None

    def _generate_conf_key(self, tag: str, timestamp: int) -> str:
        key = base64.b64decode(self.bot.identity_secret)
        data = str(timestamp).encode() + tag.encode()
        h = hmac.new(key, data, hashlib.sha1).digest()
        return base64.b64encode(h).decode()

    def _generate_conf_params(self, tag: str = "conf") -> Dict:
        timestamp = int(time.time())
        key = self._generate_conf_key(tag, timestamp)
        p = urllib.parse.quote(f"{self.bot.device_id}:{timestamp}:{key}")
        return {
            "p": p,
            "a": self.steam_id,
            "k": key,
            "t": str(timestamp),
            "m": "android",
            "tag": tag
        }

    async def get_confirmations(self) -> List[Dict]:
        if not self.bot.identity_secret or not self.bot.device_id:
            return []

        params = self._generate_conf_params("conf")
        url = "https://steamcommunity.com/mobileconf/getlist?" + urllib.parse.urlencode(params)

        async with self._client() as client:
            r = await client.get(url)
            try:
                data = r.json()
                if data.get("success") and "conf" in data:
                    return data["conf"]
            except Exception:
                pass
        return []

    async def accept_confirmation(self, confid: str, creator_id: str) -> bool:
        if not self.bot.identity_secret or not self.bot.device_id:
            return False

        params = self._generate_conf_params("allow")
        params["op"] = "allow"
        params["cid"] = confid
        params["ck"] = creator_id

        url = "https://steamcommunity.com/mobileconf/ajaxop?" + urllib.parse.urlencode(params)

        async with self._client() as client:
            r = await client.post(url, data=params)
            try:
                return r.json().get("success", False)
            except Exception:
                return False

    async def send_trade_offer(self, partner_steam_id: str, items_to_give: List[Dict], message: str = "",
                               token: str = "") -> Tuple[bool, Optional[str]]:
        if not self.cookies.get("steamLoginSecure"):
            return False, None

        partner_account_id = int(partner_steam_id) - 76561197960265728

        offer = {
            "newversion": True,
            "version": 4,
            "me": {"assets": items_to_give, "currency": [], "ready": False},
            "them": {"assets": [], "currency": [], "ready": False}
        }

        params = {"trade_offer_access_token": token} if token else {}

        payload = {
            "sessionid": self.cookies.get("sessionid", ""),
            "partner": str(partner_account_id),
            "tradeoffermessage": message or "Trade offer",
            "json_tradeoffer": json.dumps(offer),
            "captcha": "",
            "trade_offer_create_params": json.dumps(params)
        }

        headers = {
            "Referer": f"https://steamcommunity.com/tradeoffer/new/?partner={partner_account_id}",
            "Origin": "https://steamcommunity.com",
            "Accept": "application/json, text/javascript, */*; q=0.01"
        }

        async with self._client() as client:
            r = await client.post(
                "https://steamcommunity.com/tradeoffer/new/send",
                data=payload,
                headers=headers
            )
            try:
                data = r.json()
                if "tradeofferid" in data:
                    return True, str(data["tradeofferid"])
            except Exception:
                pass
        return False, None