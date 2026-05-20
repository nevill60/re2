import httpx
from typing import List, Dict, Tuple

MARKET_PRICE_URL = "https://steamcommunity.com/market/priceoverview/"


async def fetch_dota_inventory(steam_id: str) -> Tuple[List[Dict], float]:
    if not steam_id or not steam_id.isdigit():
        return [], 0.0

    url = f"https://steamcommunity.com/inventory/{steam_id}/570/2?l=english&count=5000"

    async with httpx.AsyncClient() as client:
        try:
            r = await client.get(url, timeout=30.0)
            data = r.json()
        except Exception:
            return [], 0.0

    if not data.get("success") or "assets" not in data:
        return [], 0.0

    items = []
    total_value = 0.0
    descriptions = {d["classid"] + "_" + d["instanceid"]: d for d in data.get("descriptions", [])}

    async with httpx.AsyncClient(limits=httpx.Limits(max_connections=10)) as price_client:
        for asset in data.get("assets", [])[:50]:
            key = asset["classid"] + "_" + asset["instanceid"]
            desc = descriptions.get(key, {})
            market_hash = desc.get("market_hash_name", "")

            item = {
                "name": desc.get("name", "Unknown"),
                "market_hash": market_hash,
                "icon_url": desc.get("icon_url", "")
            }

            if market_hash:
                try:
                    pr = await price_client.get(
                        MARKET_PRICE_URL,
                        params={"currency": 1, "appid": 570, "market_hash_name": market_hash},
                        timeout=10.0
                    )
                    pdata = pr.json()
                    if pdata.get("success") and pdata.get("lowest_price"):
                        price_str = pdata["lowest_price"].replace("$", "").replace(",", "")
                        price = float(price_str)
                        item["price"] = price
                        total_value += price
                except Exception:
                    item["price"] = 0.0
            else:
                item["price"] = 0.0

            items.append(item)

    return items, round(total_value, 2)