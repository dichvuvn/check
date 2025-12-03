import requests
from urllib.parse import urlparse

def check_website(target):
    headers = {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/123.0 Safari/537.36"
    }

    result = {}

    try:
        r = requests.get(target, headers=headers, timeout=10, allow_redirects=True)

        # Trạng thái HTTP
        result["status"] = r.status_code

        # Firewall (phát hiện qua header/câu trả lời)
        fw_headers = ["server", "cf-ray", "akamai", "x-sucuri-id", "x-firewall"]
        firewall = any(h in r.headers for h in fw_headers)
        firewall = firewall or ("access denied" in r.text.lower())
        result["firewall"] = firewall

        # Geo-block: HTTP 403/451 + Cloudflare country block + từ khoá
        geo = (
            r.status_code in [403, 451] and
            ("country" in r.text.lower() or "region" in r.text.lower() or "not allowed" in r.text.lower())
        )
        result["geo"] = geo

        # Captcha detection
        captcha = (
            "captcha" in r.text.lower() or
            "cf_chl_" in r.text.lower() or
            "g-recaptcha" in r.text.lower()
        )
        result["captcha"] = captcha

        # Cloudflare detection
        cloudflare = ("cf-ray" in r.headers) or ("cloudflare" in r.headers.get("server", "").lower())
        result["cloudflare"] = cloudflare

        # Rate limit detection
        ratelimit = (
            r.status_code == 429 or
            "rate limit" in r.text.lower() or
            "too many requests" in r.text.lower()
        )
        result["ratelimit"] = ratelimit

        # Cache control
        cache = r.headers.get("cache-control", "None")
        result["cache"] = cache

    except Exception as e:
        return f"❌ Error: {e}"

    return result


# ==========================
# MAIN
# ==========================
if __name__ == "__main__":
    target = input("Enter the target URL: ").strip()
    info = check_website(target)

    print(f"🔍️ Check result for target: {target}")
    print(f"📶️ Status: {info['status']}")
    print(f"🛡️ Firewall: {info['firewall']}")
    print(f"🌍️ Geo-Blocking: {info['geo']}")
    print(f"🤖️ Captcha: {info['captcha']}")
    print(f"🌩️ Cloudflare: {info['cloudflare']}")
    print(f"🚨️ Ratelimit: {info['ratelimit']}")
    print(f"📦️ Cache: {info['cache']}")
