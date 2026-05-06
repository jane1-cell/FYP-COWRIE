import ipaddress
import requests

IPINFO_TOKEN = "PUT_YOUR_IPINFO_TOKEN_HERE"

def enrich_ip(ip: str):
    if not ip:
        return {
            "country": "Unknown",
            "country_code": "",
            "region": "",
            "city": "",
            "latitude": None,
            "longitude": None,
            "asn": "",
            "geo_label": "Unknown"
        }

    try:
        ip_obj = ipaddress.ip_address(ip)
        if ip_obj.is_private or ip_obj.is_loopback:
            return {
                "country": "Lab / Internal",
                "country_code": "LAB",
                "region": "Internal Network",
                "city": "Private Range",
                "latitude": None,
                "longitude": None,
                "asn": "Private Network",
                "geo_label": "Lab / Internal"
            }
    except Exception:
        return {
            "country": "Unknown",
            "country_code": "",
            "region": "",
            "city": "",
            "latitude": None,
            "longitude": None,
            "asn": "",
            "geo_label": "Unknown"
        }

    try:
        resp = requests.get(
            f"https://ipinfo.io/{ip}/json",
            params={"token": IPINFO_TOKEN},
            timeout=5
        )
        data = resp.json()

        loc = data.get("loc", "")
        lat, lon = None, None
        if loc and "," in loc:
            try:
                lat, lon = map(float, loc.split(","))
            except Exception:
                lat, lon = None, None

        asn = ""
        if isinstance(data.get("org"), str):
            asn = data.get("org", "")

        country = data.get("country", "External")
        region = data.get("region", "")
        city = data.get("city", "")

        geo_label = country
        if city and region:
            geo_label = f"{city}, {region}, {country}"
        elif region:
            geo_label = f"{region}, {country}"

        return {
            "country": country,
            "country_code": country,
            "region": region,
            "city": city,
            "latitude": lat,
            "longitude": lon,
            "asn": asn,
            "geo_label": geo_label
        }
    except Exception:
        return {
            "country": "External",
            "country_code": "",
            "region": "",
            "city": "",
            "latitude": None,
            "longitude": None,
            "asn": "",
            "geo_label": "External"
        }