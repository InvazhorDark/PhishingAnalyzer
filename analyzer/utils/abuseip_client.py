import requests
import os

ABUSE_API_KEY = os.getenv("ABUSE_API_KEY")

def check_ip_abuse(ip):
    url = "https://api.abuseipdb.com/api/v2/check"
    headers = {
        "Key": ABUSE_API_KEY,
        "Accept": "application/json"
    }
    params = {
        "ipAddress": ip,
        "maxAgeInDays": 90
    }
    try:
        r = requests.get(url, headers=headers, params=params, timeout=10)
        if r.status_code == 200:
            data = r.json()["data"]
            return {"abuseConfidenceScore": data["abuseConfidenceScore"], "totalReports": data["totalReports"]}
        return {"error": f"AbuseIPDB status {r.status_code}"}
    except Exception as e:
        return {"error": str(e)}
