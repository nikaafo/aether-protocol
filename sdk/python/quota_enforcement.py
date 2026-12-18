import json
import os
import urllib.request

cloud_url = os.getenv("AETHER_CLOUD_URL", "http://127.0.0.1:8080")
org_id = os.getenv("AETHER_CLOUD_ORG_ID", "org_public")

url = cloud_url + "/v1/usage/quota/" + org_id
with urllib.request.urlopen(url) as response:
    payload = json.load(response)
quota = payload["data"]

print("plan", quota["plan_code"])
print("used", quota["used_tokens"])
print("included", quota["included_tokens_per_month"])
print("remaining", quota["remaining_tokens"])

if quota["over_quota"]:
    raise SystemExit("quota exceeded; stop sending traffic")

print("quota ok; continue streaming")
