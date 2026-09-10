import json
import time
from collections import Counter
from datetime import datetime

t0 = time.mktime(datetime(2026, 6, 25).timetuple())
cnt = Counter()
for line in open("/opt/pmg-ai-filter/logs/filter.log"):
    try:
        e = json.loads(line)
    except Exception:
        continue
    if e.get("ts", 0) >= t0:
        if e.get("event") == "fail_open":
            cnt["fail:" + e.get("error", "?")] += 1
        else:
            cnt[e.get("event", "?")] += 1
print("Today filter.log:", dict(cnt))

with open("/etc/pmg-ai-filter/config.json") as f:
    cfg = json.load(f)

import urllib.request

payload = {
    "model": cfg["model"],
    "temperature": 0,
    "max_tokens": 220,
    "response_format": {"type": "json_object"},
    "messages": [
        {
            "role": "system",
            "content": "Return strict JSON only with keys spam_probability, verdict, confidence, reason.",
        },
        {
            "role": "user",
            "content": json.dumps(
                {
                    "task": "classify_email_spam",
                    "evidence": {
                        "headers": {
                            "From": "noreply@carryaward.living",
                            "Subject": "gift card",
                        },
                        "body_excerpt": "claim prize",
                        "signals": {"from_domain": "carryaward.living"},
                    },
                }
            ),
        },
    ],
}

headers = {
    "Authorization": "Bearer " + cfg["openrouter_api_key"],
    "Content-Type": "application/json",
}

for label, extra in [("plain", {}), ("reasoning", {"reasoning": {"effort": "minimal", "exclude": True}})]:
    p = dict(payload)
    p.update(extra)
    req = urllib.request.Request(
        cfg["openrouter_url"],
        data=json.dumps(p).encode(),
        headers=headers,
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=cfg["timeout_seconds"]) as resp:
        raw = resp.read()
    data = json.loads(raw)
    msg = data["choices"][0]["message"]
    text = (msg.get("content") or msg.get("reasoning") or "")[:300]
    print(f"\n{label} response: {text!r}")
