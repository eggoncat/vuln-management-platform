# data/fetch_cves.py
import json
import random
import time
from pathlib import Path
from catalog import (SOFTWARE)

import requests

URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
random.seed(42)

# How many CVEs to sample per severity. Real scans have far more
# Medium/High than Critical, so the demo mix should too.
WANTED = {"CRITICAL": 6, "HIGH": 14, "MEDIUM": 14, "LOW": 4}


def call(params: dict) -> dict:
    time.sleep(7)  # stay under the no-API-key rate limit
    r = requests.get(URL, params=params, timeout=30)
    r.raise_for_status()
    return r.json()


def parse(item: dict) -> dict | None:
    cve = item["cve"]
    metrics = cve.get("metrics", {})
    scored = metrics.get("cvssMetricV31") or metrics.get("cvssMetricV30")
    if not scored:
        return None  # old CVEs often have no v3 score; skip them
    desc = next((d["value"] for d in cve["descriptions"] if d["lang"] == "en"), "")
    if "REJECT" in desc or not desc:
        return None
    return {
        "cve_id": cve["id"],
        "description": desc,
        "cvss_score": scored[0]["cvssData"]["baseScore"],
        "severity": scored[0]["cvssData"]["baseSeverity"],
        "source": "NVD",
    }


def sample_severity(severity: str, count: int) -> list[dict]:
    total = call({"cvssV3Severity": severity, "resultsPerPage": 1})["totalResults"]
    start = random.randint(0, max(0, total - 100))
    page = call({"cvssV3Severity": severity, "resultsPerPage": 100, "startIndex": start})
    parsed = [p for p in map(parse, page["vulnerabilities"]) if p]
    return random.sample(parsed, min(count, len(parsed)))


if __name__ == "__main__":
    out = Path(__file__).with_name("cve_cache.json")
    cache = json.loads(out.read_text(encoding="utf-8")) if out.exists() else {}

    wanted = sorted({cve for _, cves in SOFTWARE.values() for cve in cves})
    todo = [c for c in wanted if c not in cache]
    print(f"{len(wanted)} CVEs in catalog, {len(todo)} to fetch")

    for cve_id in todo:
        data = fetch(cve_id)
        if data:
            cache[cve_id] = data
            print(f"{cve_id} ({data['cvss_score']}): {data['description'][:90]}")

    out.write_text(json.dumps(cache, indent=2), encoding="utf-8")
    print(f"Cache now holds {len(cache)} CVEs")