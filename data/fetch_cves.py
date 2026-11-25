import json
import time
from pathlib import Path

import requests

from catalog import SOFTWARE

URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"


def fetch(cve_id: str) -> dict | None:
    time.sleep(7)  # stay under the no-API-key rate limit
    r = requests.get(URL, params={"cveId": cve_id}, timeout=30)
    if r.status_code != 200:
        print(f"{cve_id}: HTTP {r.status_code}")
        return None
    vulns = r.json().get("vulnerabilities", [])
    if not vulns:
        print(f"{cve_id}: not found in NVD")
        return None
    cve = vulns[0]["cve"]
    metrics = cve.get("metrics", {})
    scored = metrics.get("cvssMetricV31") or metrics.get("cvssMetricV30")
    if not scored:
        print(f"{cve_id}: no CVSS v3 score, skipping")
        return None
    desc = next((d["value"] for d in cve["descriptions"] if d["lang"] == "en"), "")
    return {
        "description": desc,
        "cvss_score": scored[0]["cvssData"]["baseScore"],
        "severity": scored[0]["cvssData"]["baseSeverity"],
        "source": "NVD",
    }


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