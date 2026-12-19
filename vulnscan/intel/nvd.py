"""Optional online CVE enrichment via the NVD 2.0 API.

When enabled in settings, detected CVEs that lack a CVSS score are looked up on
the National Vulnerability Database and the result is cached on disk so each CVE
is fetched at most once. Everything is best-effort: if the network is
unavailable the scan proceeds unchanged. The fetcher is injectable so the cache
and parsing logic can be tested without network access.
"""
from __future__ import annotations

import json
from pathlib import Path

_API = "https://services.nvd.nist.gov/rest/json/cves/2.0?cveId="


def _urllib_fetch(cve_id: str) -> dict | None:
    import urllib.request
    try:
        with urllib.request.urlopen(_API + cve_id, timeout=10) as resp:
            return json.loads(resp.read().decode())
    except Exception:  # noqa: BLE001 - offline / rate limited / blocked
        return None


def parse_nvd(doc: dict) -> dict | None:
    """Extract cvss, severity and summary from an NVD 2.0 CVE document."""
    try:
        cve = doc["vulnerabilities"][0]["cve"]
    except (KeyError, IndexError, TypeError):
        return None
    summary = ""
    for d in cve.get("descriptions", []):
        if d.get("lang") == "en":
            summary = d.get("value", "")
            break
    cvss = None
    severity = None
    metrics = cve.get("metrics", {})
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        if metrics.get(key):
            data = metrics[key][0]["cvssData"]
            cvss = data.get("baseScore")
            severity = (data.get("baseSeverity") or "").lower() or None
            break
    return {"cvss": cvss, "severity": severity, "summary": summary}


def _load_cache(path: Path) -> dict:
    try:
        return json.loads(path.read_text())
    except (OSError, ValueError):
        return {}


def enrich(cve_ids, cache_path, fetcher=None) -> dict:
    """Return {cve: {cvss, severity, summary}} for the given CVEs, using and
    updating the on-disk cache. Uncached CVEs are fetched via `fetcher`."""
    fetcher = fetcher or _urllib_fetch
    cache_path = Path(cache_path)
    cache = _load_cache(cache_path)
    changed = False
    out = {}
    for cve in sorted(set(cve_ids)):
        if cve in cache:
            out[cve] = cache[cve]
            continue
        doc = fetcher(cve)
        info = parse_nvd(doc) if doc else None
        if info:
            cache[cve] = info
            out[cve] = info
            changed = True
    if changed:
        try:
            cache_path.parent.mkdir(parents=True, exist_ok=True)
            cache_path.write_text(json.dumps(cache, indent=2))
        except OSError:
            pass
    return out


def apply_to_findings(findings, cache_path, fetcher=None) -> int:
    """Fill in missing CVSS on findings that carry CVEs. Returns count updated."""
    all_cves = [c for f in findings for c in f.cves]
    if not all_cves:
        return 0
    info = enrich(all_cves, cache_path, fetcher)
    updated = 0
    for f in findings:
        if f.cvss is not None:
            continue
        for cve in f.cves:
            data = info.get(cve)
            if data and data.get("cvss"):
                f.cvss = data["cvss"]
                updated += 1
                break
    return updated
