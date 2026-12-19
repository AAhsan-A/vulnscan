import sys, os, tempfile
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from vulnscan.models import Finding, Severity
from vulnscan.intel import compliance, nvd


def test_compliance_all_pass_when_clean():
    r = compliance.evaluate([])
    assert r["score"] == 100
    assert r["passed"] == r["total"]


def test_compliance_fails_on_exposure_and_ssh():
    findings = [
        Finding(host="h", title="Exposed .env environment file", source_tool="webdiscover"),
        Finding(host="h", title="SSH password authentication in use", source_tool="sshaudit"),
    ]
    r = compliance.evaluate(findings)
    assert r["score"] < 100
    by_id = {c["id"]: c for c in r["controls"]}
    assert by_id["WEB-EXPOSURE"]["passed"] is False
    assert by_id["SSH-PASSWORD"]["passed"] is False
    assert by_id["TLS-DEPRECATED"]["passed"] is True   # unrelated control still passes


def test_nvd_parse():
    doc = {"vulnerabilities": [{"cve": {
        "descriptions": [{"lang": "en", "value": "Example flaw"}],
        "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 9.8, "baseSeverity": "CRITICAL"}}]},
    }}]}
    info = nvd.parse_nvd(doc)
    assert info["cvss"] == 9.8 and info["severity"] == "critical"
    assert "Example" in info["summary"]


def test_nvd_enrich_uses_cache_and_stub_fetcher():
    calls = {"n": 0}

    def stub(cve_id):
        calls["n"] += 1
        return {"vulnerabilities": [{"cve": {
            "descriptions": [{"lang": "en", "value": "x"}],
            "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 7.5, "baseSeverity": "HIGH"}}]},
        }}]}

    cache = os.path.join(tempfile.mkdtemp(), "nvd.json")
    out = nvd.enrich(["CVE-2021-1", "CVE-2021-1", "CVE-2021-2"], cache, fetcher=stub)
    assert out["CVE-2021-1"]["cvss"] == 7.5
    assert calls["n"] == 2          # deduped: two distinct CVEs fetched once each
    # second call hits cache, no new fetches
    nvd.enrich(["CVE-2021-1", "CVE-2021-2"], cache, fetcher=stub)
    assert calls["n"] == 2


def test_nvd_apply_fills_missing_cvss():
    f = Finding(host="h", title="x", source_tool="nuclei", cves=["CVE-2021-9"])
    assert f.cvss is None
    stub = lambda c: {"vulnerabilities": [{"cve": {"descriptions": [],
        "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 8.1, "baseSeverity": "HIGH"}}]}}}]}
    cache = os.path.join(tempfile.mkdtemp(), "nvd.json")
    n = nvd.apply_to_findings([f], cache, fetcher=stub)
    assert n == 1 and f.cvss == 8.1
