import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from vulnscan.models import Finding, Severity, ScanReport
from vulnscan.normalize.severity import score_findings, cvss_to_band
from vulnscan.normalize.dedup import dedup, sort_findings
from vulnscan.normalize.enrich import load_kev
from vulnscan.config import Config, ScopeError
from vulnscan.runners.nmap import parse_nmap_xml


# ---------------- severity ----------------

def test_cvss_bands():
    assert cvss_to_band(9.8) == Severity.CRITICAL
    assert cvss_to_band(7.5) == Severity.HIGH
    assert cvss_to_band(5.0) == Severity.MEDIUM
    assert cvss_to_band(2.0) == Severity.LOW
    assert cvss_to_band(0.0) == Severity.INFO
    assert cvss_to_band(None) is None


def test_kev_overrides_low_cvss_to_high():
    kev = load_kev()
    assert "CVE-2021-44228" in kev
    f = Finding(host="10.0.0.1", port=443, title="Log4Shell", source_tool="nuclei",
                cves=["CVE-2021-44228"], cvss=3.0)
    score_findings([f], kev)
    # cvss 3.0 would be LOW, but KEV forces at least HIGH
    assert f.kev is True
    assert f.severity in (Severity.HIGH, Severity.CRITICAL)


def test_heuristic_rubric_for_no_cve():
    f = Finding(host="10.0.0.1", port=21, title="Anonymous FTP login allowed",
                source_tool="nmap", description="anonymous ftp access works")
    score_findings([f], frozenset())
    assert f.severity == Severity.HIGH


def test_rubric_whole_word_no_false_escalation():
    # "force" must not match the token "rce" and escalate to critical
    f = Finding(host="h", port=22, title="SSH password authentication in use",
                source_tool="sshaudit",
                description="weaker than keys and exposed to brute force")
    f.severity = Severity.LOW
    score_findings([f], frozenset())
    assert f.severity == Severity.LOW


def test_enrichment_tags_sqli():
    f = Finding(host="h", port=80, title="SQL injection in id parameter",
                source_tool="nuclei")
    score_findings([f], frozenset())
    assert f.cwe == "CWE-89"
    assert "Injection" in (f.owasp or "")
    assert f.severity == Severity.CRITICAL


# ---------------- dedup ----------------

def test_dedup_merges_same_issue_from_two_tools():
    a = Finding(host="h", port=443, title="Expired TLS certificate",
                source_tool="sslscan", evidence="short", cves=["CVE-2020-0001"])
    b = Finding(host="h", port=443, title="Expired TLS certificate",
                source_tool="testssl", evidence="a much longer evidence string here")
    merged = dedup([a, b])
    assert len(merged) == 1
    assert "sslscan" in merged[0].source_tool and "testssl" in merged[0].source_tool
    assert merged[0].evidence == "a much longer evidence string here"
    assert "CVE-2020-0001" in merged[0].cves


def test_sort_puts_critical_and_kev_first():
    low = Finding(host="h", port=1, title="a", source_tool="x", severity=Severity.LOW)
    crit = Finding(host="h", port=2, title="b", source_tool="x", severity=Severity.CRITICAL)
    med = Finding(host="h", port=3, title="c", source_tool="x", severity=Severity.MEDIUM)
    out = sort_findings([low, crit, med])
    assert [f.severity for f in out] == [Severity.CRITICAL, Severity.MEDIUM, Severity.LOW]


# ---------------- scope ----------------

def test_scope_refuses_out_of_scope():
    cfg = Config(scope=["127.0.0.1", "192.168.56.0/24"])
    assert cfg.in_scope("127.0.0.1")
    assert cfg.in_scope("192.168.56.12")
    assert cfg.in_scope("http://127.0.0.1:8080/app")
    assert not cfg.in_scope("8.8.8.8")
    import pytest
    with pytest.raises(ScopeError):
        cfg.assert_in_scope("example.com")


def test_empty_scope_refuses_everything():
    cfg = Config(scope=[])
    assert not cfg.in_scope("127.0.0.1")


def test_require_scope_toggle():
    import pytest
    enforced = Config(scope=["127.0.0.1"], require_scope=True)
    with pytest.raises(ScopeError):
        enforced.assert_in_scope("8.8.8.8")
    # operator-responsibility mode: any target allowed, even with empty scope
    permissive = Config(scope=[], require_scope=False)
    permissive.assert_in_scope("8.8.8.8")        # must not raise
    permissive.assert_in_scope("example.com")    # must not raise


# ---------------- nmap parsing ----------------

SAMPLE_XML = """<?xml version="1.0"?>
<nmaprun>
<host>
<address addr="127.0.0.1" addrtype="ipv4"/>
<ports>
<port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="OpenSSH" version="8.9p1"/></port>
<port protocol="tcp" portid="80"><state state="closed"/><service name="http"/></port>
<port protocol="tcp" portid="21"><state state="open"/><service name="ftp"/>
<script id="ftp-anon" output="Anonymous FTP login allowed (FTP code 230)"/></port>
</ports>
</host>
</nmaprun>"""


def test_nmap_parse_open_ports_and_scripts():
    findings = parse_nmap_xml(SAMPLE_XML)
    titles = [f.title for f in findings]
    # port 22 open, port 80 closed (excluded), port 21 open + ftp-anon script
    assert any("22/tcp" in t for t in titles)
    assert not any("80/tcp" in t for t in titles)
    assert any("ftp-anon" in t for t in titles)
    ssh = [f for f in findings if "22/tcp" in f.title][0]
    assert "OpenSSH" in ssh.evidence


# ---------------- report score ----------------

def test_risk_score_and_grade_monotonic():
    empty = ScanReport("t", "t", "", "")
    assert empty.risk_score() == 0 and empty.risk_grade() == "A+"
    crit = ScanReport("t", "t", "", "",
                      findings=[Finding(host="h", title="x", source_tool="t",
                                        severity=Severity.CRITICAL) for _ in range(3)])
    assert crit.risk_score() > 50
    assert crit.risk_grade() in ("C", "D", "F")
