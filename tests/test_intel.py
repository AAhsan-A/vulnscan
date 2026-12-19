import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from vulnscan.models import Finding
from vulnscan.intel.signatures import match_findings, _version_matches, _cmp
from vulnscan.config import Config, PROFILES
from vulnscan.engine import expand_targets


def test_version_compare_and_conditions():
    assert _cmp("2.4.49", "2.4.50") < 0
    assert _cmp("7.7", "7.4") > 0
    assert _version_matches("7.4", {"lt": "7.7"})
    assert not _version_matches("7.8", {"lt": "7.7"})
    assert _version_matches("2.4.49", {"eq": "2.4.49"})
    assert _version_matches("1.0.1f", {"range": {"ge": "1.0.1", "le": "1.0.1f"}})
    assert not _version_matches("1.0.1g", {"range": {"ge": "1.0.1", "le": "1.0.1f"}})


def test_signature_matching_emits_cves():
    findings = [
        Finding(host="h", port=80, service="http", title="Open 80",
                source_tool="portscan", evidence="Apache/2.4.49 (Ubuntu)"),
        Finding(host="h", port=22, service="ssh", title="Open 22",
                source_tool="portscan", evidence="SSH-2.0-OpenSSH_7.4"),
    ]
    out = match_findings(findings)
    cves = {c for f in out for c in f.cves}
    assert "CVE-2021-41773" in cves
    assert "CVE-2018-15473" in cves
    assert all(f.source_tool == "vulndb" for f in out)


def test_no_false_positive_on_patched_version():
    findings = [Finding(host="h", port=80, service="http", title="Open 80",
                        source_tool="portscan", evidence="Apache/2.4.58")]
    assert match_findings(findings) == []


def test_subnet_expansion():
    cfg = Config(scope=["10.0.0.0/8"])
    hosts = expand_targets("10.0.0.0/30", cfg)
    assert hosts == ["10.0.0.1", "10.0.0.2"]
    assert expand_targets("10.0.0.5", cfg) == ["10.0.0.5"]
    assert expand_targets("https://x/", cfg) == ["https://x/"]


def test_subnet_host_cap():
    cfg = Config(scope=["10.0.0.0/8"], max_hosts=5)
    assert len(expand_targets("10.0.0.0/24", cfg)) == 5


def test_cidr_scope_subset():
    cfg = Config(scope=["192.168.0.0/16"])
    assert cfg.in_scope("192.168.1.0/24")
    assert not cfg.in_scope("172.16.0.0/24")


def test_profiles_reference_real_runners():
    from vulnscan.config import DEFAULT_RUNNERS
    for name, runners in PROFILES.items():
        for r in runners:
            assert r in DEFAULT_RUNNERS, f"profile {name} references unknown runner {r}"
