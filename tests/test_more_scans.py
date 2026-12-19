import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from vulnscan.runners.base import load_builtin_runners, get_runner
from vulnscan.runners.dnscheck import evaluate
from vulnscan.config import DEFAULT_RUNNERS

load_builtin_runners()


def test_new_runners_registered():
    for name in ("ftpcheck", "smtpcheck", "dnscheck"):
        assert get_runner(name) is not None
        assert name in DEFAULT_RUNNERS


def test_dns_evaluate_flags_missing_records():
    # no SPF, no DMARC, no CAA, and a zone transfer that succeeds
    txt = lambda n: []              # nothing published
    ns = lambda d: ["ns1.example.com"]
    axfr = lambda n, d: True
    findings = evaluate("example.com", txt, ns, axfr)
    titles = [f.title for f in findings]
    assert any("SPF" in t for t in titles)
    assert any("DMARC" in t for t in titles)
    assert any("CAA" in t for t in titles)
    assert any("zone transfer" in t.lower() for t in titles)


def test_dns_evaluate_clean_when_records_present():
    def txt(n):
        if n == "example.com":
            return ["v=spf1 -all"]
        if n == "_dmarc.example.com":
            return ["v=DMARC1; p=reject"]
        if n.startswith("caa:"):
            return ["0 issue \"letsencrypt.org\""]
        return []
    findings = evaluate("example.com", txt, lambda d: [], lambda n, d: False)
    # SPF/DMARC/CAA all present and DMARC not p=none -> no SPF/DMARC/CAA findings
    titles = [f.title for f in findings]
    assert not any("No SPF" in t for t in titles)
    assert not any("No DMARC" in t for t in titles)
    assert not any("No CAA" in t for t in titles)


def test_dns_flags_weak_dmarc_policy():
    def txt(n):
        if n == "_dmarc.example.com":
            return ["v=DMARC1; p=none"]
        if n.startswith("caa:"):
            return ["0 issue \"x\""]
        if n == "example.com":
            return ["v=spf1 -all"]
        return []
    findings = evaluate("example.com", txt, lambda d: [], lambda n, d: False)
    assert any("monitor-only" in f.title for f in findings)
