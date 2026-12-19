"""Lightweight compliance evaluation.

Derives a set of CIS-style best-practice controls from the findings of a scan
and reports each as pass or fail with a short reason, plus an overall score.
This turns raw findings into a posture statement a manager can read.
"""
from __future__ import annotations

from ..models import Severity


def _has(findings, *needles) -> list:
    out = []
    for f in findings:
        text = f"{f.title} {f.description}".lower()
        if any(n in text for n in needles):
            out.append(f)
    return out


# Each control: (id, title, keywords that indicate a FAILURE if present).
# A control passes when no finding matches its failure keywords.
_CONTROLS = [
    ("TLS-DEPRECATED", "Deprecated TLS protocols disabled",
     ("deprecated tls", "sslv2", "sslv3", "tls 1.0", "tls 1.1")),
    ("TLS-CERT", "Valid, trusted TLS certificate",
     ("self-signed", "expired", "certificate not trusted", "hostname mismatch")),
    ("WEB-HEADERS", "HTTP security headers configured",
     ("missing content-security-policy", "missing x-frame-options",
      "missing x-content-type-options", "missing http strict-transport-security")),
    ("WEB-EXPOSURE", "No exposed source, secrets or backups",
     ("exposed .env", "exposed .git", "exposed .svn", "exposed backup",
      "exposed database", "exposed aws", "exposed ssh private")),
    ("SSH-PASSWORD", "SSH key-based authentication enforced",
     ("ssh password authentication",)),
    ("SSH-ROOT", "Direct SSH root login disabled",
     ("permits direct root login",)),
    ("PATCH", "No known-vulnerable software versions",
     ("path traversal", "remote code", "backdoor", "heartbleed",
      "pending package updates")),
    ("SUDO", "No passwordless privilege escalation",
     ("passwordless sudo",)),
    ("EXPOSURE", "No high-risk services exposed",
     ("directory listing", "anonymous ftp", "phpinfo")),
]


def evaluate(findings) -> dict:
    controls = []
    passed = 0
    for cid, title, needles in _CONTROLS:
        hits = _has(findings, *needles)
        ok = len(hits) == 0
        if ok:
            passed += 1
        controls.append({
            "id": cid,
            "title": title,
            "passed": ok,
            "detail": "Compliant" if ok else f"{len(hits)} related finding(s)",
            "evidence": "" if ok else hits[0].title,
        })
    total = len(controls)
    score = round(100 * passed / total) if total else 100
    return {"score": score, "passed": passed, "total": total, "controls": controls}
