#!/usr/bin/env python3
"""Python runner and input validator for sec-security-headers-tls-audit."""

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, List

SKILL_SPEC: Dict[str, Any] = json.loads(r"""{
  "id": "168",
  "slug": "sec-security-headers-tls-audit",
  "title": "Auditing HTTP Security Headers, HSTS, and TLS Cipher Suites",
  "description": "Audits and configures HTTP security response headers (CSP, HSTS, X-Frame-Options, Referrer-Policy, Permissions-Policy) and modern TLS 1.2/1.3 cipher suites at the edge and application layer.",
  "category": "Cybersecurity & AppSec",
  "language": "en",
  "nd30Compliant": false,
  "inputsRequired": [
    {
      "field": "Target Domains & Endpoints",
      "detail": "Public web origins, API domains, and CDN/load-balancer termination points."
    },
    {
      "field": "Third-Party Integrations",
      "detail": "Required external script, style, font, image, and iframe origins (e.g., Stripe, analytics)."
    },
    {
      "field": "Proxy / Framework Config",
      "detail": "Nginx, Caddy, Cloudflare Transform Rules, or Next.js/Express middleware."
    },
    {
      "field": "Client Compatibility",
      "detail": "Minimum supported browser/OS versions."
    }
  ],
  "workflowSteps": [
    {
      "stepTitle": "Audit and Harden TLS Configuration",
      "actions": [
        "Configure minimum protocol version to TLS 1.2 (prefer TLS 1.3) with ECDHE-ECDSA/RSA AES-GCM and ChaCha20-Poly1305 ciphers.",
        "Enable OCSP stapling and HTTP-to-HTTPS 301 permanent redirects on all listeners."
      ]
    },
    {
      "stepTitle": "Configure Core Security Response Headers",
      "actions": [
        "Set `Strict-Transport-Security: max-age=31536000; includeSubDomains` (add `preload` only after verifying all subdomains support HTTPS).",
        "Set `X-Content-Type-Options: nosniff`, `Referrer-Policy: strict-origin-when-cross-origin`, and `Permissions-Policy` disabling unused hardware APIs."
      ]
    },
    {
      "stepTitle": "Build and Roll Out Content Security Policy (CSP)",
      "actions": [
        "Craft a strict CSP using per-request cryptographic nonces (`script-src 'nonce-...' 'strict-dynamic'`) and `object-src 'none'; base-uri 'self'; frame-ancestors 'none'`.",
        "Deploy initially with `Content-Security-Policy-Report-Only` + `report-to` endpoint to catch legitimate asset breaks before enforcing."
      ]
    },
    {
      "stepTitle": "Protect Against Clickjacking and Cross-Origin Leaks",
      "actions": [
        "Use CSP `frame-ancestors 'none'` (or explicit allowlist) alongside `X-Frame-Options: DENY` for legacy browser coverage.",
        "Add `Cross-Origin-Opener-Policy: same-origin` where appropriate to isolate browsing contexts."
      ]
    },
    {
      "stepTitle": "Verify Headers and TLS Grade",
      "actions": [
        "Inspect live response headers across HTML, API JSON, and static/error pages (404/500 responses often miss headers).",
        "Verify TLS configuration with `testssl.sh` or SSL Labs to confirm A/A+ rating with zero weak ciphers."
      ]
    }
  ],
  "rules": [
    "HSTS Minimum: `max-age=31536000; includeSubDomains` (1 year).",
    "Forbidden TLS Versions: SSL 2.0, SSL 3.0, TLS 1.0, TLS 1.1.",
    "CSP Baseline: `default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; upgrade-insecure-requests;`."
  ],
  "pitfalls": [
    "Adding `preload` to HSTS before confirming internal or legacy subdomains have valid HTTPS certificates.",
    "Using `script-src 'self' 'unsafe-inline'`, which provides almost zero XSS protection.",
    "Applying security headers only in the app framework while Nginx/CDN error pages or static files omit them."
  ],
  "checklist": [
    "Hardened TLS 1.2/1.3 load-balancer/proxy configuration.",
    "Complete HTTP security headers middleware/config (HSTS, nosniff, Referrer-Policy, Permissions-Policy, frame-ancestors).",
    "Strict nonce-based CSP (Report-Only -> Enforced rollout plan).",
    "Verification output from curl/header inspection and `testssl.sh`."
  ]
}""")


def build_template() -> Dict[str, str]:
    """Create starter JSON keyed by every required field."""
    return {item["field"]: "" for item in SKILL_SPEC["inputsRequired"]}


def validate_payload(payload: Dict[str, Any]) -> Dict[str, Any]:
    """Validate input JSON against required fields."""
    missing: List[str] = []
    present: List[str] = []
    for item in SKILL_SPEC["inputsRequired"]:
        field = item["field"]
        val = payload.get(field)
        if val is None or (isinstance(val, str) and not val.strip()):
            missing.append(field)
        else:
            present.append(field)
    total = len(SKILL_SPEC["inputsRequired"])
    score = round((len(present) / total) * 100, 1) if total else 100.0
    return {
        "skill": SKILL_SPEC["slug"],
        "ready": len(missing) == 0,
        "readinessPercent": score,
        "presentFields": present,
        "missingFields": missing,
    }


def render_runbook(payload: Dict[str, Any]) -> str:
    """Render structured Markdown runbook from supplied inputs."""
    lines = [
        f"# Runbook: [{SKILL_SPEC['id']}] {SKILL_SPEC['title']}",
        f"- Category: {SKILL_SPEC['category']}",
        "",
        "## Provided Inputs",
    ]
    for item in SKILL_SPEC["inputsRequired"]:
        field = item["field"]
        lines.append(f"- **{field}**: {payload.get(field, '<missing>')}")
    lines.append("")
    lines.append("## Workflow Steps")
    for idx, step in enumerate(SKILL_SPEC["workflowSteps"], start=1):
        lines.append(f"{idx}. **{step['stepTitle']}**")
        for act in step["actions"]:
            lines.append(f"   - {act}")
    lines.append("")
    lines.append("## Checklist")
    for chk in SKILL_SPEC["checklist"]:
        lines.append(f"- [ ] {chk}")
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description=f"Runner for {SKILL_SPEC['slug']}")
    parser.add_argument("--info", action="store_true")
    parser.add_argument("--checklist", action="store_true")
    parser.add_argument("--template", metavar="FILE")
    parser.add_argument("--validate", metavar="FILE")
    parser.add_argument("--runbook", metavar="FILE")
    args = parser.parse_args()

    if args.template:
        out_path = Path(args.template)
        out_path.write_text(json.dumps(build_template(), indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        print(f"Wrote starter input template to {out_path}")
        return 0
    if args.validate:
        data = json.loads(Path(args.validate).read_text(encoding="utf-8"))
        report = validate_payload(data)
        print(json.dumps(report, indent=2, ensure_ascii=False))
        return 0 if report["ready"] else 2
    if args.runbook:
        data = json.loads(Path(args.runbook).read_text(encoding="utf-8"))
        print(render_runbook(data))
        return 0
    if args.checklist:
        for idx, chk in enumerate(SKILL_SPEC["checklist"], start=1):
            print(f"{idx}. [ ] {chk}")
        return 0

    print(json.dumps({
        "id": SKILL_SPEC["id"],
        "slug": SKILL_SPEC["slug"],
        "title": SKILL_SPEC["title"],
        "category": SKILL_SPEC["category"],
        "requiredInputCount": len(SKILL_SPEC["inputsRequired"]),
        "workflowStepCount": len(SKILL_SPEC["workflowSteps"]),
    }, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
