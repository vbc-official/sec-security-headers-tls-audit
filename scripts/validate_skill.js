#!/usr/bin/env node
"use strict";

const fs = require("fs");
const path = require("path");

const SKILL_SPEC = {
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
};

function buildTemplate() {
  const tpl = {};
  for (const item of SKILL_SPEC.inputsRequired) {
    tpl[item.field] = "";
  }
  return tpl;
}

function validateInput(payload) {
  const present = [];
  const missing = [];
  for (const item of SKILL_SPEC.inputsRequired) {
    const val = payload[item.field];
    if (val === undefined || val === null || String(val).trim() === "") missing.push(item.field);
    else present.push(item.field);
  }
  const total = SKILL_SPEC.inputsRequired.length;
  const score = total > 0 ? Math.round((present.length / total) * 1000) / 10 : 100;
  return { slug: SKILL_SPEC.slug, ready: missing.length === 0, readinessPercent: score, presentFields: present, missingFields: missing };
}

function renderFullPlaybook(payload) {
  const val = validateInput(payload || {});
  const out = [
    `# Playbook: [${SKILL_SPEC.id}] ${SKILL_SPEC.title}`,
    `Ready: ${val.ready} (${val.readinessPercent}%)`,
    "",
    "## Steps",
  ];
  SKILL_SPEC.workflowSteps.forEach((s, i) => {
    out.push(`${i + 1}. ${s.stepTitle}`);
    s.actions.forEach((a) => out.push(`   - ${a}`));
  });
  out.push("", "## Rules");
  SKILL_SPEC.rules.forEach((r) => out.push(`- ${r}`));
  return out.join("\n");
}

function main() {
  const args = process.argv.slice(2);
  const tplIdx = args.indexOf("--template");
  if (tplIdx !== -1 && args[tplIdx + 1]) {
    const target = path.resolve(args[tplIdx + 1]);
    fs.writeFileSync(target, JSON.stringify(buildTemplate(), null, 2) + "\n", "utf8");
    console.log("Created template:", target);
    return;
  }
  const valIdx = args.indexOf("--validate");
  if (valIdx !== -1 && args[valIdx + 1]) {
    const result = validateInput(JSON.parse(fs.readFileSync(path.resolve(args[valIdx + 1]), "utf8")));
    console.log(JSON.stringify(result, null, 2));
    if (!result.ready) process.exitCode = 2;
    return;
  }
  if (args.includes("--checklist")) {
    SKILL_SPEC.checklist.forEach((item, i) => console.log(`${i + 1}. [ ] ${item}`));
    return;
  }
  console.log(JSON.stringify({
    id: SKILL_SPEC.id,
    slug: SKILL_SPEC.slug,
    title: SKILL_SPEC.title,
    category: SKILL_SPEC.category,
    requiredFields: SKILL_SPEC.inputsRequired.map((x) => x.field),
  }, null, 2));
}

if (require.main === module) {
  main();
}

module.exports = { SKILL_SPEC, buildTemplate, validateInput };
