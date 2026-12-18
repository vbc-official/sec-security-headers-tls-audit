# Auditing HTTP Security Headers, HSTS, and TLS Cipher Suites (Kiểm toán HTTP Security Headers, HSTS và bộ mã hóa TLS)

> **Category / Danh mục:** Cybersecurity & AppSec | **Repository:** `vbc-official/sec-security-headers-tls-audit` | **License:** MIT

- **EN:** Audits and configures HTTP security response headers (CSP, HSTS, X-Frame-Options, Referrer-Policy, Permissions-Policy) and modern TLS 1.2/1.3 cipher suites at the edge and application layer.
- **VI:** **Kiểm toán HTTP Security Headers, HSTS và bộ mã hóa TLS** - Kiểm tra và cấu hình HTTP security header (CSP, HSTS, X-Frame-Options, Referrer-Policy, Permissions-Policy) cùng bộ mã hóa TLS 1.2/1.3 hiện đại tại lớp biên và ứng dụng.

---

## 1. Overview & Core Capabilities / Tổng quan & Chức năng

This bilingual SEO skill equips AI agents and practitioners with a complete, repeatable execution workflow for **Auditing HTTP Security Headers, HSTS, and TLS Cipher Suites** (**Kiểm toán HTTP Security Headers, HSTS và bộ mã hóa TLS**):
1. **Input Schema Enforcement / Kiểm tra đầu vào:** Validates 4 required input fields before execution begins.
2. **Structured 5-Step Workflow / Quy trình 5 bước chuẩn:** Guides execution from discovery and standards checks through final deliverable generation.
3. **Guardrails & Quality Gate / Kiểm soát chất lượng:** Enforces domain rules, highlights common failure modes, and provides a 4-item verification checklist.

## 2. When to Use & Sample Prompts / Khi nào sử dụng & Câu lệnh mẫu

- Hardening a web application, CDN (Cloudflare/CloudFront), or reverse proxy (Nginx/Caddy/ALB) before launch.
- Resolving penetration test or Observatory/SSL Labs findings for weak TLS ciphers or missing CSP/HSTS headers.
- Deploying a strict nonce-based Content Security Policy (CSP) to neutralize XSS impact.

**Sample Prompts (EN / VI):**
- *"Use `sec-security-headers-tls-audit` to execute Auditing HTTP Security Headers, HSTS, and TLS Cipher Suites for my current project."*
- *"Áp dụng skill `sec-security-headers-tls-audit` (Kiểm toán HTTP Security Headers, HSTS và bộ mã hóa TLS) cho dự án hiện tại và xuất checklist nghiệm thu."*
- *"Generate the required input template and verification checklist for Auditing HTTP Security Headers, HSTS, and TLS Cipher Suites."*

## 3. Core Principles & Standards / Nguyên tắc & Tiêu chuẩn

- Disable legacy protocols (SSLv3, TLS 1.0, TLS 1.1) and weak ciphers (RC4, 3DES, CBC/SHA1, RSA key exchange); prefer TLS 1.3 and AEAD ECDHE suites.
- Deploy a strict Content Security Policy (nonce- or hash-based `script-src`) rather than `unsafe-inline` or `unsafe-eval`.
- Enforce HTTPS everywhere via `Strict-Transport-Security` (HSTS) with `max-age >= 31536000` and `includeSubDomains`.

## 4. Required Inputs / Dữ liệu đầu vào

| Input Field | Requirement & Format |
| :--- | :--- |
| **Target Domains & Endpoints** | Public web origins, API domains, and CDN/load-balancer termination points. |
| **Third-Party Integrations** | Required external script, style, font, image, and iframe origins (e.g., Stripe, analytics). |
| **Proxy / Framework Config** | Nginx, Caddy, Cloudflare Transform Rules, or Next.js/Express middleware. |
| **Client Compatibility** | Minimum supported browser/OS versions. |

**Sample JSON Payload (`input.json`):**
```json
{
  "Target Domains & Endpoints": "<Public web origins, API domains, and CDN/load-ba>",
  "Third-Party Integrations": "<Required external script, style, font, image, an>",
  "Proxy / Framework Config": "<Nginx, Caddy, Cloudflare Transform Rules, or Nex>",
  "Client Compatibility": "<Minimum supported browser/OS versions.>"
}
```

## 5. Step-by-Step Workflow / Quy trình thực hiện từng bước

### Step 1: Audit and Harden TLS Configuration
  - Configure minimum protocol version to TLS 1.2 (prefer TLS 1.3) with ECDHE-ECDSA/RSA AES-GCM and ChaCha20-Poly1305 ciphers.
  - Enable OCSP stapling and HTTP-to-HTTPS 301 permanent redirects on all listeners.

### Step 2: Configure Core Security Response Headers
  - Set `Strict-Transport-Security: max-age=31536000; includeSubDomains` (add `preload` only after verifying all subdomains support HTTPS).
  - Set `X-Content-Type-Options: nosniff`, `Referrer-Policy: strict-origin-when-cross-origin`, and `Permissions-Policy` disabling unused hardware APIs.

### Step 3: Build and Roll Out Content Security Policy (CSP)
  - Craft a strict CSP using per-request cryptographic nonces (`script-src 'nonce-...' 'strict-dynamic'`) and `object-src 'none'; base-uri 'self'; frame-ancestors 'none'`.
  - Deploy initially with `Content-Security-Policy-Report-Only` + `report-to` endpoint to catch legitimate asset breaks before enforcing.

### Step 4: Protect Against Clickjacking and Cross-Origin Leaks
  - Use CSP `frame-ancestors 'none'` (or explicit allowlist) alongside `X-Frame-Options: DENY` for legacy browser coverage.
  - Add `Cross-Origin-Opener-Policy: same-origin` where appropriate to isolate browsing contexts.

### Step 5: Verify Headers and TLS Grade
  - Inspect live response headers across HTML, API JSON, and static/error pages (404/500 responses often miss headers).
  - Verify TLS configuration with `testssl.sh` or SSL Labs to confirm A/A+ rating with zero weak ciphers.

## 6. Rules, Formulas & Guardrails / Quy tắc & Định mức kiểm soát

- HSTS Minimum: `max-age=31536000; includeSubDomains` (1 year).
- Forbidden TLS Versions: SSL 2.0, SSL 3.0, TLS 1.0, TLS 1.1.
- CSP Baseline: `default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; upgrade-insecure-requests;`.

## 7. Common Pitfalls & Verification Checklist / Lỗi thường gặp & Checklist nghiệm thu

### Common Pitfalls to Avoid
- [!] Adding `preload` to HSTS before confirming internal or legacy subdomains have valid HTTPS certificates.
- [!] Using `script-src 'self' 'unsafe-inline'`, which provides almost zero XSS protection.
- [!] Applying security headers only in the app framework while Nginx/CDN error pages or static files omit them.

### Verification Checklist
- [ ] Hardened TLS 1.2/1.3 load-balancer/proxy configuration.
- [ ] Complete HTTP security headers middleware/config (HSTS, nosniff, Referrer-Policy, Permissions-Policy, frame-ancestors).
- [ ] Strict nonce-based CSP (Report-Only -> Enforced rollout plan).
- [ ] Verification output from curl/header inspection and `testssl.sh`.

## 8. Installation & Repository Layout / Hướng dẫn Cài đặt & Cấu trúc Kho

### Quick Install / Cài đặt nhanh
```bash
git clone https://github.com/vbc-official/sec-security-headers-tls-audit.git
```

- **Antigravity Plugin:** Copy this repository into `%USERPROFILE%\.gemini\config\plugins\sec-security-headers-tls-audit` (Windows) or `~/.gemini/config/plugins/sec-security-headers-tls-audit` (macOS/Linux).
- **Standalone Skill (Antigravity / Claude Code / Codex / Cursor / Gemini CLI):** Copy `skills/sec-security-headers-tls-audit/` into `.agents/skills/sec-security-headers-tls-audit` or `.claude/skills/sec-security-headers-tls-audit`.

### Repository Layout / Cấu trúc tệp
```text
sec-security-headers-tls-audit/
├── SKILL.md                              # Bilingual EN/VI agent instruction specification
├── skills/sec-security-headers-tls-audit/SKILL.md         # Plugin-compatible skill path
├── plugin.json                           # Antigravity plugin manifest
├── README.md                             # Bilingual EN/VI user & SEO guide
└── assets/icon.svg
```

## License / Giấy phép

MIT License - Copyright (c) 2026 Vietnam Enterprise Community Development Co., Ltd. (VBC).
