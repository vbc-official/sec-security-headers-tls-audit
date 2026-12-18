---
name: sec-security-headers-tls-audit
description: >-
  Use when: Hardening a web application, CDN (Cloudflare/CloudFront), or reverse proxy (Nginx/Caddy/ALB) before launch. Audits and configures HTTP security response headers (CSP, HSTS, X-Frame-Options, Referrer-Policy, Permissions-Policy) and modern TLS 1.2/1.3 cipher suites at the edge and application layer. Produces: Hardened TLS 1.2/1.3 load-balancer/proxy configuration. | Kích hoạt khi cần: Kiểm toán HTTP Security Headers, HSTS và bộ mã hóa TLS - Kiểm tra và cấu hình HTTP security header (CSP, HSTS, X-Frame-Options, Referrer-Policy, Permissions-Policy) cùng bộ mã hóa TLS 1.2/1.3 hiện đại tại lớp biên và ứng dụng..
---

# Auditing HTTP Security Headers, HSTS, and TLS Cipher Suites (Kiểm toán HTTP Security Headers, HSTS và bộ mã hóa TLS)

> **Language Rule / Quy tắc ngôn ngữ:** Respond in the user's language (English or Vietnamese) or bilingually when requested.
> **Category / Danh mục:** Cybersecurity & AppSec | **Repository:** `vbc-official/sec-security-headers-tls-audit`
> **VI Summary:** Kiểm tra và cấu hình HTTP security header (CSP, HSTS, X-Frame-Options, Referrer-Policy, Permissions-Policy) cùng bộ mã hóa TLS 1.2/1.3 hiện đại tại lớp biên và ứng dụng.

## 1. When to Use / Khi nào kích hoạt
- Hardening a web application, CDN (Cloudflare/CloudFront), or reverse proxy (Nginx/Caddy/ALB) before launch.
- Resolving penetration test or Observatory/SSL Labs findings for weak TLS ciphers or missing CSP/HSTS headers.
- Deploying a strict nonce-based Content Security Policy (CSP) to neutralize XSS impact.

## 2. Core Principles & Standards / Nguyên tắc & Tiêu chuẩn
- Disable legacy protocols (SSLv3, TLS 1.0, TLS 1.1) and weak ciphers (RC4, 3DES, CBC/SHA1, RSA key exchange); prefer TLS 1.3 and AEAD ECDHE suites.
- Deploy a strict Content Security Policy (nonce- or hash-based `script-src`) rather than `unsafe-inline` or `unsafe-eval`.
- Enforce HTTPS everywhere via `Strict-Transport-Security` (HSTS) with `max-age >= 31536000` and `includeSubDomains`.

## 3. Required Inputs / Dữ liệu đầu vào
| Input Field | Requirement & Format |
| :--- | :--- |
| **Target Domains & Endpoints** | Public web origins, API domains, and CDN/load-balancer termination points. |
| **Third-Party Integrations** | Required external script, style, font, image, and iframe origins (e.g., Stripe, analytics). |
| **Proxy / Framework Config** | Nginx, Caddy, Cloudflare Transform Rules, or Next.js/Express middleware. |
| **Client Compatibility** | Minimum supported browser/OS versions. |

## 4. Step-by-Step Workflow / Quy trình thực hiện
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

## 5. Rules, Formulas & Guardrails / Quy tắc kiểm soát
- HSTS Minimum: `max-age=31536000; includeSubDomains` (1 year).
- Forbidden TLS Versions: SSL 2.0, SSL 3.0, TLS 1.0, TLS 1.1.
- CSP Baseline: `default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; upgrade-insecure-requests;`.

## 6. Common Pitfalls & Verification Checklist / Lỗi thường gặp & Checklist nghiệm thu
### Common Pitfalls to Avoid
- [!] Adding `preload` to HSTS before confirming internal or legacy subdomains have valid HTTPS certificates.
- [!] Using `script-src 'self' 'unsafe-inline'`, which provides almost zero XSS protection.
- [!] Applying security headers only in the app framework while Nginx/CDN error pages or static files omit them.

### Verification Checklist
- [ ] Hardened TLS 1.2/1.3 load-balancer/proxy configuration.
- [ ] Complete HTTP security headers middleware/config (HSTS, nosniff, Referrer-Policy, Permissions-Policy, frame-ancestors).
- [ ] Strict nonce-based CSP (Report-Only -> Enforced rollout plan).
- [ ] Verification output from curl/header inspection and `testssl.sh`.
