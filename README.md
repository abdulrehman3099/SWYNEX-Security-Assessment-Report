# SWYNEX Security Assessment Report (Task 4)

## 1. Executive Summary
This final defensive security assessment consolidates findings from authorized local lab exercises conducted during the cybersecurity internship with SWYNEX Technologies. Across local network traffic analysis and local web application testing, five security issues were identified across **Critical**, **High**, and **Medium** severity levels—most notably SQL injection authentication bypass, unreflected/reflected XSS exposure, unencrypted cleartext HTTP traffic, and missing HTTP security headers. Addressing these issues with parameterized queries, context-aware output encoding, TLS/HTTPS enforcement, and defensive response headers significantly reduces attack surface and risk.

## 2. Scope & Methodology
- **Authorized Local Scope:**
  - Live local network packet capture (`lab-capture.pcapng`, 32,560 frames) on the local `Wi-Fi` interface using **Wireshark** and native PowerShell network diagnostics.
  - Local intentionally vulnerable training web application (`lab_app.py`) hosted at `http://127.0.0.1:5000` (testing `GET /` search and `POST /login` authentication).
- **Rules of Engagement:** All testing was performed strictly on local/authorized lab environments with no third-party targets tested and no credentials or sensitive personal data included in the report.
- **Methodology:** Protocol hierarchy inspection, display filtering, endpoint input/auth review, browser DevTools inspection, risk rating, and defensive remediation mapping.

## 3. Consolidated Findings, Risk Ratings & Remediation

### Finding 1: SQL Injection Authentication Bypass
- **Severity / Risk Rating:** Critical
- **Affected Component:** `POST /login` authentication handler (`username` input concatenated directly into SQL query).
- **Evidence:** Submitting `' OR 1=1--` in the `username` field bypassed authentication and returned an authenticated `admin` session (`role: admin`) via `SELECT username, role FROM users WHERE username = '' OR 1=1--'`.
- **Remediation:** Use parameterized queries (`?` bound parameters) for all database lookups, enforce proper credential/password checks, and return generic authentication failure messages.

### Finding 2: Reflected Cross-Site Scripting (XSS)
- **Severity / Risk Rating:** High
- **Affected Component:** `GET /` search endpoint (`q` parameter reflected into HTML response and form attribute).
- **Evidence:** Submitting `<script>alert('XSS')</script>` via `?q=` resulted in unencoded user input appearing in the HTML response/DOM without context-aware output escaping.
- **Remediation:** HTML-encode all user-controlled values rendered into HTML bodies and attributes (e.g., `html.escape`) and validate/sanitize input expectations.

### Finding 3: Unencrypted HTTP Traffic (Cleartext Exposure)
- **Severity / Risk Rating:** Medium
- **Affected Component:** Unencrypted HTTP traffic over TCP (`http://example.com` test traffic and 2,193 HTTP packets / 6.7% of the 32,560-packet capture).
- **Evidence:** Wireshark `http` display filter and `Protocol Hierarchy` statistics showed cleartext HTTP requests/responses alongside `200 OK` responses without transport encryption.
- **Remediation:** Enforce HTTPS/TLS across services, redirect HTTP (`port 80`) to HTTPS (`port 443`), and enable HSTS where appropriate.

### Finding 4: Missing HTTP Security Headers
- **Severity / Risk Rating:** Medium
- **Affected Component:** HTTP responses served by the local web lab (`http://127.0.0.1:5000`).
- **Evidence:** Browser DevTools `Network` tab header review showed missing `Content-Security-Policy`, `X-Frame-Options`, and `X-Content-Type-Options` headers.
- **Remediation:** Configure a restrictive `Content-Security-Policy`, `X-Frame-Options: DENY` (or `SAMEORIGIN`), and `X-Content-Type-Options: nosniff` on responses.

### Finding 5: Local Broadcast / Discovery Exposure & Unbaselined Background Traffic
- **Severity / Risk Rating:** Low to Medium
- **Affected Component:** Local network interface (`Wi-Fi`) traffic including NetBIOS/SMB/Browser (1 packet each), mDNS (2 packets), QUIC IETF (1,389 packets), and DNS (219 packets) out of 32,560 frames.
- **Evidence:** Wireshark `Protocol Hierarchy` breakdown confirmed legacy local discovery packets and mixed background UDP/TCP traffic during the capture window.
- **Remediation:** Disable unnecessary legacy discovery/file-sharing protocols on non-required interfaces, segment untrusted networks, and baseline normal DNS/outbound traffic.
