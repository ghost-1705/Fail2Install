# Presentation Outline: Fail2Install — When Availability Becomes a Backdoor

**Presentation Duration:** 8–12 Minutes (Target: 10 minutes delivery + Q&A buffer)  
**Slide Count:** 11 Slides  
**Target Audience:** Academic Evaluation Committee, Security Engineering Teams, or SOC / Infrastructure Leadership  

---

## Pacing & Structure Overview

| Section | Slides | Target Time |
| :--- | :--- | :--- |
| Opening, Context & Impact | Slides 1–3 | ~2.5 minutes |
| Root Cause & Attack Mechanics | Slides 4–6 | ~3.0 minutes |
| The Second Vulnerability (`019`) & Kill Chain | Slides 7–8 | ~2.0 minutes |
| Remediation, Detection & Lessons Learned | Slides 9–11 | ~2.5 minutes |

---

## Slide-by-Slide Outline

### Slide 1: Title Slide — *Fail2Install: When Availability Becomes a Backdoor*
- **Time:** 0:00 – 0:30 (30 sec)
- **Visual:** Clean title graphic showing a database availability error symbol unlocking a padlock on `/core/install.php`.
- **Key Talking Points:**
  - Introduce the two November 2026 Drupal Core vulnerabilities: `CVE-2026-132165` (`SA-CORE-2026-017`) and `CVE-2026-136716` (`SA-CORE-2026-019`).
  - State presenter name, affiliation/course, and date (November 2026).
  - Anchor the core thesis immediately: *When a security gate interprets transient database or TCP exhaustion as "site not installed," availability failures become an unauthenticated backdoor.*

---

### Slide 2: Executive Context & Rapid Escalation Timeline
- **Time:** 0:30 – 1:30 (60 sec)
- **Visual:** Horizontal timeline from Nov 18 to Nov 30, 2026.
- **Key Talking Points:**
  - **Nov 18, 2026:** `SA-CORE-2026-017` (`CVE-2026-132165`) published — Drupal Risk **18/25**, CVSS **9.8 Critical** (discovered by Anthropic OSS Scanner; exhaustion mechanics researched by Searchlight Cyber).
  - **Nov 19, 2026:** Active exploitation observed in the wild (< 24 hours post-disclosure).
  - **Nov 24, 2026:** Added to **CISA KEV** (Due Date: Nov 27).
  - **Nov 25, 2026:** Follow-up `SA-CORE-2026-019` (`CVE-2026-136716`, Risk **21/25**, CVSS **9.8**) issued to close incomplete-state bypasses; added to CISA KEV Nov 27 (Due Date: Nov 30).
  - Scope: Drupal Core `10.6.x` (`< 10.6.23`), `11.3.x` (`< 11.3.23`), `11.4.x` (`< 11.4.14`), plus unpatched EOL branches (`8.9`, `9.x`).

---

### Slide 3: The Core Architectural Flaw — Fail-Open vs. Fail-Closed
- **Time:** 1:30 – 2:30 (60 sec)
- **Visual:** Side-by-side decision-tree comparison: *Fail-Closed (`HTTP 503`)* vs. *Fail-Open (Reopen Installer)*.
- **Key Talking Points:**
  - Every request to `/core/install.php` must answer one security-critical question: *"Is this site already installed?"*
  - **Fail-Closed Principle:** If the database check fails due to timeout or connection refusal, assume the site exists and **deny access** (`503`).
  - **Drupal's Fail-Open Error:** Conflated *"Cannot connect to database"* with *"Database is empty / site not installed."*
  - Emphasize the primary engineering takeaway: **Availability errors must never become permissive security trust decisions.**

---

### Slide 4: Inside Fail2Install — The `FAIL → FAIL → SUCCESS` Pattern
- **Time:** 2:30 – 3:30 (60 sec)
- **Visual:** Three-step state diagram (`Check 1: FAIL` → `Check 2: FAIL` → `Check 3: SUCCESS`).
- **Key Talking Points:**
  - During a single request to `core/install.php` (`install.core.inc`), Drupal performs sequential bootstrap and installation checks.
  - **FAIL 1 & FAIL 2:** Attacker-induced starvation breaks early database verification checks, skipping `AlreadyInstalledException`.
  - **SUCCESS:** Transient resource pressure clears milliseconds later; a subsequent DB check connects cleanly.
  - Explain how this race window exposes the live interactive setup wizard to an unauthenticated remote visitor.

---

### Slide 5: Attack Techniques — Weaponizing System & Database Limits
- **Time:** 3:30 – 4:30 (60 sec)
- **Visual:** Two-column stack diagram showing **Database Connection Exhaustion** vs. **OS/Network Socket Exhaustion**.
- **Key Talking Points:**
  - **Technique A — DB Connection Exhaustion (`max_connections`):**
    - Saturate MySQL (`151` default) or PostgreSQL (`100` default) connections via concurrent bursts to dynamic public pages.
  - **Technique B — TCP Source Port & FD Exhaustion (`EADDRNOTAVAIL` / `EMFILE`):**
    - Short-lived PHP-FPM TCP connections to `127.0.0.1:3306` churn Linux's `~28k` ephemeral ports into 60s `TIME_WAIT` buckets, or exhaust `RLIMIT_NOFILE`.
    - Highlight why TCP port exhaustion bypasses DB `max_connections` headroom because contention happens inside the *web server's OS networking stack*.

---

### Slide 6: Full Kill Chain & MITRE ATT&CK Mapping
- **Time:** 4:30 – 5:30 (60 sec)
- **Visual:** Left-to-right kill-chain pipeline annotated with ATT&CK Technique IDs.
- **Key Talking Points:**
  - **Reconnaissance (`T1595.002`):** Scan `/core/install.php` & `PATH_INFO` variants.
  - **Exhaustion Enabler (`T1499.003`):** Induce transient DB/port contention.
  - **Initial Access (`T1190`):** Bypass installer guard (`017` fail-open or `019` incomplete state).
  - **Persistence & PrivEsc (`T1505.003` / `T1098`):** Drop SQLite DB file at `sites/default/files/*.php` with PHP payload in Site Name, or hijack **UID 1** super-admin.
  - **Execution (`T1059.004`):** Request dropped `.php` SQLite file → full pre-auth RCE.

---

### Slide 7: Why the First Patch Wasn't Enough (`CVE-2026-136716` / `SA-CORE-2026-019`)
- **Time:** 5:30 – 6:45 (75 sec)
- **Visual:** State-table diagram showing `install_task` (`'done'` vs. incomplete task string) and `system_post_update_mark_installation_finished()`.
- **Key Talking Points:**
  - `SA-CORE-2026-017` hardened transient DB error handling—yet patched production sites continued suffering unauthenticated takeovers.
  - **Root Cause (`CWE-754`):** Sites built via scripted deployments, migrations, or interrupted setups retained `install_task != 'done'` (or lingering `install_session_token`).
  - Forceful browsing directly to `/core/install.php` resumed the unfinished setup workflow and hijacked **UID 1**.
  - **Critical Operational Lesson:** Replacing PHP code alone fails—administrators MUST run `drush updatedb` / `update.php` to repair persisted database state.

---

### Slide 8: Immediate Perimeter Mitigation — NGINX & Apache Pitfalls
- **Time:** 6:45 – 7:45 (60 sec)
- **Visual:** Code-diff highlight contrasting **Vulnerable** (`location = /core/install.php`) vs. **Safe** (`location ^~ /core/install.php`).
- **Key Talking Points:**
  - Emphasize that **blocking `/core/install.php` at the web server layer neutralizes BOTH vulnerabilities immediately**.
  - **Why `location =` Fails on NGINX:** `/core/install.php/bypass` misses exact match and executes via `location ~ \.php$` (`fastcgi_split_path_info`).
  - **Safe NGINX Rule:** `location ^~ /core/install.php { deny all; return 403; }` + case-insensitive regex + block PHP in `sites/*/files/`.
  - **Safe Apache Rule:** VirtualHost `<LocationMatch "(?i)^/+(core/)?install\.php(/|$)"> Require all denied </LocationMatch>` (survives Composer updates that overwrite `.htaccess`).

---

### Slide 9: Complete Remediation & Hardening Checklist
- **Time:** 7:45 – 8:30 (45 sec)
- **Visual:** Four-step checklist with verification commands.
- **Key Talking Points:**
  1. **Patch Core:** `10.6.23+`, `11.3.23+`, or `11.4.14+`.
  2. **Fix DB State:** Run `drush updatedb -y` and verify `drush state:get install_task` returns `'done'`.
  3. **Lock Permissions & Drivers:** `settings.php` read-only (`0440`/`0444`), disable unused `pdo_sqlite`, switch local DB connections to Unix domain sockets.
  4. **Verify Blocks:** Test `/core/install.php`, `/core/install.php/bypass`, and `/CORE/INSTALL.PHP` with `curl -I` → must return `403`/`404`.

---

### Slide 10: Detection, Monitoring & Compromise Triage
- **Time:** 8:30 – 9:15 (45 sec)
- **Visual:** SOC triage dashboard card highlighting high-signal IoCs.
- **Key Talking Points:**
  - **Web Logs:** Hunt any `200`/`302`/`500` on `install.php*` (including `PATH_INFO`), preceded by concurrency spikes.
  - **Infrastructure Logs:** Correlate `Too many connections`, `EMFILE`, or `EADDRNOTAVAIL` errors with installer requests.
  - **Account & File Integrity:** Audit **UID 1** email/password/login timestamps, unexpected admin roles, and `.php`/`.sqlite` artifacts in `sites/*/files/`.

---

### Slide 11: Core Lessons Learned & Conclusion
- **Time:** 9:15 – 10:00 (45 sec)
- **Visual:** Three bold engineering pillars (*Fail Closed*, *Stateful Patch Verification*, *Perimeter Defense-in-Depth*).
- **Key Talking Points:**
  1. **Never Couple Availability Errors to Permissive Fallbacks:** Transient DB/network errors must yield `503`, never `"uninstalled"`.
  2. **Include OS & DB Limits in App Threat Models:** Ephemeral TCP ports and connection pools can trigger application security bypasses.
  3. **Perimeter Defense Eliminates Entire Vulnerability Classes:** Sites that blocked `/core/install.php` at the web server were immune to **both** CVEs before patches even shipped.
  - **Closing Prompt:** Open floor for technical Q&A (2 minutes remaining in 12-minute slot).
