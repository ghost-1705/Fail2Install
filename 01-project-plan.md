# Project Plan: Fail2Install — When Availability Becomes a Backdoor

**Project Code:** SEC-RES-2026-DRUPAL-F2I  
**Target Vulnerabilities:** CVE-2026-132165 (`SA-CORE-2026-017`) & CVE-2026-136716 (`SA-CORE-2026-019`)  
**Research Classification:** Vulnerability Analysis, Defensive Engineering & Incident Readiness  
**Submission Target:** University Cybersecurity Capstone / Enterprise Security Architecture Review  
**Date:** November 29, 2026  

---

## 1. Project Title

**Fail2Install: When Availability Becomes a Backdoor — Root-Cause Analysis, Patch-Gap Evaluation, and Defensive Engineering for Drupal Installer Bypass Vulnerabilities (`CVE-2026-132165` & `CVE-2026-136716`)**

---

## 2. Executive Background & Problem Statement

Modern web applications enforce strict boundaries between installation/provisioning workflows and live production operation. In November 2026, two consecutive Critical/Highly Critical security advisories in Drupal Core—**SA-CORE-2026-017** (`CVE-2026-132165`, dubbed **"Fail2Install"**) and **SA-CORE-2026-019** (`CVE-2026-136716`)—demonstrated a profound architectural failure mode: **coupling availability errors directly to security-critical trust decisions**.

By inducing transient database or system resource exhaustion, unauthenticated attackers could force Drupal's bootstrap checks to fail and fall back to treating a live production site as uninstalled (**fail-open behavior**). One week later, active in-the-wild exploitation revealed that sites left in incomplete or unusual installation states remained exposed even after initial patching (`SA-CORE-2026-017`), necessitating an emergency second patch and database state remediation (`SA-CORE-2026-019`). Both vulnerabilities were rapidly added to CISA's Known Exploited Vulnerabilities (KEV) catalog.

This research project systematically investigates both flaws, analyzes the defensive engineering lessons of fail-open vs. fail-closed design, and produces actionable, production-ready mitigation, detection, and hardening artifacts.

---

## 3. Project Objectives

1. **Architectural Root-Cause Analysis:** Deconstruct the exact initialization, exception-handling, and installation-state verification pathways in Drupal Core (`core/install.php`, `core/includes/install.core.inc`) that allowed transient availability failures (`CVE-2026-132165`) and persisted incomplete state markers (`CVE-2026-136716`) to bypass authentication.
2. **Infrastructure Exhaustion Modeling (Conceptual):** Examine how infrastructure-level resource constraints—specifically database connection limits (`max_connections`), TCP ephemeral source port exhaustion (`TIME_WAIT` saturation / `EADDRNOTAVAIL`), and file descriptor exhaustion (`EMFILE`)—can act as security bypass primitives without requiring memory corruption or authentication.
3. **Patch-Gap & Remediation Lifecycle Evaluation:** Analyze why the initial `SA-CORE-2026-017` code patch was insufficient for certain real-world production deployments and evaluate why `SA-CORE-2026-019` required coupled database schema/state updates (`system_post_update_mark_installation_finished()`).
4. **Operational Defense & Hardening:** Deliver verified, production-safe web server configurations (NGINX and Apache), Drupal configuration hardening checklists, and verification procedures capable of preventing installer exposure regardless of application-layer state bugs.
5. **Detection & Forensic Readiness:** Establish concrete Indicators of Compromise (IoCs), MITRE ATT&CK kill-chain mappings, and log/database audit queries enabling Security Operations Centers (SOCs) and system administrators to detect attempted or successful exploitation.
6. **Knowledge Transfer:** Synthesize findings into a concise executive/academic presentation suitable for technical leadership and peer review.

---

## 4. Project Scope

### 4.1 In-Scope
- **Software Versions Analyzed:**
  - Drupal Core `10.6.x` (prior to `10.6.22` and `10.6.23`)
  - Drupal Core `11.3.x` (prior to `11.3.22` and `11.3.23`)
  - Drupal Core `11.4.x` (prior to `11.4.13` and `11.4.14`)
  - Architectural comparison of legacy/EOL branches (`8.9`, `9.x`, `10.0–10.5`, `11.0–11.2`)
- **Infrastructure & Stack Context:**
  - Reverse-proxy and web-server layers (NGINX + PHP-FPM, Apache HTTP Server with `mod_php` / `mod_proxy_fcgi`)
  - Database backends (MySQL/MariaDB, PostgreSQL, and SQLite installer interactions)
  - Operating system socket/descriptor limits (Linux ephemeral ports, `RLIMIT_NOFILE`)
- **Defensive Domains:**
  - Code-level state-machine review (static review of advisories and Drupal state semantics)
  - Isolated local lab validation of defensive rules (verifying HTTP `403`/`404` blocks, PATH_INFO handling, and Drush state queries)
  - MITRE ATT&CK mapping, detection engineering, and incident triage methodology

### 4.2 Out-of-Scope
- **Weaponized Exploit Development:** Creating, distributing, or executing functional exploit code, automated DoS/exhaustion generators, or RCE payloads.
- **Unauthorized Testing:** Scanning, probing, or interacting with any live third-party or internet-facing Drupal instances not owned and explicitly isolated within the researcher's offline laboratory.
- **Third-Party Contributed Modules:** Vulnerabilities in non-core Drupal contributed modules or themes unrelated to `core/install.php` and `SA-CORE-2026-017` / `SA-CORE-2026-019`.
- **Drupal 7 Legacy Installer:** Drupal 7 does not share the modern Symfony/Drupal 8+ `core/install.php` state architecture affected by `SA-CORE-2026-017` and `SA-CORE-2026-019` (addressed only briefly for scope clarification).

---

## 5. Research Methodology

This project follows a structured **four-phase defensive vulnerability research methodology**:

1. **Phase 1 — Open-Source Intelligence (OSINT) & Advisory Synthesis:**
   - Triangulate authoritative disclosures from the Drupal Security Team (`SA-CORE-2026-017`, `SA-CORE-2026-019`), CISA KEV entries, NVD/CVE records (`CVE-2026-132165`, `CVE-2026-136716`), and public security research (Searchlight Cyber, Anthropic OSS Scanner disclosure notes).
   - Construct an exact timeline of disclosure, active exploitation onset, KEV inclusion, and patch iterations.
2. **Phase 2 — Architectural & Conceptual Flow Modeling:**
   - Analyze Drupal's installer bootstrap sequence, exception classes, and `install_task` state persistence model.
   - Compare **Fail-Open** vs. **Fail-Closed** state transitions and model the conceptual `FAIL → FAIL → SUCCESS` condition alongside OS/DB resource limits without generating weaponized scripts.
   - Map the full adversary kill chain to the **MITRE ATT&CK Enterprise Matrix**.
3. **Phase 3 — Isolated Lab Verification of Defensive Controls:**
   - Deploy isolated, offline Docker containers running NGINX + PHP-FPM + MariaDB and Apache + PHP-FPM + MariaDB with representative Drupal configurations.
   - Validate edge-case bypass resistance in web-server blocking rules (e.g., `PATH_INFO` suffix requests `/core/install.php/foo`, case-variation testing, and read-only `settings.php` file permissions).
   - Validate Drush state inspection (`install_task`, `install_session_token`) and database update hooks (`drush updatedb`).
4. **Phase 4 — Documentation, Hardening Packaging & Peer Review:**
   - Produce formal technical documentation, sysadmin runbooks, drop-in server configuration snippets, detection checklists, and an executive presentation outline.

---

## 6. Five-Week Project Timeline

| Week | Phase | Primary Activities & Tasks | Milestones / Outputs |
| :--- | :--- | :--- | :--- |
| **Week 1** | **Scoping, Literature Review & Environment Setup** | Collect official advisories (`SA-CORE-2026-017`, `SA-CORE-2026-019`), CISA KEV notices, and Searchlight Cyber research; finalize ethical guardrails; provision isolated offline Docker testbed (NGINX, Apache, PHP-FPM, MariaDB). | Approved Project Plan; offline lab operational with baseline Drupal 10.6/11.4 test instances. |
| **Week 2** | **Root-Cause & Architectural Analysis** | Trace Drupal installer initialization flow (`core/install.php`, `install.core.inc`); document fail-open error handling (`CVE-2026-132165`); model DB connection and TCP source port exhaustion concepts; analyze SQLite/UID 1 takeover paths. | Architectural state-machine diagrams; Fail-Open vs. Fail-Closed analysis notes. |
| **Week 3** | **Patch-Gap Analysis & Threat Mapping** | Analyze `SA-CORE-2026-017` vs. `SA-CORE-2026-019` (`CVE-2026-136716`); document incomplete `install_task` state conditions and `system_post_update_mark_installation_finished()`; construct full MITRE ATT&CK kill chain. | Patch-gap comparison matrix; complete MITRE ATT&CK mapping & kill-chain flow. |
| **Week 4** | **Defensive Engineering, Mitigation & Detection** | Develop and test production NGINX (`location ^~`) and Apache (`<LocationMatch>`) blocking rules; verify `PATH_INFO` edge cases; formalize `settings.php` & PHP hardening; build IoC hunting queries and Drush audit commands. | Verified NGINX/Apache config templates; Practical Mitigation & Hardening Guide; Detection checklist. |
| **Week 5** | **Report Compilation, Presentation & Final QA** | Author and peer-review Full Technical Report; design 11-slide Presentation Outline with speaker notes; verify zero exploit code policy, citation accuracy, and administrative usability of all guides. | Complete submission package (`01` through `04`, plus `configs/`). |

---

## 7. Deliverables List

| Deliverable ID | Artifact Title | Format / File Path | Target Audience |
| :--- | :--- | :--- | :--- |
| **D1** | **Cybersecurity Research Project Plan** | Markdown (`01-project-plan.md`) | Academic Advisors, Security Governance Leads |
| **D2** | **Full Technical Research Report** | Markdown (`02-technical-report.md`) | Security Engineers, Incident Responders, Faculty Evaluators |
| **D3** | **Practical Mitigation & Hardening Guide** | Markdown (`03-mitigation-hardening-guide.md`) + Configs (`configs/`) | Linux System Administrators, DevOps / SRE, Web Ops Teams |
| **D4** | **Executive & Technical Presentation Outline** | Markdown (`04-presentation-outline.md`) | CISO / IT Management, SOC Analysts, Academic Review Panel |
| **D5** | **Project Index & Documentation README** | Markdown (`README.md`) | All Reviewers & Operators |

---

## 8. Evaluation Criteria

To satisfy rigorous academic and enterprise security review standards, deliverables will be evaluated against five weighted criteria:

1. **Technical Accuracy & Primary-Source Fidelity (30%):**
   - Exact alignment with Drupal Security Advisories `SA-CORE-2026-017` and `SA-CORE-2026-019`, CISA KEV timelines, CVE/CVSS/CWE classifications, and Searchlight Cyber findings.
   - Accurate depiction of `install_task` state persistence, database update requirements, and infrastructure exhaustion mechanics.
2. **Architectural Depth & Conceptual Clarity (25%):**
   - Clear articulation of the central thesis: *treating an availability/infrastructure error as an "uninstalled site" state creates a critical fail-open security flaw*.
   - Rigorous explanation of why `SA-CORE-2026-017` failed to remediate incomplete installation states addressed in `SA-CORE-2026-019`.
3. **Operational Usability & Practicality (25%):**
   - Production-ready, copy-paste-safe NGINX and Apache rules that avoid real-world bypasses (such as `PATH_INFO` matching gaps).
   - Step-by-step upgrade, `drush updatedb`, file-permission, and `curl` verification workflows usable directly by sysadmins.
4. **Detection & Threat Intelligence Rigor (10%):**
   - Complete MITRE ATT&CK mapping, realistic IoCs, web server/database log queries, and post-compromise UID 1 audit procedures.
5. **Professionalism, Clarity & Ethical Compliance (10%):**
   - Publication-quality prose, structured tables/diagrams, complete citations, and strict absence of weaponized exploit scripts.

---

## 9. Tools & Environment Needed

### 9.1 Isolated Laboratory Stack (Offline Validation Only)
- **Containerization:** Docker Engine & Docker Compose (isolated internal bridge network, zero external internet exposure during testing)
- **Web & Application Tier:**
  - NGINX (`1.24+` / `1.26+`) with PHP-FPM (`8.2` / `8.3`)
  - Apache HTTP Server (`2.4+`) with `mod_proxy_fcgi` / `mod_rewrite`
- **Database Tier:**
  - MariaDB (`10.11+`) / MySQL (`8.0+`) and PostgreSQL (`15+`)
- **CMS & Administration Tools:**
  - Composer (`2.x`) and Drush (`12.x` / `13.x`) for version pinning, `drush state:get`, and `drush updatedb` validation

### 9.2 Verification, Diagnostic & Documentation Tools
- **HTTP Verification:** `curl` (header and status-code checks only), `openssl s_client`
- **Server Config Validation:** `nginx -t`, `apache2ctl -t` (`httpd -t`)
- **Log & State Auditing:** `grep`, `awk`, `jq`, `journalctl`, MariaDB/PostgreSQL CLI clients
- **Documentation & Diagramming:** Markdown, Mermaid diagram syntax

---

## 10. Ethics Statement & Responsible Conduct

This research project adheres strictly to recognized cybersecurity ethical standards, including the **ACM Code of Ethics and Professional Conduct**, the **FIRST Ethics Guidelines**, and **coordinated vulnerability disclosure norms**:

1. **No Weaponization:** This project intentionally excludes functional exploit scripts, automated resource-exhaustion/DoS tools, or ready-to-deploy webshell payloads. Technical mechanisms are analyzed strictly at the architectural, state-machine, and defensive levels.
2. **Strict Isolation:** All configuration testing and state verification are confined exclusively to ephemeral, offline laboratory containers owned and controlled by the researcher. Zero probing, scanning, or exploitation attempts are conducted against public or third-party infrastructure.
3. **Dual-Use Mitigation:** All investigative findings are paired directly with concrete remediation, blocking rules, and detection engineering to assist defenders in closing active exposure windows prior to or during CISA KEV remediation deadlines.
4. **Attribution & Integrity:** All external findings, advisory timelines, and vulnerability identifiers are accurately attributed to their respective researchers and organizations (Drupal Security Team, Anthropic OSS Scanner, Searchlight Cyber, CISA).
