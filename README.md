# Fail2Install: When Availability Becomes a Backdoor

**Cybersecurity Research Project — Drupal Core `CVE-2026-132165` (`SA-CORE-2026-017`) & `CVE-2026-136716` (`SA-CORE-2026-019`)**

---

## Project Overview

This repository contains a complete, submission-ready cybersecurity research package examining the November 2026 Drupal Core installer vulnerabilities:
- **Fail2Install (`CVE-2026-132165` / `SA-CORE-2026-017`):** A critical fail-open vulnerability in `/core/install.php` where attacker-induced database connection or TCP ephemeral port exhaustion tricked live sites into entering the installation workflow (`FAIL → FAIL → SUCCESS`).
- **Installer Access Bypass (`CVE-2026-136716` / `SA-CORE-2026-019`):** A follow-up vulnerability affecting sites with incomplete or unfinalized database `install_task` state variables, demonstrating why code updates alone were insufficient without running database update hooks (`drush updatedb` / `update.php`).

Both flaws were actively exploited in the wild and added to **CISA's Known Exploited Vulnerabilities (KEV)** catalog.

---

## Repository Contents & Deliverables

| Deliverable | File | Description |
| :--- | :--- | :--- |
| **1. Project Plan** | [01-project-plan.md](01-project-plan.md) | Objectives, in/out scope, 4-phase methodology, 5-week timeline, deliverables, evaluation criteria, tools, and ethics statement. |
| **2. Full Technical Report** | [02-technical-report.md](02-technical-report.md) | Main technical report: Executive Summary, CVE/CISA KEV/version matrices, Fail-Open vs. Fail-Closed root cause analysis, exhaustion techniques, MITRE ATT&CK kill chain, `SA-CORE-2026-019` patch-gap analysis, mitigation, detection, lessons learned, and references. |
| **3. Practical Mitigation & Hardening Guide** | [03-mitigation-hardening-guide.md](03-mitigation-hardening-guide.md) | Step-by-step sysadmin remediation runbook: NGINX (`^~`) & Apache (`<LocationMatch>`) blocking rules, Composer upgrade + `drush updatedb` state repair, `settings.php` hardening, IoC triage commands, and `curl`/`drush` verification. |
| **4. Presentation Outline** | [04-presentation-outline.md](04-presentation-outline.md) | 11-slide academic/executive briefing outline structured for an 8–12 minute talk with pacing and visual cues. |
| **NGINX Hardening Config** | [configs/nginx-drupal-hardening.conf](configs/nginx-drupal-hardening.conf) | Production-ready NGINX drop-in configuration preventing `PATH_INFO` bypasses and upload PHP execution. |
| **Apache Hardening Config** | [configs/apache-drupal-hardening.conf](configs/apache-drupal-hardening.conf) | Production-ready Apache 2.4+ VirtualHost configuration denying installer access across case/path variants. |
| **Verification Script** | [scripts/verify-mitigation.sh](scripts/verify-mitigation.sh) | Safe, read-only Bash verification script checking HTTP block enforcement (`403`/`404`) and Drush `install_task` status. |

---

## Ethical & Safety Compliance

- **Zero Exploit Code:** No functional exploit scripts, resource-exhaustion floods, or malicious payloads are included in this project.
- **Defensive Focus:** All configurations and scripts are strictly defensive, read-only, and designed for authorized verification and system hardening.
