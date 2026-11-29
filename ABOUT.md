# About This Research Project

**Project Title:** Fail2Install: When Availability Becomes a Backdoor — Root-Cause Analysis, Patch-Gap Evaluation, and Defensive Engineering for Drupal Installer Bypass Vulnerabilities (`CVE-2026-132165` & `CVE-2026-136716`)  
**Project Code:** `SEC-RES-2026-DRUPAL-F2I`  
**Maintainer:** `ghost-1705`  
**Completion Date:** November 29, 2026  
**Classification:** Defensive Cybersecurity Research & Operational Hardening  

---

## Why This Project Exists

In November 2026, two critical vulnerabilities in Drupal Core's built-in installer (`/core/install.php`)—**`CVE-2026-132165` (`SA-CORE-2026-017`, "Fail2Install")** and **`CVE-2026-136716` (`SA-CORE-2026-019`)**—were rapidly exploited in the wild and added to **CISA's Known Exploited Vulnerabilities (KEV)** catalog within days of disclosure.

Beyond the immediate operational emergency, these vulnerabilities illustrate three enduring lessons in secure systems engineering:

1. **Availability Must Never Degrade Security Boundaries:** Coupling transient database or TCP socket availability faults to a permissive *"site is not installed"* fallback turns ordinary resource exhaustion into pre-authentication RCE (**fail-open design**).
2. **Code Patches Alone Can Leave Persistent State Exposed:** When installation state persists in database records (`install_task != 'done'`), updating PHP source code without executing post-update state normalization (`drush updatedb` / `system_post_update_mark_installation_finished()`) leaves systems vulnerable.
3. **Perimeter Hardening Neutralizes Entire Vulnerability Classes:** Unconditionally blocking `/core/install.php` (including `PATH_INFO` bypass variants via NGINX `location ^~` or Apache `<LocationMatch>`) protected production deployments against **both** vulnerabilities prior to patching.

---

## Intended Audience

* **Academic Evaluators & Cybersecurity Faculty:** Structured capstone-quality plan, formal threat model, MITRE ATT&CK kill chain, and primary-source technical report.
* **Security Engineers & SOC Analysts:** Behavioral indicators of compromise (IoCs), HTTP/PHP/database triage commands, and UID 1 compromise checks.
* **System Administrators & DevOps / SRE Teams:** Drop-in NGINX and Apache 2.4+ configurations, `settings.php` hardening, Composer/Drush upgrade steps, and an automated verification script.

---

## Responsible Research & Ethics Policy

* **Zero Weaponization:** This repository intentionally omits functional exploit scripts, request-flooding/DoS tooling, and PHP webshell payloads. All attack mechanics are documented strictly at the architectural and conceptual levels.
* **Verification Transparency:** Apache 2.4 (`apache2` 2.4.69) rules and `scripts/verify-mitigation.sh` were validated live against an isolated local loopback server; NGINX patterns were validated via regex/precedence simulation alongside production guidelines.
* **Authoritative Attribution:** All vulnerability identifiers, timelines, and technical credits reflect disclosures from the **Drupal Security Team**, **Anthropic OSS Scanner (`ANT-2026-GMRPK0BU`)**, **Searchlight Cyber**, **NVD/MITRE**, and **CISA**.

---

## GitHub Repository "About" Metadata (Quick Reference)

If configuring the GitHub sidebar (**About ⚙️**):

* **Description:**
  `Cybersecurity research project on Drupal Fail2Install (CVE-2026-132165 / SA-CORE-2026-017) & CVE-2026-136716 (SA-CORE-2026-019): RCA, MITRE ATT&CK mapping, NGINX/Apache hardening, and detection guide.`
* **Topics:**
  `drupal` `cybersecurity` `cve-2026-132165` `cve-2026-136716` `cisa-kev` `fail-open` `nginx` `apache` `mitre-attack` `blue-team` `hardening` `security-research`

---

## Suggested Citation

> `ghost-1705`. (2026, November 29). *Fail2Install: When Availability Becomes a Backdoor — Root-Cause Analysis, Patch-Gap Evaluation, and Defensive Engineering for Drupal Installer Bypass Vulnerabilities (CVE-2026-132165 & CVE-2026-136716)* (`SEC-RES-2026-DRUPAL-F2I`). GitHub: https://github.com/ghost-1705/Fail2Install
