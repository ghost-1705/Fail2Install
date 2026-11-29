<p align="center">
  <img src="assets/social-preview.png" alt="Fail2Install: When Availability Becomes a Backdoor" width="100%" />
</p>

<h1 align="center">Fail2Install: When Availability Becomes a Backdoor</h1>

<p align="center">
  <strong>Root-Cause Analysis, Patch-Gap Evaluation, and Defensive Engineering for Drupal Installer Bypass Vulnerabilities</strong>
</p>

<p align="center">
  <a href="https://nvd.nist.gov/vuln/detail/CVE-2026-132165"><img src="https://img.shields.io/badge/CVE--2026--132165-CVSS%209.8%20Critical-dc2626?style=for-the-badge" alt="CVE-2026-132165" /></a>
  <a href="https://nvd.nist.gov/vuln/detail/CVE-2026-136716"><img src="https://img.shields.io/badge/CVE--2026--136716-CVSS%209.8%20Critical-ea580c?style=for-the-badge" alt="CVE-2026-136716" /></a>
  <a href="https://www.cisa.gov/known-exploited-vulnerabilities-catalog"><img src="https://img.shields.io/badge/CISA-KEV%20Listed-b91c1c?style=for-the-badge" alt="CISA KEV" /></a>
  <img src="https://img.shields.io/badge/Drupal-10.6.23%2B%20%7C%2011.3.23%2B%20%7C%2011.4.14%2B-0284c7?style=for-the-badge" alt="Fixed Drupal Versions" />
  <img src="https://img.shields.io/badge/Focus-Defensive%20Research-059669?style=for-the-badge" alt="Defensive Research" />
</p>

<p align="center">
  <a href="#overview">Overview</a> •
  <a href="#advisory-matrix">Advisory Matrix</a> •
  <a href="#architecture-fail-open-vs-fail-closed">Architecture</a> •
  <a href="#deliverables--repository-layout">Deliverables</a> •
  <a href="#60-second-hardening-quickstart">Quick Hardening</a> •
  <a href="#about">About</a>
</p>

---

## Overview

**Project Code:** `SEC-RES-2026-DRUPAL-F2I`

This cybersecurity research repository examines two consecutive Critical / Highly Critical vulnerabilities in **Drupal Core's** web installer (`/core/install.php`) disclosed in November 2026:

1. **Fail2Install (`CVE-2026-132165` / `SA-CORE-2026-017`):** A fail-open initialization flaw where attacker-induced database connection exhaustion (`max_connections`), Linux ephemeral TCP port saturation (`EADDRNOTAVAIL` / `TIME_WAIT`), or file descriptor exhaustion (`EMFILE`) forced Drupal to interpret transient availability failures as an uninstalled site (`FAIL → FAIL → SUCCESS`), granting unauthenticated access to `/core/install.php` for full site takeover and Remote Code Execution (RCE).
2. **Incomplete-State Installer Bypass (`CVE-2026-136716` / `SA-CORE-2026-019`):** A follow-up vulnerability affecting sites whose persisted database state remained unfinished (`install_task != 'done'`), demonstrating why applying PHP code patches alone left production sites exposed unless database update hooks (`drush updatedb` / `update.php`) were also executed.

> [!IMPORTANT]
> **Core Architectural Lesson:** Treating a transient infrastructure or database availability error as equivalent to *"site not installed"* violates fail-closed security invariants. **Blocking `/core/install.php` (including `PATH_INFO` suffixes) at the web server perimeter immediately neutralizes both vulnerabilities.**

---

## Advisory Matrix

| Attribute | `SA-CORE-2026-017` (**Fail2Install**) | `SA-CORE-2026-019` (**Access Bypass**) |
| :--- | :--- | :--- |
| **CVE Identifier** | `CVE-2026-132165` | `CVE-2026-136716` |
| **Disclosure Date** | November 18, 2026 | November 25, 2026 |
| **CWE** | `CWE-306` / `CWE-754` | `CWE-754` (Forceful Browsing / Incomplete State) |
| **Drupal Risk Score** | **18 / 25** (Critical) | **21 / 25** (Highly Critical) |
| **CVSS v3.1 Score** | **9.8 Critical** *(alt CISA env: 8.1 High)* | **9.8 Critical** |
| **CISA KEV Added / Due** | Nov 24, 2026 / Due Nov 27, 2026 | Nov 27, 2026 / Due Nov 30, 2026 |
| **Fixed Core Versions** | `10.6.22`, `11.3.22`, `11.4.13` *(superseded)* | **`10.6.23+`**, **`11.3.23+`**, **`11.4.14+`** |
| **DB Hook Required?** | Recommended | **Mandatory** (`drush updatedb` / `update.php`) |

---

## Architecture: Fail-Open vs. Fail-Closed

```mermaid
flowchart LR
    Req["Unauthenticated Request<br/>/core/install.php"] --> Edge{"Web Server Perimeter<br/>NGINX ^~ / Apache LocationMatch"}
    Edge -- "Hardened Production" --> Block["HTTP 403 Forbidden<br/>Both CVEs Neutralized"]
    Edge -- "Exposed Installer" --> Boot["install.core.inc<br/>Bootstrap Check"]
    Boot -- "FAIL 1 & FAIL 2: DB / TCP Exhaustion<br/>or install_task != 'done'" --> Bypass["Fail-Open Path:<br/>Assumes Site Uninstalled"]
    Bypass -- "Check 3: Transient Slot Clears<br/>(SUCCESS)" --> Wizard["Interactive Installer Exposed<br/>SQLite .php / UID 1 Takeover"]
```

---

## Deliverables & Repository Layout

```text
Fail2Install/
├── README.md                              # Repository overview & quickstart
├── ABOUT.md                               # Project metadata, scope, attribution & citation
├── 01-project-plan.md                     # Deliverable 1: 5-week research plan & ethics
├── 02-technical-report.md                 # Deliverable 2: Full technical & ATT&CK report
├── 03-mitigation-hardening-guide.md       # Deliverable 3: Sysadmin remediation & triage runbook
├── 04-presentation-outline.md             # Deliverable 4: 11-slide briefing (8–12 min)
├── assets/
│   ├── social-preview.png                 # 1280×640 repository social preview image
│   └── social-preview.svg                 # Editable vector source
├── configs/
│   ├── nginx-drupal-hardening.conf        # Drop-in NGINX block (prevents PATH_INFO bypass)
│   └── apache-drupal-hardening.conf       # Drop-in Apache 2.4+ VirtualHost block
└── scripts/
    └── verify-mitigation.sh               # Non-destructive curl & Drush verification script
```

| Deliverable | Document | Target Audience | Highlights |
| :--- | :--- | :--- | :--- |
| **1. Project Plan** | [01-project-plan.md](01-project-plan.md) | Academic Advisors, Security Leads | Six objectives, strict in/out scope, 4-phase methodology, 5-week timeline, rubric, ethics statement. |
| **2. Technical Report** | [02-technical-report.md](02-technical-report.md) | Security Engineers, Incident Responders | Fail-Open vs. Fail-Closed RCA, `FAIL → FAIL → SUCCESS`, DB/TCP exhaustion, MITRE ATT&CK kill chain, `SA-CORE-2026-019` state gap, IoCs. |
| **3. Mitigation Guide** | [03-mitigation-hardening-guide.md](03-mitigation-hardening-guide.md) | Linux Sysadmins, SREs, Platform Ops | Emergency triage, NGINX `^~` vs `=` trap, Apache `<LocationMatch>`, `drush updatedb`, `settings.php` hardening, hunting commands. |
| **4. Slide Deck Outline** | [04-presentation-outline.md](04-presentation-outline.md) | Executive & Technical Panels | 11 slides paced for an 8–12 minute talk with visual cues and speaker talking points. |
| **About & Attribution** | [ABOUT.md](ABOUT.md) | Reviewers & Researchers | Project context, non-weaponization pledge, primary sources, and academic citation. |

---

## 60-Second Hardening Quickstart

### 1. Block `/core/install.php` at the Web Server Layer

> [!WARNING]
> **Avoid `location = /core/install.php` in NGINX.** Requests to `/core/install.php/bypass` miss exact `=` matching and fall through to `location ~ \.php$` when `fastcgi_split_path_info` is active. Use prefix matching (`^~`) instead.

**NGINX** (drop-in: [configs/nginx-drupal-hardening.conf](configs/nginx-drupal-hardening.conf)):
```nginx
location ^~ /core/install.php {
    deny all;
    return 403;
}
```

**Apache 2.4+** (drop-in: [configs/apache-drupal-hardening.conf](configs/apache-drupal-hardening.conf)):
```apache
<LocationMatch "(?i)^/+(core/)?install\.php(/|$)">
    Require all denied
</LocationMatch>
```

### 2. Patch Core & Finalize Persisted Database State

```bash
composer update "drupal/core-*" --with-all-dependencies
drush updatedb -y
drush cache:rebuild
drush state:get install_task   # Expected output: done
```

### 3. Verify Perimeter Blocks

```bash
./scripts/verify-mitigation.sh https://your-drupal-site.example /var/www/html/web
```

---

## About

This project (`SEC-RES-2026-DRUPAL-F2I`) was created as a university- and industry-grade defensive cybersecurity research package analyzing the November 2026 Drupal installer crisis.

* **Strict Ethical Scope:** Contains **zero** exploit scripts, DoS/flood generators, or weaponized payloads. All server rules and verification scripts are defensive and non-destructive.
* **Primary Sources & Credit:** Built upon official advisories from the **Drupal Security Team** (`SA-CORE-2026-017`, `SA-CORE-2026-019`), discovery by **Anthropic OSS Scanner** (`ANT-2026-GMRPK0BU`), technical research by **Searchlight Cyber**, and **CISA KEV** guidance.
* **More Details:** See [ABOUT.md](ABOUT.md) for full project metadata, methodology overview, and citation details.
