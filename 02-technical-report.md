# Fail2Install: When Availability Becomes a Backdoor

## A Technical Analysis of Drupal Core Installer Vulnerabilities (`CVE-2026-132165` / `SA-CORE-2026-017` and `CVE-2026-136716` / `SA-CORE-2026-019`)

**Document ID:** SEC-REP-2026-DRUPAL-F2I  
**Classification:** Technical Research Report (Defensive & Architectural Analysis)  
**Date:** November 29, 2026  
**Target Stack:** Drupal Core 8.9–11.4, NGINX/Apache, PHP-FPM, MySQL/MariaDB/PostgreSQL/SQLite  

---

## 1. Executive Summary

In November 2026, two consecutive Critical/Highly Critical security vulnerabilities struck Drupal Core's built-in installation workflow (`/core/install.php`), triggering rapid in-the-wild exploitation and emergency Federal Civilian Executive Branch (FCEB) remediation mandates under the U.S. Cybersecurity and Infrastructure Security Agency (CISA) Known Exploited Vulnerabilities (KEV) catalog.

The first vulnerability, **`CVE-2026-132165`** (advisory **`SA-CORE-2026-017`**, widely known as **"Fail2Install"**), was discovered by Anthropic's OSS Scanner (`ANT-2026-GMRPK0BU`) and subsequently analyzed in technical depth by Searchlight Cyber. Fail2Install demonstrated that **infrastructure availability failures could be weaponized into a pre-authentication Remote Code Execution (RCE) and site-takeover primitive**. By deliberately exhausting database connections (`max_connections`), TCP ephemeral source ports (`EADDRNOTAVAIL` / `TIME_WAIT` saturation), or OS file descriptors (`EMFILE`), an unauthenticated attacker could induce transient database connection failures during Drupal's bootstrap checks. Due to a **fail-open** architectural flaw, the installer conflated "cannot reach database" with "site is not yet installed," re-exposing the installation wizard on live production websites whenever a subsequent connection check succeeded within the same request lifecycle (`FAIL → FAIL → SUCCESS`).

Just one week after the initial patch on November 18, 2026, active exploitation of a secondary gap forced the Drupal Security Team to publish **`SA-CORE-2026-019`** (**`CVE-2026-136716`**) on November 25, 2026. Investigation revealed that even patched codebases remained vulnerable to unauthenticated takeover if the underlying database retained **incomplete or unusual installation states** (specifically where Drupal's `install_task` state variable was anything other than `'done'`). Remediating this second vulnerability required both a core codebase upgrade (`10.6.23`, `11.3.23`, `11.4.14`) **and** executing database update hooks (`update.php` or `drush updatedb`) to normalize persistent state variables.

**Core Architectural Lesson:** Treating a transient availability or database connectivity error as equivalent to an uninitialized security state violates the fundamental principle of **fail-closed design**. Any security boundary protecting administrative provisioning endpoints (`/core/install.php`) must assume an existing, protected production state whenever verification dependencies fail, and production infrastructure must enforce defense-in-depth access denial at the web-server perimeter.

---

## 2. Introduction

Content Management Systems (CMS) frequently bundle interactive web-based installation scripts to streamline initial deployment for non-technical administrators. In Drupal 8 through 11, that entry point resides at `/core/install.php`, backed by bootstrap and task-orchestration logic in `core/includes/install.core.inc`. Because an exposed installer allows specifying database credentials, configuring site metadata, and creating the primary super-administrator account (**User ID 1 / UID 1**), its execution on an already-installed production instance must be categorically prevented.

Historically, installer-related exposures have been associated with misconfigured deployments that shipped without `settings.php` or lacked database tables. **Fail2Install (`CVE-2026-132165`)** shattered the assumption that a configured, database-backed production site is inherently safe from installer re-entry. Instead of attacking cryptographic validation or SQL parsing, adversaries target the *availability* of the database transport layer itself.

This report examines the full technical arc of the November 2026 Drupal installer crisis:
1. Detailed advisory metadata, severity ratings, and affected/fixed version matrices.
2. Architectural root-cause analysis contrasting **fail-open** and **fail-closed** failure semantics.
3. Conceptual mechanics of database connection exhaustion and TCP ephemeral source port exhaustion.
4. End-to-end adversary kill chain mapped to the MITRE ATT&CK framework.
5. Why the initial `SA-CORE-2026-017` patch proved incomplete, leading to `CVE-2026-136716` (`SA-CORE-2026-019`).
6. Concrete remediation, web-server perimeter blocking rules, IoC detection guidance, and engineering lessons learned.

---

## 3. Vulnerability Details & Timeline

### 3.1 Advisory & Identifier Matrix

| Attribute | Vulnerability 1: **Fail2Install** | Vulnerability 2: **Installer Access Bypass** |
| :--- | :--- | :--- |
| **CVE Identifier** | `CVE-2026-132165` | `CVE-2026-136716` |
| **Drupal Advisory** | `SA-CORE-2026-017` | `SA-CORE-2026-019` |
| **Advisory Release Date** | November 18, 2026 | November 25, 2026 |
| **CWE Classification** | `CWE-306` (Missing Authentication for Critical Function) / `CWE-754` | `CWE-754` (Improper Check for Unusual or Exceptional Conditions) / Forceful Browsing |
| **Drupal Risk Rating** | **18/25** (Critical / Highly Critical) | **21/25** (Highly Critical) |
| **CVSS v3.1 Base Score** | **9.8 Critical** (NVD standard) / **8.1 High** (CISA environmental `AC:H` assessment) | **9.8 Critical** |
| **CVSS v3.1 Vector** | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` (alt: `AC:H`) | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` |
| **Primary Impact** | Pre-auth RCE & Full Site Takeover | Pre-auth Complete Site Takeover |
| **Active Exploitation** | Confirmed in the wild starting Nov 19, 2026 | Confirmed in the wild at disclosure (Nov 25, 2026) |
| **CISA KEV Date Added** | November 24, 2026 | November 27, 2026 |
| **CISA KEV Due Date** | November 27, 2026 | November 30, 2026 |
| **Discovery / Research** | Anthropic OSS Scanner (`ANT-2026-GMRPK0BU`); deep analysis by Searchlight Cyber | Reported following post-017 exploitation monitoring |

> [!NOTE]
> **CVSS Scoring Nuance (`9.8` vs. `8.1`):** NVD and multiple vulnerability trackers score `CVE-2026-132165` at **9.8 Critical** (`AC:L`) because unauthenticated network attackers can reliably trigger resource exhaustion against default stacks. Alternative assessments (such as CISA's `AC:H` scoring of **8.1 High**) account for race-condition timing and environmental mitigations such as strictly read-only `settings.php` permissions or pre-existing `/core/install.php` web-server blocks. Regardless of scoring variant, active exploitation warrants **emergency critical priority**.

### 3.2 Affected & Fixed Versions Matrix

| Drupal Core Branch | Vulnerable Versions (`SA-CORE-2026-017`) | Interim Fix (`017`) | Vulnerable Versions (`SA-CORE-2026-019`) | Final Remediated Version | Support Status |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Drupal 11.4.x** | `11.4.0` – `11.4.12` | `11.4.13` | `11.4.0` – `11.4.13` | **`11.4.14`** (or higher) | Supported (Active) |
| **Drupal 11.3.x** | `11.0.0` – `11.3.21` | `11.3.22` | `11.0.0` – `11.3.22` | **`11.3.23`** (or higher) | Supported (Security) |
| **Drupal 10.6.x** | `< 10.6.22` | `10.6.22` | `< 10.6.23` | **`10.6.23`** (or higher) | Supported (LTS) |
| **Drupal 11.0–11.2 / 10.0–10.5** | All versions in range | None (EOL) | All versions in range | Upgrade to `10.6.23+` or `11.3.23+` | End-of-Life (EOL) |
| **Drupal 8.9 / 9.x** | All versions (shared installer pattern) | None (EOL) | Potentially exposed if incomplete state | Migrate or isolate + block `install.php` | End-of-Life (EOL) |
| **Drupal 7.x** | Not affected by modern `core/install.php` flow | N/A | Architecturally distinct | Verify `/install.php` blocked | Legacy / Extended Support |

### 3.3 Chronological Advisory & Exploitation Timeline

| Date (2026) | Milestone / Event | Significance |
| :--- | :--- | :--- |
| **November 18** | Drupal Security Team publishes `SA-CORE-2026-017` (`CVE-2026-132165`) and patches (`10.6.22`, `11.3.22`, `11.4.13`) | Initial disclosure following Anthropic OSS Scanner report (`ANT-2026-GMRPK0BU`). |
| **November 19** | First active in-the-wild exploitation confirmed | Threat actors weaponize `/core/install.php` fail-open bypass within 24 hours of patch release. |
| **November 24** | CISA adds `CVE-2026-132165` to the KEV Catalog | Federal remediation due date set to November 27, 2026. |
| **November 25** | Drupal publishes follow-up `SA-CORE-2026-019` (`CVE-2026-136716`) and patches (`10.6.23`, `11.3.23`, `11.4.14`) | Addresses active exploitation of incomplete `install_task` database states on patched codebases. |
| **November 27** | CISA adds `CVE-2026-136716` to the KEV Catalog; original `CVE-2026-132165` federal deadline expires | Second KEV remediation deadline established for November 30, 2026; Searchlight Cyber technical analysis clarifies exhaustion mechanics. |
| **November 30** | CISA KEV remediation due date for `CVE-2026-136716` | Requires both core patching and mandatory `drush updatedb` / `update.php` execution. |

---

## 4. Root Cause Analysis: Fail-Open vs. Fail-Closed Design

### 4.1 The Security Invariant Violated

In security engineering, every gatekeeper decision involving an exceptional condition faces a binary design choice:

* **Fail-Closed (Secure Default):** When a system cannot conclusively verify a precondition due to an I/O error, timeout, or dependency failure, it **denies the privileged operation** (e.g., returning `HTTP 503 Service Unavailable`) and logs an error.
* **Fail-Open (Insecure Default):** When verification fails or throws an exception, the system **assumes the absence of restriction** and permits execution to continue down a fallback path.

Drupal's installer script (`/core/install.php`) must answer one critical security question before rendering setup forms or processing `POST` submissions: **"Is this site already installed?"**

To answer that question, the installer inspects:
1. Configuration presence (`sites/default/settings.php` database array).
2. Database schema/state presence (attempting to connect to the configured database and check installation tables and state flags such as `install_task`).

### 4.2 How Availability Errors Became an Installation Bypass (`CVE-2026-132165`)

In vulnerable releases, the installer bootstrap logic (`core/includes/install.core.inc`, including `install_begin_request()` and verification helpers) treated database connection exceptions ambiguously. When `settings.php` existed and contained valid database credentials, Drupal still queried the database backend to verify installation status.

If that database query threw a connection-level exception (such as `PDOException` caused by connection refusal, connection limit exhaustion, or local socket starvation), the exception handler failed to distinguish between:
1. **"Database is empty / uninitialized"** (a legitimate fresh-install scenario), and
2. **"Database is configured, reachable in principle, but temporarily unavailable due to resource exhaustion"** (an operational availability fault).

Searchlight Cyber's technical analysis documented the decisive **`FAIL → FAIL → SUCCESS`** execution pattern within a single HTTP request or tightly coupled installer workflow:

```mermaid
flowchart TD
    A["Unauthenticated Request to /core/install.php"] --> B["Read settings.php DB Config"]
    B --> C{"Check 1 & 2: Verify Existing Install via DB Connection"}
    C -- "Database Available & install_task == 'done'" --> D["Throw AlreadyInstalledException (HTTP 200/403 Safe Block)"]
    C -- "FAIL 1 & FAIL 2: DB Connection Fails (max_connections / EADDRNOTAVAIL / EMFILE)" --> E["Fail-Open Catch: Treat Site as Uninstalled / Setup Needed"]
    E --> F{"Check 3 (Same Request / Subsequent Step): Transient Exhaustion Clears -> DB Connects (SUCCESS)"}
    F -- "DB Available Now" --> G["Installer Resumes / Renders Setup Wizard Without Auth"]
    G --> H["Attacker Configures SQLite / Overwrites Config / Gains RCE"]
```

Because **Check 1** and **Check 2** failed under transient starvation, Drupal bypassed the `AlreadyInstalledException` guard and allowed the request to continue into the installer state machine. When **Check 3** subsequently succeeded milliseconds later as transient connection slots freed up, the installer functioned normally—granting an unauthenticated remote attacker full interactive installer privileges against a live production website.

### 4.3 Why Conflating Availability and Initialization State is Fatal

Availability faults are externally inducible by design: any public web application exposed to the internet accepts inbound concurrency. By basing an authentication-bypass gate (`already_installed == false`) on the successful runtime reachability of a downstream TCP/database service, Drupal accidentally converted any transient resource exhaustion into a **security state downgrade**. Even worse, the attack required no memory corruption, no valid credentials, and no pre-existing XSS or CSRF primitives.

---

## 5. Attack Techniques (Conceptual Mechanics)

Research by Searchlight Cyber verified that standard Linux, PHP-FPM, and RDBMS resource ceilings could be deliberately induced across common Drupal hosting stacks (Apache or NGINX + PHP-FPM paired with MySQL, MariaDB, or PostgreSQL). Consistent with responsible research guidelines, this section documents the **underlying systems mechanics** without providing functional exploit scripts.

### 5.1 Technique 1: Database Connection Exhaustion (`max_connections`)

* **Architectural Precondition:** Web application workers (`php-fpm` child processes or Apache `mod_php` workers) open per-request connections to MySQL/MariaDB (default `max_connections = 151`) or PostgreSQL (default `max_connections = 100`) over TCP or Unix domain sockets.
* **Exhaustion Mechanism:**
  1. An adversary dispatches concurrent HTTP traffic toward database-heavy public Drupal routes (e.g., search endpoints, uncached dynamic pages, or JSON/REST routes) to saturate active database worker slots up to `max_connections`.
  2. While the database connection pool hovers at 100% utilization, the attacker concurrently probes `/core/install.php`.
  3. Initial installer verification attempts encounter immediate `Too many connections` (`SQLSTATE[HY000] [1040]` in MySQL or `FATAL: sorry, too many clients already` in PostgreSQL).
  4. As legitimate public requests finish and release database slots milliseconds later, the subsequent connection attempt inside the installer succeeds (`FAIL → FAIL → SUCCESS`), opening the installer flow.
* **Stack Sensitivity:** Stacks where `php-fpm` `pm.max_children` approaches or exceeds the database `max_connections` ceiling—or where multiple sites share one database instance—are especially trivial to saturate.

### 5.2 Technique 2: TCP Source Port & File Descriptor Exhaustion (`EADDRNOTAVAIL` / `EMFILE`)

* **Architectural Precondition:** PHP-FPM connects to a database over TCP/IP (for example, `127.0.0.1:3306` on single-node stacks, or a private VPC IP on two-tier architectures) rather than a local Unix domain socket (`/run/mysqld/mysqld.sock`).
* **OS Networking Constraint (`TIME_WAIT` & Ephemeral Ports):**
  * Linux allocates outbound client TCP source ports from `net.ipv4.ip_local_port_range` (commonly `32768` to `60999`, yielding **28,232 ephemeral ports**).
  * Because standard PHP request lifecycles avoid persistent connection pooling (`PDO::ATTR_PERSISTENT = false`), every PHP request establishes a fresh TCP connection to the database and tears it down upon completion.
  * Closed client sockets enter the kernel `TIME_WAIT` state for roughly 60 seconds (`2 * MSL`). Under high connection churn against fixed destination tuple `(db_ip, 3306)`, the 4-tuple space saturates.
* **Exhaustion Mechanics:**
  1. High-concurrency request bursts to normal Drupal pages rapidly cycle ephemeral TCP source ports into `TIME_WAIT`, or exhaust per-process/system file descriptor limits (`RLIMIT_NOFILE`, triggering `EMFILE` / `Too many open files`).
  2. When a concurrent request to `/core/install.php` executes its initial database verification check during peak port/FD contention, the kernel returns `EADDRNOTAVAIL` (Cannot assign requested address) or `EMFILE`, causing PHP's PDO driver to raise a connection exception.
  3. Because `TIME_WAIT` buckets expire continuously every few milliseconds, a window immediately reopens for the subsequent step of the installer request to acquire a freed ephemeral port and succeed.
* **Key Insight:** TCP source port exhaustion can bypass `max_connections` headroom entirely—even if the database server sits at 10% CPU and has thousands of unused `max_connections`, the **application host's networking stack** refuses to open the initial verification connection.

### 5.3 Post-Bypass Exploitation Paths (From Installer Access to RCE)

Once the installer workflow is reopened—either via `CVE-2026-132165` resource exhaustion or `CVE-2026-136716` incomplete-state access—attackers convert installer control into full takeover and RCE:

1. **SQLite Database Path Abuse (Direct Pre-Auth RCE):**
   * During database configuration in the setup wizard, Drupal offers **SQLite** as a selectable backend driver (if `pdo_sqlite` is enabled in PHP).
   * Attackers specify a custom SQLite database file path inside a web-accessible, web-server-writable directory with an executable `.php` extension (for example, `sites/default/files/cache_init.php`).
   * In subsequent configuration fields (such as the **Site Name** or installer form inputs), the attacker embeds valid PHP tags. Drupal serializes this site metadata into the SQLite database file on disk.
   * Requesting the `.php` SQLite file directly over HTTP causes NGINX/Apache + PHP-FPM to parse the embedded PHP tags inside the binary SQLite file, executing arbitrary OS commands as the web-server user.
   * *Note on Permissions:* If `sites/default/settings.php` is strictly read-only (`0444`) and owned by a non-web user, automated overwriting of `settings.php` is blocked—raising attack complexity—though alternative state/account takeover paths remain critical when combined with `CVE-2026-136716`.
2. **Super-Administrator (`UID 1`) Creation / Takeover:**
   * Attackers use the final installer configuration steps to register a new administrator account or hijack/reset User ID 1 (`UID 1`) credentials and email address.
   * With `UID 1` access in Drupal's administrative UI, attackers can abuse module upload workflows, Twig/theme template modifications, or text-format configurations to establish persistent backdoors and exfiltrate sensitive database contents.

---

## 6. Full Attack Chain & MITRE ATT&CK Mapping

### 6.1 End-to-End Adversary Kill Chain

```mermaid
sequenceDiagram
    autonumber
    actor Attacker
    participant Web as "Web Server (NGINX/Apache)"
    participant PHP as "Drupal Core (/core/install.php)"
    participant DB as "Database (MySQL/Postgres)"

    Note over Attacker,DB: Stage 1: Recon & Availability Starvation (CVE-2026-132165)
    Attacker->>Web: Probe /core/install.php & /core/install.php/bypass
    Attacker->>Web: High-concurrency burst to DB-backed public pages
    Web->>PHP: Forward burst requests
    PHP->>DB: Saturate max_connections / ephemeral TCP ports / FDs

    Note over Attacker,DB: Stage 2: Fail-Open Bypass (FAIL -> FAIL -> SUCCESS)
    Attacker->>Web: Request /core/install.php during peak exhaustion
    Web->>PHP: Execute install.core.inc bootstrap checks
    PHP--xDB: Check 1 & 2 fail (Connection refused / EADDRNOTAVAIL)
    PHP-->>PHP: Fail-open fallback assumes site NOT installed
    PHP->>DB: Check 3 succeeds as transient slot frees up
    PHP-->>Attacker: Expose interactive Installer Wizard (HTTP 200)

    Note over Attacker,DB: Stage 3: Takeover & RCE Execution
    Attacker->>PHP: Submit SQLite DB path in writable webroot (.php) + PHP tag in Site Name
    PHP-->>Web: Write SQLite file containing PHP payload to sites/default/files/
    Attacker->>Web: HTTP GET to dropped .php SQLite artifact
    Web->>PHP: PHP-FPM executes embedded payload -> RCE
```

### 6.2 MITRE ATT&CK Enterprise Matrix Mapping

| Kill Chain Phase | MITRE ATT&CK Tactic | Technique ID & Name | Mapping to Fail2Install (`CVE-2026-132165` / `CVE-2026-136716`) |
| :--- | :--- | :--- | :--- |
| **1. Reconnaissance** | Reconnaissance (`TA0043`) | `T1595.002` — Active Scanning: Vulnerability Scanning | Automated internet-wide probing of `/core/install.php`, `/core/install.php/*`, and Drupal `X-Generator` / `CHANGELOG.txt` fingerprints. |
| **2. Resource Inducement** | Impact (`TA0040`) *(used as enabler)* | `T1499.003` — Endpoint Denial of Service: Application Exhaustion Flood | Deliberate saturation of DB `max_connections`, ephemeral TCP ports (`TIME_WAIT`), or file descriptors to force fail-open bootstrap error handling. |
| **3. Initial Access** | Initial Access (`TA0001`) | `T1190` — Exploit Public-Facing Application | Unauthenticated access bypass to `core/install.php` via fail-open exception logic (`CVE-2026-132165`) or incomplete `install_task` state (`CVE-2026-136716`). |
| **4. Persistence / PrivEsc** | Persistence (`TA0003`) | `T1505.003` — Server Software Component: Web Shell | Leveraging SQLite DB file placement inside `sites/default/files/*.php` with injected PHP site-name metadata. |
| **4b. Account Manipulation** | Persistence (`TA0003`) / Privilege Escalation (`TA0004`) | `T1098` — Account Manipulation / `T1136` — Create Account | Overwriting or resetting `UID 1` super-administrator credentials/email or registering rogue administrative accounts during installer completion. |
| **5. Execution** | Execution (`TA0002`) | `T1059.004` / `T1059` — Command and Scripting Interpreter (PHP Execution) | Triggering dropped `.php` SQLite file or malicious admin module uploads to execute arbitrary OS commands via PHP-FPM / Apache. |
| **6. Defense Evasion** | Defense Evasion (`TA0005`) | `T1036` / `T1564` — Masquerading / Path-Confusion | Using `/core/install.php/foo` (`PATH_INFO`) or case variations to evade naive exact-match NGINX rules (`location = /core/install.php`) or WAF signatures. |

---

## 7. The Second Vulnerability (`CVE-2026-136716` / `SA-CORE-2026-019`) and Why the First Patch Was Not Enough

### 7.1 What `SA-CORE-2026-017` Fixed — And What It Missed

On November 18, 2026, **`SA-CORE-2026-017`** (`10.6.22`, `11.3.22`, `11.4.13`) hardened exception handling within Drupal's installer bootstrap so that transient database connectivity failures could no longer masquerade as an uninstalled site. However, within days of patch release, threat telemetry revealed live sites—including organizations that had already upgraded their PHP codebase to `.22` / `.13`—were still suffering unauthenticated site takeovers via `/core/install.php`.

On November 25, 2026, the Drupal Security Team issued emergency advisory **`SA-CORE-2026-019`** (`CVE-2026-136716`, rated **21/25 Highly Critical**).

### 7.2 Root Cause of `CVE-2026-136716`: Persisted Incomplete Installation States

In Drupal's Key-Value State API (`key_value` table, collection `'state'`), installation lifecycle progress is tracked in `core/includes/install.core.inc`:

```php
\Drupal::state()->set('install_task', $install_state['installation_finished'] ? 'done' : $task_name);
```

Under normal interactive web installation, once every installation step finishes, `install_task` is explicitly written as `'done'`, `install_time` is recorded, and temporary session tokens (`install_session_token`) are cleared.

However, in real-world enterprise operations, **many live production Drupal sites never completed that exact terminal state transition**:
* Sites provisioned via automated CI/CD scripts, custom install profiles, or interrupted CLI/Drush installations where a non-fatal step exited early.
* Sites restored from partial snapshots or migrated from legacy versions where `install_task` retained an intermediate task string (e.g., `'install_finished'`, `'install_profile_modules'`, or an orphaned value) or lacked a completed marker altogether.
* Sites carrying a stale `install_session_token` in state storage.

Even though these websites rendered frontend pages normally for years, **the database state itself declared the installation unfinished (`install_task !== 'done'`)**. When `SA-CORE-2026-017` prevented DB connection errors from opening the installer, attackers simply navigated directly (`Forceful Browsing`, `CWE-754`) to `/core/install.php` on those sites. Because the database connection *succeeded* and truthfully reported `install_task != 'done'`, the patched codebase still allowed an unauthenticated user to resume the "incomplete" installation—overwriting `UID 1` credentials and achieving total site takeover!

### 7.3 Why Code Patching Alone Failed

This explains the critical operational requirement mandated in `SA-CORE-2026-019`: **replacing PHP source files via `composer update` without running database updates leaves the vulnerability open.**

To fully close `CVE-2026-136716`, administrators must:
1. Upgrade Drupal core to **`10.6.23`**, **`11.3.23`**, or **`11.4.14`** (which enforce stricter installer boundary checks), **AND**
2. Execute database update hooks (`drush updatedb` or `/update.php`), triggering **`system_post_update_mark_installation_finished()`**, which programmatically audits and repairs persisted database state by setting `install_task` to `'done'` and populating missing `install_time` metadata.

---

## 8. Remediation and Mitigation Summary

> *Full production-ready, copy-paste configurations and verification scripts are provided in Deliverable 3: [Practical Mitigation & Hardening Guide](03-mitigation-hardening-guide.md).*

### 8.1 Mandatory Core Patching & Database State Repair

1. **Upgrade immediately** to the remediated releases (`SA-CORE-2026-019` supersedes `SA-CORE-2026-017`):
   * **Drupal 11.4.x:** Upgrade to **`11.4.14`** or later.
   * **Drupal 11.3.x:** Upgrade to **`11.3.23`** or later.
   * **Drupal 10.6.x:** Upgrade to **`10.6.23`** or later.
2. **Execute Database Updates (Mandatory):**
   ```bash
   drush updatedb -y
   drush cache:rebuild
   ```
   Verify that `drush state:get install_task` returns `'done'` and `drush state:get install_session_token` returns empty/null.

### 8.2 Web Server Perimeter Blocking (Defense-in-Depth)

Both `SA-CORE-2026-017` and `SA-CORE-2026-019` strongly emphasize that `/core/install.php` should **never be publicly reachable on a deployed production site**. **Enforcing an unconditional block on `/core/install.php` at the web server or WAF layer immediately neutralizes both `CVE-2026-132165` and `CVE-2026-136716`**, regardless of underlying PHP exception handling or incomplete `install_task` database state.

#### NGINX — Avoiding the `PATH_INFO` Exact-Match Trap
A common operational mistake is configuring `location = /core/install.php { return 403; }`. In typical NGINX + PHP-FPM configs that employ `fastcgi_split_path_info ^(.+\.php)(/.+)$;`, a request to **`/core/install.php/bypass`** fails the exact `=` match, falls through to `location ~ \.php$`, and executes `core/install.php`!

**Correct NGINX Rule (Prefix Match with `^~` stops regex fallback):**
```nginx
location ^~ /core/install.php {
    deny all;
    return 403;
}
```

#### Apache HTTP Server (2.4+)
Configure access denial in the VirtualHost configuration (preferred over `.htaccess` alone, which can be overwritten during core updates):
```apache
<LocationMatch "(?i)^/core/install\.php">
    Require all denied
</LocationMatch>
```

### 8.3 Filesystem & Configuration Hardening
* Set `sites/default/settings.php` read-only (`chmod 0444`) and owned by a non-web deployment user (`root` or deploy user, never `www-data`).
* Disable PHP execution inside writable upload directories (`sites/*/files/`).
* Remove or disable unused PHP database extensions (`pdo_sqlite` / `sqlite3`) in production PHP-FPM pools if the site runs on MariaDB/MySQL or PostgreSQL.

---

## 9. Detection & Monitoring Guidance

Because both `CVE-2026-132165` and `CVE-2026-136716` are actively exploited in the wild and included in CISA KEV, remediation must be accompanied by **retrospective compromise hunting**.

### 9.1 Indicators of Compromise (IoCs) & Behavioral Signals

| Category | Indicator / Anomaly | Priority | Notes |
| :--- | :--- | :--- | :--- |
| **HTTP Access Logs** | Any `GET` or `POST` request to `/core/install.php` or `/core/install.php/*` returning `200`, `302`, or `500` on an already-installed site | **CRITICAL** | Check both `200 OK` (installer rendered/submitted) and bursts of `500`/`503` preceding a `200`. |
| **Web Evasion Logs** | Requests containing `PATH_INFO` suffixes (`/core/install.php/foo`), case variants (`/CORE/INSTALL.PHP`), or query parameters (`?profile=`, `?langcode=`) | **HIGH** | Strong indicator of automated scanning and WAF/NGINX bypass attempts. |
| **Traffic Spikes** | Sudden high-concurrency request bursts from single IPs or botnets targeting dynamic pages immediately prior to `/core/install.php` requests | **HIGH** | Characteristic signature of connection/ephemeral-port exhaustion priming. |
| **PHP / DB Error Logs** | Spikes in `SQLSTATE[HY000] [1040] Too many connections`, `EMFILE`, or `Cannot assign requested address` (`EADDRNOTAVAIL`) correlated with `install.php` | **HIGH** | Indicates active attempt to trigger fail-open exhaustion behavior. |
| **Filesystem Artifacts** | Unexpected `.php`, `.sqlite`, or `.db` files inside `sites/default/files/` or modified `sites/default/settings.php` timestamps | **CRITICAL** | Strong evidence of SQLite webshell deployment or config tampering. |
| **Drupal Account Audit** | Altered email, username, or password hash on **UID 1**; newly created accounts with `administrator` role; suspicious rows in `sessions` | **CRITICAL** | Direct evidence of post-bypass site takeover (`SA-CORE-2026-017` or `019`). |

### 9.2 Fast Retrospective Triage Commands (Read-Only)

**1. Hunt Web Server Logs for Installer Activity:**
```bash
grep -iE "install\.php" /var/log/nginx/*access*.log /var/log/apache2/*access*.log 2>/dev/null
```

**2. Inspect Drupal Core State & UID 1 Integrity via Drush:**
```bash
drush state:get install_task
drush state:get install_session_token
drush user:information --uid=1
drush sqlq "SELECT uid, name, mail, status, access, login FROM users_field_data WHERE uid = 1 OR uid IN (SELECT entity_id FROM user__roles WHERE roles_target_id = 'administrator');"
```

**3. Scan Writable Upload Directories for Rogue PHP or SQLite Payloads:**
```bash
find /var/www/html/web/sites/*/files -type f \( -name "*.php*" -o -name "*.phtml" -o -name "*.sqlite*" \) -ls
```

---

## 10. Lessons Learned

1. **Availability Faults Must Never Degrade Security Boundaries:**
   The Fail2Install vulnerability illustrates a subtle class of architectural flaws: **availability-to-security coupling**. When an application falls back to a permissive or uninitialized workflow because an external service (database, cache, identity provider) temporarily fails or times out, attackers can intentionally weaponize DoS/resource starvation to achieve authentication bypass. Security checks must always **fail closed**.
2. **Infrastructure & Kernel Limits Are Part of the Threat Model:**
   Application threat modeling often treats the network stack and database connection pool as reliable abstractions. Searchlight Cyber's TCP source port exhaustion research proved that `TIME_WAIT` port limits (`ip_local_port_range`) and file descriptor limits (`RLIMIT_NOFILE`) directly influence PHP exception paths. Using Unix domain sockets for co-located databases or proper connection pooling reduces ephemeral port exhaustion surface.
3. **Code Patches Alone Do Not Remediate Persistent State Bugs:**
   The emergency follow-up (`SA-CORE-2026-019`) demonstrated that patching application binaries is insufficient when vulnerabilities depend on legacy or interrupted **database state**. Patch validation pipelines must verify both code updates and database update hooks (`drush updatedb`).
4. **Defense-in-Depth Eliminates Single-Point Application Failures:**
   Sites that proactively blocked `/core/install.php` at the NGINX, Apache, or WAF layer—following longstanding Drupal production hardening guidance—were completely immune to **both** `CVE-2026-132165` and `CVE-2026-136716`, even before emergency patches arrived. Removing or denying post-install provisioning endpoints at the perimeter transforms a CVSS 9.8 critical emergency into a non-event.

---

## 11. Conclusion

The November 2026 Drupal installer crisis—spanning **Fail2Install (`CVE-2026-132165` / `SA-CORE-2026-017`)** and its follow-up **`CVE-2026-136716` (`SA-CORE-2026-019`)**—represents a landmark case study in modern web application security. By exploiting fail-open error handling via database and TCP resource exhaustion, and subsequently targeting unfinalized database installation states, threat actors converted a dormant setup script into a reliable pre-authentication site-takeover and RCE vector.

Durable protection requires three coordinated layers: upgrading to fully patched Drupal core releases (`10.6.23+`, `11.3.23+`, `11.4.14+`), executing mandatory database state updates (`drush updatedb`) to enforce `install_task = 'done'`, and permanently denying HTTP access to `/core/install.php` (including `PATH_INFO` variants) at the web server perimeter. Ultimately, Fail2Install reinforces an enduring engineering truth: **systems must fail closed, and provisioning interfaces have no place on exposed production perimeters.**

---

## 12. References

1. Drupal Security Team. *SA-CORE-2026-017: Drupal Core - Highly Critical - Remote Code Execution / Access Bypass*. Published November 18, 2026. `https://www.drupal.org/sa-core-2026-017`
2. Drupal Security Team. *SA-CORE-2026-019: Drupal Core - Highly Critical - Access Bypass*. Published November 25, 2026. `https://www.drupal.org/sa-core-2026-019`
3. National Vulnerability Database (NVD) / MITRE CVE Program. *CVE-2026-132165: Drupal Core Installer Improper Access Control / Fail2Install*. `https://nvd.nist.gov/vuln/detail/CVE-2026-132165`
4. National Vulnerability Database (NVD) / MITRE CVE Program. *CVE-2026-136716: Drupal Core Improper Check for Unusual or Exceptional Conditions (CWE-754)*. `https://nvd.nist.gov/vuln/detail/CVE-2026-136716`
5. U.S. Cybersecurity and Infrastructure Security Agency (CISA). *Known Exploited Vulnerabilities (KEV) Catalog — Entries for CVE-2026-132165 (Added Nov 24, 2026) and CVE-2026-136716 (Added Nov 27, 2026)*. `https://www.cisa.gov/known-exploited-vulnerabilities-catalog`
6. Searchlight Cyber Security Research. *Fail2Install: Turning System Limits into Pre-Auth RCE in Drupal*. November 2026. `https://slcyber.io/`
7. Anthropic OSS Security Disclosures. *Advisory Tracking Record `ANT-2026-GMRPK0BU` (Drupal Installer Vulnerability Discovery)*. November 2026.
8. MITRE Corporation. *MITRE ATT&CK Enterprise Matrix (Techniques T1595.002, T1499.003, T1190, T1505.003, T1098, T1059.004)*. `https://attack.mitre.org/`
