# Practical Mitigation & Hardening Guide: Drupal Fail2Install (`CVE-2026-132165` & `CVE-2026-136716`)

**Document ID:** SEC-OPS-2026-DRUPAL-F2I  
**Audience:** Linux System Administrators, DevOps / SRE Engineers, Web Platform Operators  
**Applies To:** Drupal Core 8.x, 9.x, 10.x, and 11.x (`SA-CORE-2026-017` & `SA-CORE-2026-019`)  
**Last Updated:** November 29, 2026  

---

## 1. Emergency Response Triage Order

Execute controls in the following priority sequence to stop active exploitation immediately, permanently patch the application and database state, and confirm no compromise occurred:

1. **Immediate Perimeter Block (0–15 Minutes):** Block all external HTTP requests to `/core/install.php` (including `PATH_INFO` suffixes and mixed-case variants) at NGINX, Apache, or CDN/WAF. This neutralizes **both** `CVE-2026-132165` and `CVE-2026-136716` without downtime.
2. **Core Upgrade & Database State Repair (Within SLA / CISA KEV Window):** Update Drupal Core to `10.6.23+`, `11.3.23+`, or `11.4.14+` **and run `drush updatedb`** (or `/update.php`) to repair incomplete `install_task` database states.
3. **Filesystem, PHP & DB Hardening:** Lock `settings.php` to read-only (`0444`), deny PHP execution inside `sites/*/files`, and configure Unix sockets / connection headroom.
4. **Compromise Hunting & Verification:** Audit access logs, verify `install_task == 'done'`, check UID 1 integrity, and verify blocks using `curl -I`.

---

## 2. Step 1: Immediate Web Server Blocking Rules

> [!WARNING]
> **Beware the NGINX `location =` Trap:** Never rely solely on `location = /core/install.php`. Under standard NGINX + PHP-FPM configurations using `fastcgi_split_path_info`, requests such as `GET /core/install.php/bypass` miss the exact `=` match, fall through to `location ~ \.php`, and still execute `core/install.php`.

### 2.1 NGINX Production Configuration

Add the following blocks inside your HTTPS `server { ... }` block (drop-in file available at [`configs/nginx-drupal-hardening.conf`](configs/nginx-drupal-hardening.conf)):

```nginx
# ==============================================================================
# Fail2Install Mitigation (CVE-2026-132165 & CVE-2026-136716)
# ==============================================================================

# 1. Primary Prefix Block (^~ stops evaluation of downstream ~ \.php$ regexes)
#    Blocks /core/install.php, /core/install.php/foo, and query strings.
location ^~ /core/install.php {
    deny all;
    return 403;
}

# 2. Case-Insensitive Regex Block (must appear BEFORE general PHP-FPM location!)
#    Catches /CORE/INSTALL.PHP or alternate legacy /install.php paths.
location ~* ^/(core/)?install\.php(/|$) {
    deny all;
    return 403;
}

# 3. Block PHP Execution inside Writable Upload Directories (including PATH_INFO)
#    Prevents RCE via dropped SQLite .php files in sites/default/files/
location ~* ^/sites/[^/]+/files/.*\.(php[0-9]?|phtml|phar|inc)(/|$) {
    deny all;
    return 403;
}

# 4. Block Direct Access to Sensitive Core / Settings Files (including PATH_INFO)
location ~* ^/sites/[^/]+/(settings|services).*\.php(/|$) {
    deny all;
    return 403;
}
```

**Reload NGINX Safely:**
```bash
sudo nginx -t && sudo systemctl reload nginx
```

---

### 2.2 Apache HTTP Server (2.4+) Production Configuration

#### Option A: VirtualHost / Global Server Config (Recommended)
Place inside your `<VirtualHost *:443>` block or `/etc/apache2/conf-available/drupal-hardening.conf` (drop-in file at [`configs/apache-drupal-hardening.conf`](configs/apache-drupal-hardening.conf)). Placing this outside `.htaccess` ensures Composer core upgrades never overwrite your perimeter rule.

```apache
# ==============================================================================
# Fail2Install Mitigation (CVE-2026-132165 & CVE-2026-136716)
# ==============================================================================

# 1. Block all requests to /core/install.php (including PATH_INFO & mixed case)
<LocationMatch "(?i)^/+(core/)?install\.php(/|$)">
    Require all denied
</LocationMatch>

# 2. Disable PHP Execution inside sites/*/files/ (blocks SQLite-to-PHP webshells)
<DirectoryMatch "^/var/www/.*/sites/[^/]+/files">
    <FilesMatch "\.(?i:php[0-9]?|phtml|phar|inc)$">
        Require all denied
    </FilesMatch>
    <IfModule mod_php.c>
        php_flag engine off
    </IfModule>
</DirectoryMatch>
```

**Test and Reload Apache:**
```bash
sudo apache2ctl -t && sudo systemctl reload apache2
# On RHEL / Rocky / AlmaLinux:
# sudo httpd -t && sudo systemctl reload httpd
```

#### Option B: `.htaccess` Fallback (Shared Hosting Only)
If you lack VirtualHost access, place these rules at the **top** of your webroot `.htaccess` (before Drupal's front-controller `index.php` rewrite rules):

```apache
<IfModule mod_rewrite.c>
    RewriteEngine On
    # Block /core/install.php and PATH_INFO variants (/core/install.php/foo)
    RewriteCond %{REQUEST_URI} ^/+(core/)?install\.php(/|$) [NC]
    RewriteRule ^ - [F,L]
</IfModule>
```

> [!IMPORTANT]
> **Composer Scaffold Caution:** Running `composer update drupal/core` overwrites `.htaccess` unless `drupal-scaffold` `file-mapping` excludes `.htaccess` or applies a persistent patch. Always verify `.htaccess` rules after every core deployment.

---

### 2.3 Optional File Removal (CI/CD Artifact Hardening)

For immutable container images or read-only build artifacts where web installation is never performed in production:
* Remove `web/core/install.php` during your container image build step (while preserving `composer` integrity in CI), **in addition to** keeping the NGINX/Apache `403` block active so requests do not fall through to Drupal's `index.php` 404 handler unnecessarily.

---

## 3. Step 2: Patch Drupal Core & Repair Database State

Upgrading PHP files alone leaves sites vulnerable to **`CVE-2026-136716` (`SA-CORE-2026-019`)** if the database retains an unfinalized `install_task` state.

### 3.1 Target Versions
* **Drupal 11.4.x:** `>= 11.4.14`
* **Drupal 11.3.x:** `>= 11.3.23`
* **Drupal 10.6.x:** `>= 10.6.23`

### 3.2 Composer Upgrade & Mandatory Database Hook Execution

```bash
# 1. Back up database and codebase prior to patching
drush sql:dump --gzip --result-file=/var/backups/drupal-pre-sa-core-2026-019.sql

# 2. Update Drupal Core (example for drupal/core-recommended)
composer update "drupal/core-*" --with-all-dependencies

# 3. CRITICAL FOR SA-CORE-2026-019: Execute pending database updates
#    Runs system_post_update_mark_installation_finished() to set install_task='done'
drush updatedb -y

# 4. Rebuild caches and verify final state
drush cache:rebuild
drush state:get install_task
drush state:get install_session_token
```

**Expected Verification Output:**
* `drush state:get install_task` MUST output: `'done'` (or `done`)
* `drush state:get install_session_token` MUST output nothing / `null`.

> [!NOTE]
> If your environment runs without Drush, temporarily authenticate as UID 1 / administrator and visit `https://<your-site>/update.php` immediately after deploying the updated codebase to execute pending database updates.

---

## 4. Step 3: Additional System & Drupal Hardening

### 4.1 Lock Down `settings.php` and `sites/default` Permissions
Ensuring the web server process (`www-data`, `nginx`, `apache`) **cannot write** to `settings.php` eliminates configuration overwrite vectors during installer abuse:

```bash
# Set ownership to root (or deploy user) and group to web server user
sudo chown root:www-data /var/www/html/web/sites/default
sudo chown root:www-data /var/www/html/web/sites/default/settings.php

# Directory: r-x for owner & group (550 or 555); File: read-only (440 or 444)
sudo chmod 550 /var/www/html/web/sites/default
sudo chmod 440 /var/www/html/web/sites/default/settings.php

# Verify settings.local.php or environment files are similarly read-only
sudo chmod 440 /var/www/html/web/sites/default/settings.*.php 2>/dev/null || true
```

### 4.2 Hardening `settings.php` Directives
Verify the following directives exist in `sites/default/settings.php`:

```php
// Restrict update.php access to authenticated administrators only
$settings['update_free_access'] = FALSE;

// Prevent UI-based file/module uploads from modifying the codebase
$settings['allow_authorize_operations'] = FALSE;

// Enforce strict Trusted Host Patterns to prevent Host-header poisoning
$settings['trusted_host_patterns'] = [
  '^www\.example\.com$',
  '^example\.com$',
];

// Keep config sync directory OUTSIDE the webroot
$settings['config_sync_directory'] = '../config/sync';
```

### 4.3 Disable Unused SQLite Driver in PHP (Eliminates SQLite Webshell Pivot)
If your production Drupal site runs on MySQL/MariaDB or PostgreSQL and does not require SQLite:
1. Inspect active PHP extensions: `php -m | grep -i sqlite`
2. Disable `pdo_sqlite` and `sqlite3` in your production PHP-FPM pool or `phpdismod` (e.g., `sudo phpdismod -s fpm pdo_sqlite sqlite3 && sudo systemctl reload php8.3-fpm`).
3. Ensure `sites/default/files/.htaccess` (Apache) and NGINX upload location blocks explicitly deny script execution.

### 4.4 Prevent TCP Source Port & DB Connection Exhaustion
Reduce infrastructure susceptibility to resource-exhaustion gadgets (`CVE-2026-132165` pattern):
1. **Use Unix Domain Sockets for Co-Located Databases:** If PHP-FPM and MariaDB/MySQL reside on the same host, set `'host' => 'localhost'` and `'unix_socket' => '/run/mysqld/mysqld.sock'` in `settings.php` instead of `'127.0.0.1'`. Unix sockets do not consume ephemeral TCP ports or linger in `TIME_WAIT`.
2. **Align PHP-FPM Workers with DB Capacity:** Ensure total `pm.max_children` across all PHP-FPM pools on a host stays comfortably below database `max_connections` (leaving reserve slots + MySQL `extra_max_connections` for administrative access).
3. **Add Rate-Limiting / WAF Rules:** Apply `limit_req_zone` in NGINX or upstream WAF rate limits on heavy unauthenticated dynamic routes (search, REST/JSON:API endpoints).

---

## 5. Step 4: Detection Checklist & Compromise Audit

Because both CVEs experienced active exploitation within 24 hours of disclosure, perform this triage on every production instance that had `/core/install.php` reachable prior to remediation.

### 5.1 Pre-Remediation & Post-Remediation Audit Checklist

- [ ] **Web Server Logs Reviewed:** Checked access logs from **November 17, 2026 to present** for any requests matching `install.php`.
- [ ] **PATH_INFO & Evasion Variants Checked:** Searched logs for `/core/install.php/` suffixes, mixed-case requests, or unusual query strings (`?profile=`, `?langcode=`).
- [ ] **Exhaustion Spikes Investigated:** Checked PHP-FPM, NGINX, and DB error logs for `Too many connections`, `EMFILE`, or `Cannot assign requested address` correlated with `install.php` hits.
- [ ] **Drupal State Validated:** Confirmed `install_task` equals `'done'` and `install_session_token` is empty.
- [ ] **UID 1 & Admin Accounts Audited:** Confirmed UID 1 username, email, and password changed timestamp (`changed`/`login`/`access`) match authorized records; confirmed no rogue users hold the `administrator` role.
- [ ] **Filesystem Integrity Checked:** Verified zero `.php`, `.phtml`, `.phar`, or unexpected `.sqlite` files inside `sites/*/files/` and verified `settings.php` checksum/mtime.
- [ ] **Database Tables Checked:** Verified no unexpected tables or altered `key_value` / `users_field_data` records.

### 5.2 Audit & Hunting Commands

```bash
# 1. Search NGINX & Apache logs for any installer hits (case-insensitive)
sudo grep -iE "install\.php" /var/log/nginx/*access*.log /var/log/apache2/*access*.log 2>/dev/null

# 2. Search for HTTP 200 or 302 responses specifically on install.php
sudo awk 'tolower($7) ~ /install\.php/ && ($9 == 200 || $9 == 302 || $9 == 500)' /var/log/nginx/access.log

# 3. Search PHP-FPM / DB logs for exhaustion symptoms
sudo grep -iE "Too many connections|too many clients|Too many open files|Cannot assign requested address" \
  /var/log/php*-fpm.log /var/log/mysql/error.log /var/log/postgresql/*.log 2>/dev/null

# 4. Inspect Drupal Administrator Users (Drush)
drush sqlq "SELECT uid, name, mail, status, FROM_UNIXTIME(created) AS created_at, FROM_UNIXTIME(login) AS last_login FROM users_field_data WHERE uid = 1 OR uid IN (SELECT entity_id FROM user__roles WHERE roles_target_id = 'administrator');"

# 5. Scan writable directories for unauthorized PHP or SQLite files
find /var/www/html/web/sites/*/files -type f \( -iname "*.php*" -o -iname "*.phtml" -o -iname "*.phar" -o -iname "*.sqlite*" -o -iname "*.db" \) -ls

# 6. Check recent file modifications in webroot (last 14 days)
find /var/www/html/web -mtime -14 -type f -name "*.php" -ls
```

---

## 6. Step 5: Verification Commands

Run these non-destructive verification commands against your hardened endpoint (`https://example.com`) immediately after applying patches and web-server rules (or execute the bundled script [`scripts/verify-mitigation.sh`](scripts/verify-mitigation.sh)).

### 6.1 Perimeter Block Verification (`curl`)

```bash
# 1. Standard installer path MUST return 403 Forbidden (or 404)
curl -sS -o /dev/null -w "GET /core/install.php -> HTTP %{http_code}\n" https://example.com/core/install.php

# 2. PATH_INFO bypass check MUST return 403 Forbidden (critical test for NGINX!)
curl -sS -o /dev/null -w "GET /core/install.php/bypass -> HTTP %{http_code}\n" https://example.com/core/install.php/bypass

# 3. Query-string bypass check MUST return 403 Forbidden
curl -sS -o /dev/null -w "GET /core/install.php?profile=standard -> HTTP %{http_code}\n" "https://example.com/core/install.php?profile=standard"

# 4. Case-sensitivity check MUST return 403 Forbidden
curl -sS -o /dev/null -w "GET /CORE/INSTALL.PHP -> HTTP %{http_code}\n" https://example.com/CORE/INSTALL.PHP

# 5. Root legacy path check MUST return 403 or 404
curl -sS -o /dev/null -w "GET /install.php -> HTTP %{http_code}\n" https://example.com/install.php

# 6. Confirm homepage still serves normally (200 OK)
curl -sS -o /dev/null -w "GET / -> HTTP %{http_code}\n" https://example.com/
```

**Passing Criteria:** Checks 1–5 all return `403` (or `404`), and Check 6 returns `200` (or expected site status).

### 6.2 Application State Verification (`drush`)

```bash
# Confirm Drupal Core version >= 10.6.23 / 11.3.23 / 11.4.14
drush status --field=drupal-version

# Confirm install_task state is strictly 'done'
drush state:get install_task

# Confirm no active/hanging install_session_token remains
drush state:get install_session_token

# Confirm zero pending database updates remain
drush updatedb:status
```
