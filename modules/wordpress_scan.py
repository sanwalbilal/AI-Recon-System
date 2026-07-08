import requests
import re
import json
from bs4 import BeautifulSoup
from rich.console import Console
from rich.table import Table
from rich.panel import Panel

console = Console()

# Common WordPress paths
WP_PATHS = {
    "readme":        "/readme.html",
    "license":       "/license.txt",
    "wp_config_bak": "/wp-config.php.bak",
    "wp_config_old": "/wp-config.old",
    "debug_log":     "/wp-content/debug.log",
    "error_log":     "/error_log",
    "xmlrpc":        "/xmlrpc.php",
    "wp_cron":       "/wp-cron.php",
    "install":       "/wp-admin/install.php",
    "upgrade":       "/wp-admin/upgrade.php",
    "env":           "/.env",
    "git":           "/.git/config",
    "htaccess":      "/.htaccess",
    "backup_zip":    "/backup.zip",
    "db_sql":        "/db.sql",
    "wp_json_users": "/wp-json/wp/v2/users",
    "wp_json_posts": "/wp-json/wp/v2/posts",
    "wp_json_media": "/wp-json/wp/v2/media",
}

# Known vulnerable plugins (common ones)
KNOWN_VULN_PLUGINS = [
    "contact-form-7",
    "woocommerce",
    "elementor",
    "yoast-seo",
    "wordfence",
    "wpforms-lite",
    "smart-slider-3",
    "revslider",
    "wp-file-manager",
    "duplicator",
    "backup-buddy",
    "wp-super-cache",
    "w3-total-cache",
]

def get_base_url(target):
    # Strip scheme if already present
    if target.startswith("http://"):
        target = target[7:]
    elif target.startswith("https://"):
        target = target[8:]
    
    # Remove trailing slash
    target = target.rstrip("/")
    
    for scheme in ["https", "http"]:
        try:
            r = requests.get(
                f"{scheme}://{target}",
                timeout=10,
                headers={"User-Agent": "Mozilla/5.0"}
            )
            return f"{scheme}://{target}"
        except:
            continue
    return f"http://{target}"

def detect_wp_version(base_url):
    version = None
    sources = []

    # Method 1 — readme.html
    try:
        r = requests.get(f"{base_url}/readme.html", timeout=8)
        if r.status_code == 200:
            match = re.search(r'Version\s*([\d.]+)', r.text)
            if match:
                version = match.group(1)
                sources.append("readme.html")
    except:
        pass

    # Method 2 — Meta generator tag
    try:
        r = requests.get(base_url, timeout=8)
        match = re.search(
            r'<meta name="generator" content="WordPress ([\d.]+)"',
            r.text, re.IGNORECASE
        )
        if match:
            version = match.group(1)
            sources.append("meta generator")
    except:
        pass

    # Method 3 — RSS feed
    try:
        r = requests.get(f"{base_url}/?feed=rss2", timeout=8)
        match = re.search(r'<generator>.*?WordPress/([\d.]+)', r.text)
        if match:
            version = match.group(1)
            sources.append("RSS feed")
    except:
        pass

    # Method 4 — wp-links-opml.php
    try:
        r = requests.get(f"{base_url}/wp-links-opml.php", timeout=8)
        match = re.search(r'generator="WordPress/([\d.]+)"', r.text)
        if match:
            version = match.group(1)
            sources.append("wp-links-opml")
    except:
        pass

    return version, sources

def enumerate_users(base_url):
    users = []

    # Method 1 — REST API
    try:
        r = requests.get(
            f"{base_url}/wp-json/wp/v2/users",
            timeout=10,
            headers={"User-Agent": "Mozilla/5.0"}
        )
        if r.status_code == 200:
            data = r.json()
            for user in data:
                users.append({
                    "id":   user.get("id"),
                    "name": user.get("name"),
                    "slug": user.get("slug"),
                    "link": user.get("link", "")
                })
    except:
        pass

    # Method 2 — Author enumeration
    if not users:
        for i in range(1, 6):
            try:
                r = requests.get(
                    f"{base_url}/?author={i}",
                    timeout=8,
                    allow_redirects=True,
                    headers={"User-Agent": "Mozilla/5.0"}
                )
                match = re.search(r'/author/([^/]+)/', r.url)
                if match:
                    users.append({
                        "id":   i,
                        "name": match.group(1),
                        "slug": match.group(1),
                        "link": r.url
                    })
            except:
                pass

    return users

def enumerate_plugins(base_url, html_content=""):
    plugins = []

    # Method 1 — From HTML source
    if not html_content:
        try:
            r = requests.get(base_url, timeout=10,
                           headers={"User-Agent": "Mozilla/5.0"})
            html_content = r.text
        except:
            pass

    # Extract plugin names from wp-content/plugins URLs
    plugin_pattern = re.findall(
        r'/wp-content/plugins/([a-zA-Z0-9_-]+)/',
        html_content
    )
    found_plugins = list(set(plugin_pattern))

    # Check each plugin for readme
    for plugin in found_plugins[:20]:
        plugin_info = {
            "name":    plugin,
            "version": "Unknown",
            "status":  "Active",
            "vuln":    plugin in KNOWN_VULN_PLUGINS
        }

        # Try to get plugin version
        try:
            r = requests.get(
                f"{base_url}/wp-content/plugins/{plugin}/readme.txt",
                timeout=5
            )
            if r.status_code == 200:
                match = re.search(r'Stable tag:\s*([\d.]+)', r.text, re.IGNORECASE)
                if match:
                    plugin_info["version"] = match.group(1)
        except:
            pass

        plugins.append(plugin_info)

    return plugins

def check_sensitive_paths(base_url):
    findings = []

    for name, path in WP_PATHS.items():
        try:
            r = requests.get(
                f"{base_url}{path}",
                timeout=8,
                headers={"User-Agent": "Mozilla/5.0"},
                allow_redirects=False
            )

            if r.status_code in [200, 403]:
                risk = "HIGH"
                if name in ["readme", "license"]:
                    risk = "MEDIUM"
                elif name in ["wp_json_users", "xmlrpc", "debug_log",
                             "wp_config_bak", "git", "env"]:
                    risk = "CRITICAL"

                findings.append({
                    "name":   name,
                    "path":   path,
                    "status": r.status_code,
                    "risk":   risk,
                    "size":   len(r.content)
                })
        except:
            pass

    return findings

def check_xmlrpc(base_url):
    result = {
        "accessible":   False,
        "brute_force":  False,
        "multicall":    False
    }

    try:
        # Check if accessible
        r = requests.get(
            f"{base_url}/xmlrpc.php",
            timeout=8,
            headers={"User-Agent": "Mozilla/5.0"}
        )
        if r.status_code == 200 and "XML-RPC" in r.text:
            result["accessible"] = True

            # Check multicall (amplification attack)
            payload = """<?xml version="1.0" encoding="utf-8"?>
<methodCall>
  <methodName>system.listMethods</methodName>
  <params></params>
</methodCall>"""
            r2 = requests.post(
                f"{base_url}/xmlrpc.php",
                data=payload,
                timeout=8,
                headers={"Content-Type": "text/xml"}
            )
            if "wp.getUsersBlogs" in r2.text:
                result["brute_force"] = True
            if "system.multicall" in r2.text:
                result["multicall"] = True

    except:
        pass

    return result

def run_wordpress_scan(target):
    console.print(Panel(
        f"[bold cyan]WordPress Deep Scan: {target}[/bold cyan]"
    ))

    results = {
        "is_wordpress": False,
        "version":      None,
        "users":        [],
        "plugins":      [],
        "sensitive":    [],
        "xmlrpc":       {},
        "issues":       []
    }

    base_url = get_base_url(target)
    console.print(f"[green]Connected: {base_url}[/green]\n")

    # ── WordPress Detection ───────────────────────────────────
    try:
        r = requests.get(base_url, timeout=10,
                        headers={"User-Agent": "Mozilla/5.0"})
        if any(wp in r.text for wp in [
            "wp-content", "wp-includes", "WordPress"
        ]):
            results["is_wordpress"] = True
            console.print("[bold green]WordPress Detected![/bold green]")
        else:
            console.print("[yellow]WordPress not detected[/yellow]")
            return results
    except Exception as e:
        console.print(f"[red]Connection error: {e}[/red]")
        return results

    # ── Version Detection ─────────────────────────────────────
    console.print("\n[bold yellow]Detecting WordPress Version...[/bold yellow]")
    version, sources = detect_wp_version(base_url)

    if version:
        results["version"] = version
        console.print(f"[red]WordPress Version: {version}[/red]")
        console.print(f"[yellow]Found via: {', '.join(sources)}[/yellow]")
        results["issues"].append(
            f"WordPress version {version} exposed via {', '.join(sources)}"
        )
    else:
        console.print("[green]Version hidden[/green]")

    # ── User Enumeration ──────────────────────────────────────
    console.print("\n[bold yellow]Enumerating Users...[/bold yellow]")
    users = enumerate_users(base_url)
    results["users"] = users

    if users:
        user_table = Table(show_header=True, header_style="bold magenta")
        user_table.add_column("ID",       style="cyan",  width=6)
        user_table.add_column("Username", style="red",   width=20)
        user_table.add_column("Display",  style="white", width=20)
        user_table.add_column("Profile",  style="white", width=35)

        for u in users:
            user_table.add_row(
                str(u.get("id",   "")),
                str(u.get("slug", "")),
                str(u.get("name", "")),
                str(u.get("link", ""))[:35]
            )
        console.print(user_table)
        results["issues"].append(
            f"User enumeration possible — {len(users)} users found!"
        )
    else:
        console.print("[green]No users enumerated[/green]")

    # ── Plugin Enumeration ────────────────────────────────────
    console.print("\n[bold yellow]Enumerating Plugins...[/bold yellow]")
    try:
        r = requests.get(base_url, timeout=10,
                        headers={"User-Agent": "Mozilla/5.0"})
        plugins = enumerate_plugins(base_url, r.text)
    except:
        plugins = enumerate_plugins(base_url)

    results["plugins"] = plugins

    if plugins:
        plugin_table = Table(show_header=True, header_style="bold magenta")
        plugin_table.add_column("Plugin",     style="cyan",  width=30)
        plugin_table.add_column("Version",    style="white", width=12)
        plugin_table.add_column("Known Vuln", style="white", width=14)

        for p in plugins:
            vuln_str = "[red]YES - CHECK![/red]" if p["vuln"] else "[green]Not Listed[/green]"
            plugin_table.add_row(p["name"], p["version"], vuln_str)

        console.print(plugin_table)

        vuln_count = sum(1 for p in plugins if p["vuln"])
        if vuln_count:
            results["issues"].append(
                f"{vuln_count} potentially vulnerable plugins found!"
            )
    else:
        console.print("[yellow]No plugins found[/yellow]")

    # ── Sensitive Paths ───────────────────────────────────────
    console.print("\n[bold yellow]Checking Sensitive Paths...[/bold yellow]")
    sensitive = check_sensitive_paths(base_url)
    results["sensitive"] = sensitive

    if sensitive:
        sens_table = Table(show_header=True, header_style="bold magenta")
        sens_table.add_column("Path",   style="cyan",  width=30)
        sens_table.add_column("Status", style="white", width=10)
        sens_table.add_column("Size",   style="white", width=12)
        sens_table.add_column("Risk",   style="white", width=12)

        for s in sensitive:
            risk_color = (
                "bold red" if s["risk"] == "CRITICAL" else
                "red"      if s["risk"] == "HIGH"     else
                "yellow"
            )
            sens_table.add_row(
                s["path"],
                str(s["status"]),
                f"{s['size']} bytes",
                f"[{risk_color}]{s['risk']}[/{risk_color}]"
            )
        console.print(sens_table)

        critical = [s for s in sensitive if s["risk"] == "CRITICAL"]
        if critical:
            results["issues"].append(
                f"{len(critical)} CRITICAL paths exposed!"
            )
    else:
        console.print("[green]No sensitive paths found[/green]")

    # ── XML-RPC ───────────────────────────────────────────────
    console.print("\n[bold yellow]Checking XML-RPC...[/bold yellow]")
    xmlrpc = check_xmlrpc(base_url)
    results["xmlrpc"] = xmlrpc

    if xmlrpc["accessible"]:
        console.print("[red]XML-RPC is ENABLED![/red]")
        if xmlrpc["brute_force"]:
            console.print("[bold red]Brute force attack possible via XML-RPC![/bold red]")
            results["issues"].append("XML-RPC enabled — brute force possible!")
        if xmlrpc["multicall"]:
            console.print("[bold red]system.multicall enabled — amplification attack possible![/bold red]")
            results["issues"].append("XML-RPC multicall — DDoS amplification possible!")
    else:
        console.print("[green]XML-RPC disabled or not accessible[/green]")

    # ── Summary ───────────────────────────────────────────────
    console.print(Panel(
        f"[bold]WordPress Scan Complete![/bold]\n\n"
        f"Version:         {results['version'] or 'Hidden'}\n"
        f"Users Found:     {len(results['users'])}\n"
        f"Plugins Found:   {len(results['plugins'])}\n"
        f"Sensitive Paths: {len(results['sensitive'])}\n"
        f"XML-RPC:         {'ENABLED' if xmlrpc['accessible'] else 'Disabled'}\n"
        f"Issues Found:    {len(results['issues'])}",
        title="[bold green]Summary[/bold green]",
        border_style="green"
    ))

    return results