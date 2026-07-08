import requests
import threading
from queue import Queue
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.progress import Progress, SpinnerColumn, TextColumn

console = Console()

# Interesting status codes
INTERESTING_CODES = [200, 201, 204, 301, 302, 403, 405, 500]
SUCCESS_CODES     = [200, 201, 204]
REDIRECT_CODES    = [301, 302]
FORBIDDEN_CODES   = [403, 405]

def check_path(base_url, path, results, lock):
    try:
        headers = {
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"
        }
        url = f"{base_url}/{path.strip('/')}"
        r   = requests.get(url, headers=headers, timeout=5, allow_redirects=False)

        if r.status_code in INTERESTING_CODES:
            size = len(r.content)
            with lock:
                results.append({
                    "path":   path,
                    "url":    url,
                    "status": r.status_code,
                    "size":   size
                })
    except:
        pass

def run_dir_bruteforce(target, wordlist_path="wordlists/directories.txt"):
    console.print(Panel(f"[bold cyan]Directory Bruteforce: {target}[/bold cyan]"))

    results  = []
    lock     = threading.Lock()

    # Base URL
    base_url = f"http://{target}"
    try:
        requests.get(f"https://{target}", timeout=5)
        base_url = f"https://{target}"
    except:
        pass

    # Load wordlist
    try:
        with open(wordlist_path, "r") as f:
            paths = [line.strip() for line in f if line.strip()]
    except:
        console.print("[red]Wordlist not found! Using default paths...[/red]")
        paths = [
            "admin", "login", "dashboard", "backup", "config",
            "test", "dev", "api", ".git", ".env", "phpinfo.php",
            "wp-admin", "administrator", "panel", "uploads",
            "config.php", "database.php", "info.php", "shell.php"
        ]

    console.print(f"[yellow]Scanning {len(paths)} paths on {base_url}...[/yellow]\n")

    # Threaded scanning
    queue   = Queue()
    threads = []

    for path in paths:
        queue.put(path)

    def worker():
        while not queue.empty():
            try:
                path = queue.get(timeout=1)
                check_path(base_url, path, results, lock)
                queue.task_done()
            except:
                break

    # 20 threads
    for _ in range(20):
        t = threading.Thread(target=worker)
        t.daemon = True
        t.start()
        threads.append(t)

    for t in threads:
        t.join()

    # Display results
    if results:
        # Sort by status
        results.sort(key=lambda x: x["status"])

        table = Table(show_header=True, header_style="bold magenta")
        table.add_column("Status", style="white", width=8)
        table.add_column("Path",   style="cyan",  width=35)
        table.add_column("Size",   style="white", width=10)
        table.add_column("Risk",   style="white", width=20)

        for r in results:
            status = r["status"]
            path   = r["path"]
            size   = f"{r['size']} bytes"

            # Color code status
            if status in SUCCESS_CODES:
                status_str = f"[green]{status}[/green]"
            elif status in REDIRECT_CODES:
                status_str = f"[yellow]{status}[/yellow]"
            elif status in FORBIDDEN_CODES:
                status_str = f"[red]{status}[/red]"
            else:
                status_str = f"[white]{status}[/white]"

            # Risk assessment
            high_risk = [
                ".git", ".env", "config", "backup", "shell",
                "phpinfo", "phpmyadmin", "database", "passwd",
                "wp-config", "config.php", "db.php"
            ]
            medium_risk = [
                "admin", "login", "dashboard", "panel",
                "administrator", "manager", "console"
            ]

            if any(h in path.lower() for h in high_risk):
                risk = "[red]HIGH[/red]"
            elif any(m in path.lower() for m in medium_risk):
                risk = "[yellow]MEDIUM[/yellow]"
            else:
                risk = "[green]LOW[/green]"

            table.add_row(status_str, r["url"], size, risk)

        console.print(table)
        console.print(f"\n[bold green]Found {len(results)} interesting paths![/bold green]")

        # High risk summary
        high_risk_found = [
            r for r in results
            if any(h in r["path"].lower() for h in [
                ".git", ".env", "config", "backup",
                "shell", "phpinfo", "database"
            ])
        ]
        if high_risk_found:
            console.print("\n[bold red]HIGH RISK Findings:[/bold red]")
            for r in high_risk_found:
                console.print(f"[red]  → {r['url']} (HTTP {r['status']})[/red]")

    else:
        console.print("[yellow]No interesting paths found[/yellow]")

    return results