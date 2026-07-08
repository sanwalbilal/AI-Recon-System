import requests
from rich.console import Console
from rich.table import Table
from rich.panel import Panel

console = Console()

SECURITY_HEADERS = {
    "Strict-Transport-Security": {
        "desc": "HSTS — SSL stripping attacks se bachata hai",
        "risk": "HIGH"
    },
    "Content-Security-Policy": {
        "desc": "CSP — XSS attacks se bachata hai",
        "risk": "HIGH"
    },
    "X-Frame-Options": {
        "desc": "Clickjacking attacks se bachata hai",
        "risk": "MEDIUM"
    },
    "X-Content-Type-Options": {
        "desc": "MIME sniffing se bachata hai",
        "risk": "MEDIUM"
    },
    "Referrer-Policy": {
        "desc": "Referrer information leak rokta hai",
        "risk": "LOW"
    },
    "Permissions-Policy": {
        "desc": "Browser permissions control karta hai",
        "risk": "LOW"
    },
    "X-XSS-Protection": {
        "desc": "XSS filter enable karta hai",
        "risk": "MEDIUM"
    }
}

def run_header_analysis(target):
    console.print(Panel(f"[bold cyan]📋 HTTP Header Analysis: {target}[/bold cyan]"))

    results = {
        "present":  [],
        "missing":  [],
        "server":   None,
        "all_headers": {}
    }

    try:
        for scheme in ["https", "http"]:
            try:
                r = requests.get(
                    f"{scheme}://{target}",
                    timeout=10,
                    allow_redirects=True
                )
                headers = dict(r.headers)
                results["all_headers"] = headers
                console.print(f"[green]✅ Connected via {scheme.upper()}[/green]\n")
                break
            except:
                continue

        if not results["all_headers"]:
            console.print("[red]❌ Could not connect to target[/red]")
            return results

        # Server info check
        server = results["all_headers"].get("Server", "Hidden")
        results["server"] = server
        console.print(f"[yellow]🖥️  Server: {server}[/yellow]")

        # X-Powered-By check
        powered = results["all_headers"].get("X-Powered-By", None)
        if powered:
            console.print(f"[red]⚠️  X-Powered-By: {powered} (Technology exposed!)[/red]")

        # Security headers table
        console.print("\n[bold]🔐 Security Headers Check:[/bold]\n")

        table = Table(show_header=True, header_style="bold magenta")
        table.add_column("Header",  style="cyan",  width=30)
        table.add_column("Status",  style="white", width=12)
        table.add_column("Risk",    style="white", width=10)
        table.add_column("Details", style="white", width=35)

        for header, info in SECURITY_HEADERS.items():
            if header in results["all_headers"]:
                status = "[green]✅ Present[/green]"
                results["present"].append(header)
            else:
                status = "[red]❌ Missing[/red]"
                results["missing"].append(header)

            risk_color = {
                "HIGH":   "[red]HIGH[/red]",
                "MEDIUM": "[yellow]MEDIUM[/yellow]",
                "LOW":    "[green]LOW[/green]"
            }.get(info["risk"], info["risk"])

            table.add_row(
                header,
                status,
                risk_color,
                info["desc"]
            )

        console.print(table)

        # Summary
        console.print(f"\n[bold]📊 Headers Summary:[/bold]")
        console.print(f"[green]✅ Present: {len(results['present'])}[/green]")
        console.print(f"[red]❌ Missing: {len(results['missing'])}[/red]")

        # High risk missing headers
        high_risk_missing = [
            h for h in results["missing"]
            if SECURITY_HEADERS[h]["risk"] == "HIGH"
        ]
        if high_risk_missing:
            console.print(f"\n[bold red]🚨 High Risk Missing Headers:[/bold red]")
            for h in high_risk_missing:
                console.print(f"[red]  → {h}[/red]")

    except Exception as e:
        console.print(f"[bold red]❌ Header Analysis Error: {e}[/bold red]")

    return results