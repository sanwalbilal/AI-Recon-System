import requests
import dns.resolver
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from modules.config import SUBDOMAINS_WORDLIST

console = Console()

def check_subdomain(subdomain, target):
    full_domain = f"{subdomain}.{target}"
    try:
        dns.resolver.resolve(full_domain, "A")
        return full_domain
    except:
        return None

def get_status_code(subdomain):
    for scheme in ["https", "http"]:
        try:
            r = requests.get(
                f"{scheme}://{subdomain}",
                timeout=3,
                allow_redirects=True
            )
            return r.status_code
        except:
            pass
    return None

def run_subdomain_finder(target):
    console.print(Panel(f"[bold cyan]🔎 Subdomain Finder: {target}[/bold cyan]"))
    console.print(f"[yellow]⏳ Checking {len(SUBDOMAINS_WORDLIST)} subdomains...[/yellow]\n")

    found = []

    table = Table(show_header=True, header_style="bold magenta")
    table.add_column("Subdomain",   style="cyan",  width=35)
    table.add_column("IP Address",  style="white", width=20)
    table.add_column("Status Code", style="white", width=15)
    table.add_column("Risk",        style="white", width=10)

    for word in SUBDOMAINS_WORDLIST:
        result = check_subdomain(word, target)
        if result:
            # IP al karo
            try:
                ip = dns.resolver.resolve(result, "A")[0].to_text()
            except:
                ip = "Unknown"

            # Status code lo
            status = get_status_code(result)
            status_str = str(status) if status else "No Response"

            # Risk assess karo
            risky_words = ["admin", "dev", "test", "staging", "backup", "old"]
            risk = "[red]HIGH[/red]" if word in risky_words else "[green]LOW[/green]"

            table.add_row(result, ip, status_str, risk)

            found.append({
                "subdomain": result,
                "ip":        ip,
                "status":    status_str
            })

            console.print(f"[green]✅ Found: {result}[/green]")

    if found:
        console.print(f"\n")
        console.print(table)
        console.print(f"\n[bold green]🎯 Total Subdomains Found: {len(found)}[/bold green]")
    else:
        console.print("[yellow]⚠️  No subdomains found[/yellow]")

    return found