import dns.resolver
from rich.console import Console
from rich.table import Table
from rich.panel import Panel

console = Console()

def run_dns(target):
    console.print(Panel(f"[bold cyan]🌐 DNS Enumeration: {target}[/bold cyan]"))
    
    results = {}
    record_types = ["A", "MX", "NS", "TXT", "CNAME"]
    
    table = Table(show_header=True, header_style="bold magenta")
    table.add_column("Record Type", style="cyan", width=15)
    table.add_column("Value", style="white")
    
    for record_type in record_types:
        try:
            answers = dns.resolver.resolve(target, record_type)
            values = []
            
            for rdata in answers:
                values.append(str(rdata))
                table.add_row(record_type, str(rdata))
                
            results[record_type] = values
            
        except dns.resolver.NoAnswer:
            table.add_row(record_type, "[yellow]No record found[/yellow]")
            results[record_type] = []
            
        except dns.resolver.NXDOMAIN:
            console.print(f"[bold red]❌ Domain does not exist![/bold red]")
            return {}
            
        except Exception as e:
            table.add_row(record_type, f"[red]Error: {e}[/red]")
            results[record_type] = []
    
    console.print(table)
    
    # Extra checks
    console.print("\n[bold yellow]📋 DNS Security Checks:[/bold yellow]")
    
    # SPF check
    if results.get("TXT"):
        spf_found = any("spf" in str(r).lower() for r in results["TXT"])
        if spf_found:
            console.print("[green]✅ SPF Record Found[/green]")
        else:
            console.print("[red]⚠️  SPF Record Missing — Email spoofing possible![/red]")
    
    # DMARC check
    try:
        dmarc = dns.resolver.resolve(f"_dmarc.{target}", "TXT")
        console.print("[green]✅ DMARC Record Found[/green]")
        results["DMARC"] = [str(r) for r in dmarc]
    except:
        console.print("[red]⚠️  DMARC Record Missing![/red]")
        results["DMARC"] = []
    
    return results