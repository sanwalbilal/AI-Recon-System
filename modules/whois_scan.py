import whois as whois_module
from rich.console import Console
from rich.table import Table
from rich.panel import Panel

console = Console()
# Yeh function add karo file ke top mein
def format_date(date_val):
    if not date_val:
        return "N/A"
    if isinstance(date_val, list):
        date_val = date_val[0]
    try:
        return date_val.strftime("%B %d, %Y")
    except:
        return str(date_val)

def run_whois(target):
    console.print(Panel(f"[bold cyan]🔍 WHOIS Lookup: {target}[/bold cyan]"))
    
    try:
        w = whois_module.whois(target)
        
        # Table banao
        table = Table(show_header=True, header_style="bold magenta")
        table.add_column("Field", style="cyan", width=20)
        table.add_column("Value", style="white")
        
        # Data add karo
        table.add_row("Domain Name",    str(w.domain_name or "N/A"))
        table.add_row("Registrar",      str(w.registrar or "N/A"))
        table.add_row("Creation Date",  str(w.creation_date or "N/A"))
        table.add_row("Expiry Date",    str(w.expiration_date or "N/A"))
        table.add_row("Updated Date",   str(w.updated_date or "N/A"))
        table.add_row("Name Servers",   str(w.name_servers or "N/A"))
        table.add_row("Status",         str(w.status or "N/A"))
        table.add_row("Emails",         str(w.emails or "N/A"))
        table.add_row("Country",        str(w.country or "N/A"))
        table.add_row("Organization",   str(w.org or "N/A"))
        
        console.print(table)
        
        # Dictionary return karo (AI analysis ke liye)
        return {
            "domain":        str(w.domain_name),
            "registrar":     str(w.registrar),
            "creation_date": format_date(w.creation_date),
            "expiry_date":   format_date(w.expiration_date),
            "name_servers":  str(w.name_servers),
            "emails":        str(w.emails),
            "country":       str(w.country),
            "org":           str(w.org)
        }
        
    except Exception as e:
        console.print(f"[bold red]❌ WHOIS Error: {e}[/bold red]")
        return {}