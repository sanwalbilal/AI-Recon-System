import socket
import sys
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
import os

os.environ["PATH"] += r";C:\Program Files (x86)\Nmap"

# Try to import nmap, but don't fail if it's not available
try:
    import nmap
    NMAP_AVAILABLE = True
except (ImportError, Exception):
    NMAP_AVAILABLE = False

console = Console()

# Common ports aur unki descriptions
PORT_INFO = {
    21:   "FTP — File Transfer (Insecure!)",
    22:   "SSH — Secure Remote Access",
    23:   "Telnet — Remote Access (Very Insecure!)",
    25:   "SMTP — Mail Server",
    53:   "DNS — Domain Name System",
    80:   "HTTP — Web Server",
    110:  "POP3 — Email",
    143:  "IMAP — Email",
    443:  "HTTPS — Secure Web Server",
    445:  "SMB — File Sharing",
    3306: "MySQL — Database",
    3389: "RDP — Remote Desktop",
    8080: "HTTP Alt — Web Server",
    8443: "HTTPS Alt — Secure Web",
}

# Risk levels
HIGH_RISK_PORTS  = [21, 23, 445, 3389]
MEDIUM_RISK_PORTS = [25, 110, 143, 3306]

def get_risk(port):
    if port in HIGH_RISK_PORTS:
        return "[bold red]HIGH[/bold red]"
    elif port in MEDIUM_RISK_PORTS:
        return "[bold yellow]MEDIUM[/bold yellow]"
    else:
        return "[bold green]LOW[/bold green]"

def check_port_socket(host, port, timeout=2):
    """Fallback method: Check if port is open using raw sockets"""
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        result = sock.connect_ex((host, port))
        sock.close()
        return result == 0
    except (socket.error, socket.timeout):
        return False

def run_port_scan_socket_fallback(target):
    """Fallback port scanning using socket connections (no nmap required)"""
    console.print(Panel(f"[bold cyan]🔓 Port Scanner (Socket Mode): {target}[/bold cyan]"))
    console.print("[yellow]⏳ Scanning ports...[/yellow]\n")

    results = {
        "open_ports": [],
        "high_risk":  [],
        "medium_risk": [],
        "low_risk":   []
    }

    try:
        table = Table(show_header=True, header_style="bold magenta")
        table.add_column("Port",    style="cyan",  width=8)
        table.add_column("State",   style="white", width=10)
        table.add_column("Service", style="white", width=20)
        table.add_column("Risk",    style="white", width=10)

        for port in PORT_INFO.keys():
            is_open = check_port_socket(target, port)
            state = "open" if is_open else "closed"
            service = PORT_INFO.get(port, "Unknown")
            risk = get_risk(port)

            if is_open:
                table.add_row(
                    str(port),
                    state,
                    service,
                    risk
                )

                port_data = {
                    "port":    port,
                    "state":   state,
                    "service": service,
                    "version": ""
                }
                results["open_ports"].append(port_data)

                if port in HIGH_RISK_PORTS:
                    results["high_risk"].append(port_data)
                elif port in MEDIUM_RISK_PORTS:
                    results["medium_risk"].append(port_data)
                else:
                    results["low_risk"].append(port_data)

        if results["open_ports"]:
            console.print(table)

        # Summary
        console.print(f"\n[bold]📊 Summary:[/bold]")
        console.print(f"[red]🔴 High Risk Ports:   {len(results['high_risk'])}[/red]")
        console.print(f"[yellow]🟡 Medium Risk Ports: {len(results['medium_risk'])}[/yellow]")
        console.print(f"[green]🟢 Low Risk Ports:    {len(results['low_risk'])}[/green]")

        if not results["open_ports"]:
            console.print("[yellow]⚠️  No open ports found[/yellow]")

    except Exception as e:
        console.print(f"[bold red]❌ Port Scan Error: {e}[/bold red]")

    return results

def run_port_scan(target):
    """Main port scanning function with nmap support and fallback"""
    
    # If nmap is not available, use socket fallback
    if not NMAP_AVAILABLE:
        console.print("[yellow]⚠️  Nmap not installed. Using socket-based scanning (limited functionality)...[/yellow]")
        return run_port_scan_socket_fallback(target)
    
    console.print(Panel(f"[bold cyan]🔓 Port Scanner: {target}[/bold cyan]"))
    console.print("[yellow]⏳ Scanning ports... (may take 1-2 mins)[/yellow]\n")

    results = {
        "open_ports": [],
        "high_risk":  [],
        "medium_risk": [],
        "low_risk":   []
    }

    try:
        nm = nmap.PortScanner()

        # Common ports scan
        ports = ",".join(str(p) for p in PORT_INFO.keys())
        nm.scan(target, ports, arguments="-sV --open")

        table = Table(show_header=True, header_style="bold magenta")
        table.add_column("Port",    style="cyan",  width=8)
        table.add_column("State",   style="white", width=10)
        table.add_column("Service", style="white", width=20)
        table.add_column("Version", style="white", width=25)
        table.add_column("Risk",    style="white", width=10)

        for host in nm.all_hosts():
            for proto in nm[host].all_protocols():
                for port in nm[host][proto].keys():
                    state   = nm[host][proto][port]["state"]
                    service = nm[host][proto][port]["name"]
                    version = nm[host][proto][port]["version"]
                    risk    = get_risk(port)

                    table.add_row(
                        str(port),
                        state,
                        service,
                        version or "Unknown",
                        risk
                    )

                    # Results store karo
                    port_data = {
                        "port":    port,
                        "state":   state,
                        "service": service,
                        "version": version
                    }
                    results["open_ports"].append(port_data)

                    if port in HIGH_RISK_PORTS:
                        results["high_risk"].append(port_data)
                    elif port in MEDIUM_RISK_PORTS:
                        results["medium_risk"].append(port_data)
                    else:
                        results["low_risk"].append(port_data)

        console.print(table)

        # Summary
        console.print(f"\n[bold]📊 Summary:[/bold]")
        console.print(f"[red]🔴 High Risk Ports:   {len(results['high_risk'])}[/red]")
        console.print(f"[yellow]🟡 Medium Risk Ports: {len(results['medium_risk'])}[/yellow]")
        console.print(f"[green]🟢 Low Risk Ports:    {len(results['low_risk'])}[/green]")

    except (OSError, Exception) as e:
        error_msg = str(e).lower()
        
        # Check if it's a nmap program not found error
        if "nmap" in error_msg or "not found" in error_msg or "program was not found" in error_msg:
            console.print("[yellow]⚠️  Nmap program not found in PATH. Switching to socket-based scanning...[/yellow]")
            return run_port_scan_socket_fallback(target)
        else:
            console.print(f"[bold red]❌ Port Scan Error: {e}[/bold red]")
            console.print("[yellow]💡 Falling back to socket-based scanning...[/yellow]")
            return run_port_scan_socket_fallback(target)

    return results