import ssl
import socket
import datetime
from rich.console import Console
from rich.table import Table
from rich.panel import Panel

console = Console()

# Weak ciphers list
WEAK_CIPHERS = [
    "RC4", "DES", "3DES", "MD5", "NULL",
    "EXPORT", "anon", "ADH", "AECDH"
]

# TLS versions
TLS_VERSIONS = {
    "SSLv2":   {"label": "SSL v2",   "risk": "CRITICAL - Completely broken!"},
    "SSLv3":   {"label": "SSL v3",   "risk": "CRITICAL - POODLE vulnerable!"},
    "TLSv1":   {"label": "TLS v1.0", "risk": "HIGH - Deprecated!"},
    "TLSv1.1": {"label": "TLS v1.1", "risk": "HIGH - Deprecated!"},
    "TLSv1.2": {"label": "TLS v1.2", "risk": "LOW - Acceptable"},
    "TLSv1.3": {"label": "TLS v1.3", "risk": "NONE - Most Secure"},
}

def get_certificate(target, port=443):
    try:
        context = ssl.create_default_context()
        conn = socket.create_connection((target, port), timeout=5)
        sock = context.wrap_socket(conn, server_hostname=target)
        cert = sock.getpeercert()
        cipher = sock.cipher()
        tls_version = sock.version()
        sock.close()
        return cert, cipher, tls_version
    except ssl.SSLCertVerificationError as e:
        return None, None, str(e)
    except Exception as e:
        return None, None, str(e)

def check_tls_version(target, version, port=443):
    try:
        if version == "TLSv1":
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.minimum_version = ssl.TLSVersion.TLSv1
            ctx.maximum_version = ssl.TLSVersion.TLSv1
        elif version == "TLSv1.1":
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.minimum_version = ssl.TLSVersion.TLSv1_1
            ctx.maximum_version = ssl.TLSVersion.TLSv1_1
        else:
            return False
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        conn = socket.create_connection((target, port), timeout=5)
        sock = ctx.wrap_socket(conn, server_hostname=target)
        sock.close()
        return True
    except:
        return False

def parse_cert_date(date_str):
    try:
        return datetime.datetime.strptime(date_str, "%b %d %H:%M:%S %Y %Z")
    except:
        return None

def run_ssl_analysis(target, port=443):
    console.print(Panel(f"[bold cyan]SSL/TLS Analysis: {target}[/bold cyan]"))

    results = {
        "valid":          False,
        "issuer":         "N/A",
        "subject":        "N/A",
        "expiry":         "N/A",
        "days_left":      0,
        "tls_version":    "N/A",
        "cipher":         "N/A",
        "weak_cipher":    False,
        "self_signed":    False,
        "wildcard":       False,
        "san":            [],
        "expired":        False,
        "tls1_supported": False,
        "tls11_supported":False,
        "issues":         []
    }

    # Port check karo pehle
    import socket as sock
    try:
        test = sock.create_connection((target, 443), timeout=5)
        test.close()
    except:
        console.print("[yellow]Port 443 closed — site uses HTTP only[/yellow]")
        results["issues"].append("No HTTPS — site running on HTTP only (HIGH RISK!)")
        return results

    cert, cipher_info, tls_version = get_certificate(target, port)

    if not cert:
        console.print(f"[red]Could not retrieve SSL certificate: {tls_version}[/red]")
        results["issues"].append("Could not retrieve SSL certificate")
        return results

    results["valid"] = True

    # ── Certificate Info ──────────────────────────────────────
    console.print("\n[bold yellow]Certificate Information:[/bold yellow]")

    info_table = Table(show_header=False, box=None)
    info_table.add_column("Field", style="cyan",  width=22)
    info_table.add_column("Value", style="white")

    # Subject
    subject = dict(x[0] for x in cert.get("subject", []))
    cn = subject.get("commonName", "N/A")
    results["subject"] = cn
    info_table.add_row("Common Name (CN)", cn)

    # Wildcard check
    if cn.startswith("*"):
        results["wildcard"] = True
        info_table.add_row("Wildcard Cert", "[yellow]YES[/yellow]")
    else:
        info_table.add_row("Wildcard Cert", "[green]NO[/green]")

    # Issuer
    issuer = dict(x[0] for x in cert.get("issuer", []))
    issuer_org = issuer.get("organizationName", "N/A")
    results["issuer"] = issuer_org
    info_table.add_row("Issuer", issuer_org)

    # Self-signed check
    if subject == issuer:
        results["self_signed"] = True
        results["issues"].append("Self-signed certificate detected!")
        info_table.add_row("Self-Signed", "[red]YES - DANGEROUS![/red]")
    else:
        info_table.add_row("Self-Signed", "[green]NO[/green]")

    # Expiry
    not_after = cert.get("notAfter", "")
    expiry_date = parse_cert_date(not_after)
    if expiry_date:
        days_left = (expiry_date - datetime.datetime.utcnow()).days
        results["expiry"]    = expiry_date.strftime("%B %d, %Y")
        results["days_left"] = days_left

        if days_left < 0:
            results["expired"] = True
            results["issues"].append("Certificate is EXPIRED!")
            info_table.add_row("Expiry Date", f"[red]EXPIRED on {results['expiry']}[/red]")
        elif days_left < 30:
            results["issues"].append(f"Certificate expires in {days_left} days!")
            info_table.add_row("Expiry Date", f"[red]{results['expiry']} ({days_left} days left!)[/red]")
        elif days_left < 90:
            info_table.add_row("Expiry Date", f"[yellow]{results['expiry']} ({days_left} days left)[/yellow]")
        else:
            info_table.add_row("Expiry Date", f"[green]{results['expiry']} ({days_left} days left)[/green]")

    # TLS Version
    results["tls_version"] = tls_version or "N/A"
    tls_color = "green" if tls_version in ["TLSv1.2", "TLSv1.3"] else "red"
    info_table.add_row("TLS Version", f"[{tls_color}]{tls_version}[/{tls_color}]")

    # Cipher
    if cipher_info:
        cipher_name = cipher_info[0]
        results["cipher"] = cipher_name

        weak = any(w in cipher_name.upper() for w in WEAK_CIPHERS)
        if weak:
            results["weak_cipher"] = True
            results["issues"].append(f"Weak cipher detected: {cipher_name}")
            info_table.add_row("Cipher Suite", f"[red]{cipher_name} - WEAK![/red]")
        else:
            info_table.add_row("Cipher Suite", f"[green]{cipher_name}[/green]")

    # SANs
    san_list = []
    for san_type, san_value in cert.get("subjectAltName", []):
        san_list.append(san_value)
    results["san"] = san_list[:5]
    if san_list:
        info_table.add_row("Alt Names (SANs)", ", ".join(san_list[:3]) + ("..." if len(san_list) > 3 else ""))

    console.print(info_table)

    # ── TLS Version Tests ─────────────────────────────────────
    console.print("\n[bold yellow]Deprecated TLS Version Check:[/bold yellow]")

    tls_table = Table(show_header=True, header_style="bold magenta")
    tls_table.add_column("Version", style="cyan",  width=12)
    tls_table.add_column("Status",  style="white", width=15)
    tls_table.add_column("Risk",    style="white", width=30)

    console.print("[yellow]Checking TLS 1.0...[/yellow]")
    tls1 = check_tls_version(target, "TLSv1")
    results["tls1_supported"] = tls1
    if tls1:
        results["issues"].append("TLS 1.0 supported - Deprecated!")
        tls_table.add_row("TLS 1.0", "[red]Supported[/red]",  "[red]HIGH - Deprecated![/red]")
    else:
        tls_table.add_row("TLS 1.0", "[green]Disabled[/green]", "[green]Good[/green]")

    console.print("[yellow]Checking TLS 1.1...[/yellow]")
    tls11 = check_tls_version(target, "TLSv1.1")
    results["tls11_supported"] = tls11
    if tls11:
        results["issues"].append("TLS 1.1 supported - Deprecated!")
        tls_table.add_row("TLS 1.1", "[red]Supported[/red]",  "[red]HIGH - Deprecated![/red]")
    else:
        tls_table.add_row("TLS 1.1", "[green]Disabled[/green]", "[green]Good[/green]")

    tls_table.add_row(
        "TLS 1.2",
        "[green]Standard[/green]",
        "[green]LOW - Acceptable[/green]"
    )
    tls_table.add_row(
        "TLS 1.3",
        "[green]Best[/green]" if "1.3" in (tls_version or "") else "[yellow]Check manually[/yellow]",
        "[green]NONE - Most Secure[/green]"
    )
    console.print(tls_table)

    # ── Issues Summary ────────────────────────────────────────
    if results["issues"]:
        console.print("\n[bold red]SSL/TLS Issues Found:[/bold red]")
        for issue in results["issues"]:
            console.print(f"[red]  → {issue}[/red]")
    else:
        console.print("\n[bold green]No SSL/TLS issues found![/bold green]")

    return results