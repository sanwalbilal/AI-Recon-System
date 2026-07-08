import argparse
import sys
from datetime import datetime
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

# V1 Modules
from modules.whois_scan       import run_whois
from modules.dns_enum         import run_dns
from modules.port_scan        import run_port_scan
from modules.subdomain        import run_subdomain_finder
from modules.header_analysis  import run_header_analysis
from modules.ai_analysis      import run_ai_analysis

# V2 New Modules
from modules.ssl_analysis     import run_ssl_analysis
from modules.waf_detection    import run_waf_detection
from modules.tech_fingerprint import run_tech_fingerprint
from modules.dir_bruteforce   import run_dir_bruteforce
from modules.js_analyzer      import run_js_analyzer
from modules.risk_score       import calculate_risk_score

# Report
from reports.generator        import generate_pdf_report

console = Console()

BANNER = """
 █████╗  ██╗    ██████╗  ███████╗ ██████╗  ██████╗  ███╗  ██╗
██╔══██╗ ██║    ██╔══██╗ ██╔════╝ ██╔══██╗██╔═══██╗ ████╗ ██║
███████║ ██║    ██████╔╝ █████╗   ██║  ██║██║   ██║ ██╔██╗██║
██╔══██║ ██║    ██╔══██╗ ██╔══╝   ██║  ██║██║   ██║ ██║╚████║
██║  ██║ ██║    ██║  ██║ ███████╗ ██████╔╝╚██████╔╝ ██║ ╚███║
╚═╝  ╚═╝ ╚═╝    ╚═╝  ╚═╝ ╚══════╝ ╚═════╝  ╚═════╝  ╚═╝  ╚══╝
        AI Powered Penetration Testing Recon Tool v2.0
             For Authorized Penetration Testing Only
"""

def print_banner():
    console.print(Text(BANNER, style="bold cyan"))

def print_step(step, total, message):
    console.print(f"\n[bold white][[cyan]{step}/{total}[/cyan]][/bold white] {message}")
    console.rule(style="dim")

def print_summary_table(results, target, pdf_path, duration):
    table = Table(
        show_header=False,
        box=None,
        padding=(0, 2)
    )
    table.add_column("Key",   style="cyan",  width=25)
    table.add_column("Value", style="white", width=40)

    risk    = results["risk"]
    grade   = risk.get("grade", "N/A")
    score   = risk.get("total", 0)
    assess  = risk.get("assessment", "N/A")

    grade_color = {
        "A": "bold green",
        "B": "green",
        "C": "yellow",
        "D": "red",
        "F": "bold red"
    }.get(grade, "white")

    table.add_row("Target",            target)
    table.add_row("Scan Duration",     f"{duration:.1f} seconds")
    table.add_row("Open Ports",        str(len(results["ports"].get("open_ports", []))))
    table.add_row("Subdomains Found",  str(len(results["subdomains"])))
    table.add_row("Missing Headers",   str(len(results["headers"].get("missing", []))))
    table.add_row("Dirs Found",        str(len(results["dirs"])))
    table.add_row("JS Secrets",        str(len(results["js"])))
    table.add_row("SSL Issues",        str(len(results["ssl"].get("issues", []))))
    table.add_row("WAF",               results["waf"].get("waf_name", "None"))
    table.add_row(
        "Security Grade",
        f"[{grade_color}]{grade} — {assess}[/{grade_color}]"
    )
    table.add_row(
        "Risk Score",
        f"[{grade_color}]{score}/100[/{grade_color}]"
    )
    table.add_row("Report Saved",      pdf_path)

    console.print(Panel(
        table,
        title="[bold green]Scan Complete![/bold green]",
        border_style="green",
        padding=(1, 2)
    ))

def main():
    print_banner()

    parser = argparse.ArgumentParser(
        description="AI Recon Tool V2 — Full Automated Pentest Recon"
    )
    parser.add_argument(
        "--target", "-t",
        required=True,
        help="Target domain (e.g. example.com)"
    )
    parser.add_argument(
        "--skip-ai",
        action="store_true",
        help="Skip AI analysis (faster scan)"
    )
    parser.add_argument(
        "--skip-dirs",
        action="store_true",
        help="Skip directory bruteforce"
    )
    parser.add_argument(
        "--output", "-o",
        default="reports/output",
        help="Output directory"
    )
    args = parser.parse_args()

    # Clean target
    target = args.target.strip().lower()
    target = target.replace("https://","").replace("http://","").rstrip("/")

    # Scan info
    start_time = datetime.now()
    console.print(Panel(
        f"[bold green]"
        f"Target:     {target}\n"
        f"Date:       {start_time.strftime('%Y-%m-%d %H:%M')}\n"
        f"Version:    v2.0\n"
        f"Modules:    11 Active\n"
        f"WARNING:    Authorized use only!"
        f"[/bold green]",
        title="[bold cyan]Scan Configuration[/bold cyan]",
        border_style="cyan"
    ))

    total_steps = 11
    results     = {}

    # ── Step 1 — WHOIS ────────────────────────────────────────
    print_step(1, total_steps, "[cyan]WHOIS Lookup[/cyan]")
    results["whois"] = run_whois(target)

    # ── Step 2 — DNS ──────────────────────────────────────────
    print_step(2, total_steps, "[cyan]DNS Enumeration[/cyan]")
    results["dns"] = run_dns(target)

    # ── Step 3 — Port Scan ────────────────────────────────────
    print_step(3, total_steps, "[cyan]Port Scanner[/cyan]")
    results["ports"] = run_port_scan(target)

    # ── Step 4 — Subdomains ───────────────────────────────────
    print_step(4, total_steps, "[cyan]Subdomain Finder[/cyan]")
    results["subdomains"] = run_subdomain_finder(target)

    # ── Step 5 — HTTP Headers ─────────────────────────────────
    print_step(5, total_steps, "[cyan]HTTP Header Analysis[/cyan]")
    results["headers"] = run_header_analysis(target)

    # ── Step 6 — SSL/TLS ──────────────────────────────────────
    print_step(6, total_steps, "[cyan]SSL/TLS Analysis[/cyan]")
    results["ssl"] = run_ssl_analysis(target)

    # ── Step 7 — WAF ──────────────────────────────────────────
    print_step(7, total_steps, "[cyan]WAF Detection[/cyan]")
    results["waf"] = run_waf_detection(target)

    # ── Step 8 — Tech Fingerprint ─────────────────────────────
    print_step(8, total_steps, "[cyan]Technology Fingerprinting[/cyan]")
    results["tech"] = run_tech_fingerprint(target)

    # ── Step 9 — Directory Bruteforce ─────────────────────────
    if not args.skip_dirs:
        print_step(9, total_steps, "[cyan]Directory Bruteforce[/cyan]")
        results["dirs"] = run_dir_bruteforce(target)
    else:
        console.print("\n[yellow][9/11] Directory Bruteforce — SKIPPED[/yellow]")
        results["dirs"] = []

    # ── Step 10 — JS Analyzer ─────────────────────────────────
    print_step(10, total_steps, "[cyan]JS File Analyzer[/cyan]")
    results["js"] = run_js_analyzer(target)

    # ── Step 11 — AI Analysis ─────────────────────────────────
    if not args.skip_ai:
        print_step(11, total_steps, "[cyan]AI Analysis Engine[/cyan]")
        results["ai"] = run_ai_analysis(
            target,
            results["whois"],
            results["dns"],
            results["ports"],
            results["subdomains"],
            results["headers"]
        )
    else:
        console.print("\n[yellow][11/11] AI Analysis — SKIPPED[/yellow]")
        results["ai"] = "AI Analysis skipped."

    # ── Risk Score ────────────────────────────────────────────
    console.print("\n[bold yellow]Calculating Risk Score...[/bold yellow]")
    results["risk"] = calculate_risk_score(
        results["ssl"],
        results["waf"],
        results["ports"],
        results["headers"],
        results["tech"],
        results["dirs"],
        results["js"],
        results["dns"]
    )

    # ── PDF Report ────────────────────────────────────────────
    console.print("\n[bold yellow]Generating PDF Report...[/bold yellow]")
    pdf_path = generate_pdf_report(
        target,
        results["whois"],
        results["dns"],
        results["ports"],
        results["subdomains"],
        results["headers"],
        results["ai"],
        results["ssl"],
        results["waf"],
        results["tech"],
        results["dirs"],
        results["js"],
        results["risk"]
    )

    # ── Final Summary ─────────────────────────────────────────
    duration = (datetime.now() - start_time).total_seconds()
    print_summary_table(results, target, pdf_path, duration)

if __name__ == "__main__":
    main()