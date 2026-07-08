from rich.console import Console
from rich.table import Table
from rich.panel import Panel

console = Console()

def calculate_risk_score(
    ssl_data,
    waf_data,
    port_data,
    header_data,
    tech_data,
    dir_data,
    js_data,
    dns_data
):
    console.print(Panel("[bold cyan]Risk Scoring Engine[/bold cyan]"))

    scores  = {}
    details = []
    total   = 0

    # ── 1. Network Security (25 points) ──────────────────────
    net_score = 25

    # High risk ports
    high_ports = len(port_data.get("high_risk", []))
    if high_ports > 0:
        deduct = min(high_ports * 8, 15)
        net_score -= deduct
        details.append(f"[red]-{deduct} High risk ports open ({high_ports})[/red]")

    # Medium risk ports
    med_ports = len(port_data.get("medium_risk", []))
    if med_ports > 0:
        deduct = min(med_ports * 4, 8)
        net_score -= deduct
        details.append(f"[yellow]-{deduct} Medium risk ports open ({med_ports})[/yellow]")

    # WAF bonus
    if waf_data.get("waf_detected"):
        net_score = min(net_score + 3, 25)
        details.append("[green]+3 WAF detected (bonus)[/green]")
    else:
        net_score -= 3
        details.append("[red]-3 No WAF detected[/red]")

    net_score = max(0, net_score)
    scores["Network Security"] = net_score

    # ── 2. Web Security (25 points) ──────────────────────────
    web_score = 25

    # Missing headers
    missing = len(header_data.get("missing", []))
    if missing > 0:
        deduct = min(missing * 3, 15)
        web_score -= deduct
        details.append(f"[red]-{deduct} Missing security headers ({missing})[/red]")

    # SSL issues
    ssl_issues = len(ssl_data.get("issues", []))
    if ssl_issues > 0:
        deduct = min(ssl_issues * 4, 12)
        web_score -= deduct
        details.append(f"[red]-{deduct} SSL/TLS issues ({ssl_issues})[/red]")

    # No HTTPS
    if not ssl_data.get("valid"):
        web_score -= 8
        details.append("[red]-8 No HTTPS (HTTP only)[/red]")

    # Expired cert
    if ssl_data.get("expired"):
        web_score -= 5
        details.append("[red]-5 SSL Certificate expired[/red]")

    # Expiring soon
    days = ssl_data.get("days_left", 999)
    if 0 < days < 30:
        web_score -= 3
        details.append(f"[yellow]-3 Certificate expiring in {days} days[/yellow]")

    web_score = max(0, web_score)
    scores["Web Security"] = web_score

    # ── 3. Infrastructure (25 points) ────────────────────────
    infra_score = 25

    # Exposed directories
    high_risk_dirs = [
        d for d in dir_data
        if any(h in d.get("path","").lower() for h in [
            ".git", ".env", "config", "backup", "shell",
            "phpinfo", "database", ".bak", "passwd"
        ])
    ]
    if high_risk_dirs:
        deduct = min(len(high_risk_dirs) * 7, 15)
        infra_score -= deduct
        details.append(f"[red]-{deduct} High risk paths exposed ({len(high_risk_dirs)})[/red]")

    # Admin panels exposed
    admin_dirs = [
        d for d in dir_data
        if any(a in d.get("path","").lower() for a in [
            "admin", "panel", "dashboard", "manager"
        ])
        and d.get("status") in [200, 301, 302]
    ]
    if admin_dirs:
        deduct = min(len(admin_dirs) * 4, 10)
        infra_score -= deduct
        details.append(f"[yellow]-{deduct} Admin panels found ({len(admin_dirs)})[/yellow]")

    # JS secrets
    if js_data:
        deduct = min(len(js_data) * 5, 15)
        infra_score -= deduct
        details.append(f"[red]-{deduct} Secrets in JS files ({len(js_data)})[/red]")

    # Outdated technology
    for category, techs in tech_data.items():
        for tech_name, conf in techs:
            if any(old in tech_name.lower() for old in [
                "php/5", "php/4", "php/7.0", "php/7.1",
                "apache/2.2", "nginx/1.1", "iis/6", "iis/7"
            ]):
                infra_score -= 5
                details.append(f"[red]-5 Outdated technology: {tech_name}[/red]")
                break

    infra_score = max(0, infra_score)
    scores["Infrastructure"] = infra_score

    # ── 4. DNS & Email Security (25 points) ──────────────────
    dns_score = 25

    # SPF check
    txt_records = dns_data.get("TXT", [])
    spf_found   = any("spf" in str(r).lower() for r in txt_records)
    if not spf_found:
        dns_score -= 8
        details.append("[red]-8 SPF record missing[/red]")

    # DMARC check
    dmarc = dns_data.get("DMARC", [])
    if not dmarc:
        dns_score -= 8
        details.append("[red]-8 DMARC record missing[/red]")
    else:
        dmarc_str = str(dmarc[0]).lower()
        if "p=none" in dmarc_str:
            dns_score -= 4
            details.append("[yellow]-4 DMARC policy is 'none' (not enforced)[/yellow]")
        elif "p=quarantine" in dmarc_str:
            dns_score -= 2
            details.append("[yellow]-2 DMARC policy is 'quarantine' (partial)[/yellow]")

    dns_score = max(0, dns_score)
    scores["DNS & Email"] = dns_score

    # ── Total Score ───────────────────────────────────────────
    total = sum(scores.values())

    # Grade
    if total >= 90:
        grade      = "A"
        grade_color = "bold green"
        assessment  = "Excellent Security Posture"
    elif total >= 70:
        grade      = "B"
        grade_color = "green"
        assessment  = "Good Security Posture"
    elif total >= 50:
        grade      = "C"
        grade_color = "yellow"
        assessment  = "Moderate Risk"
    elif total >= 30:
        grade      = "D"
        grade_color = "red"
        assessment  = "High Risk"
    else:
        grade      = "F"
        grade_color = "bold red"
        assessment  = "Critical Risk - Immediate Action Required!"

    # ── Display ───────────────────────────────────────────────
    console.print("\n[bold yellow]Score Breakdown:[/bold yellow]")

    score_table = Table(show_header=True, header_style="bold magenta")
    score_table.add_column("Category",     style="cyan",  width=25)
    score_table.add_column("Score",        style="white", width=12)
    score_table.add_column("Max",          style="white", width=8)
    score_table.add_column("Status",       style="white", width=15)

    for category, score in scores.items():
        pct    = (score / 25) * 100
        status = (
            "[green]Good[/green]"       if pct >= 80 else
            "[yellow]Fair[/yellow]"     if pct >= 50 else
            "[red]Poor[/red]"
        )
        score_table.add_row(category, str(score), "25", status)

    score_table.add_row(
        "[bold]TOTAL[/bold]",
        f"[bold]{total}[/bold]",
        "[bold]100[/bold]",
        f"[{grade_color}]{grade} — {assessment}[/{grade_color}]"
    )

    console.print(score_table)

    # Deductions detail
    console.print("\n[bold yellow]Deductions Detail:[/bold yellow]")
    for d in details:
        console.print(f"  {d}")

    # Final grade display
    console.print(Panel(
        f"[{grade_color}]SECURITY GRADE: {grade}\n"
        f"TOTAL SCORE: {total}/100\n"
        f"ASSESSMENT: {assessment}[/{grade_color}]",
        title="Final Risk Score",
        border_style=grade_color.replace("bold ", "")
    ))

    return {
        "total":      total,
        "grade":      grade,
        "assessment": assessment,
        "breakdown":  scores,
        "details":    details
    }