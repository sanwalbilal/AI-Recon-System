import requests
import re
from bs4 import BeautifulSoup
from rich.console import Console
from rich.table import Table
from rich.panel import Panel

console = Console()

# Secret patterns
SECRET_PATTERNS = {
    "AWS Access Key":       r"AKIA[0-9A-Z]{16}",
    "AWS Secret Key":       r"aws.{0,20}['\"][0-9a-zA-Z/+]{40}['\"]",
    "Google API Key":       r"AIza[0-9A-Za-z\-_]{35}",
    "Google OAuth":         r"[0-9]+-[0-9A-Za-z_]{32}\.apps\.googleusercontent\.com",
    "Firebase URL":         r"https://[a-z0-9-]+\.firebaseio\.com",
    "Stripe API Key":       r"sk_live_[0-9a-zA-Z]{24}",
    "Stripe Public Key":    r"pk_live_[0-9a-zA-Z]{24}",
    "GitHub Token":         r"ghp_[0-9a-zA-Z]{36}",
    "Private Key":          r"-----BEGIN (RSA |EC )?PRIVATE KEY-----",
    "Password in JS":       r"password\s*[=:]\s*['\"][^'\"]{4,}['\"]",
    "API Key Generic":      r"api[_-]?key\s*[=:]\s*['\"][^'\"]{8,}['\"]",
    "Secret Generic":       r"secret\s*[=:]\s*['\"][^'\"]{8,}['\"]",
    "Token Generic":        r"token\s*[=:]\s*['\"][^'\"]{8,}['\"]",
    "S3 Bucket":            r"s3\.amazonaws\.com/[a-z0-9._-]+",
    "Internal IP":          r"(192\.168\.|10\.|172\.(1[6-9]|2[0-9]|3[01])\.)\d+\.\d+",
    "Internal Endpoint":    r"(localhost|127\.0\.0\.1|0\.0\.0\.0):[0-9]{2,5}",
    "Email Address":        r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}",
    "JWT Token":            r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}",
    "Bearer Token":         r"bearer\s+[a-zA-Z0-9\-._~+/]{20,}",
    "Database URL":         r"(mysql|postgres|mongodb|redis)://[^\s'\"]+",
}

def get_js_files(target):
    js_files = []
    try:
        headers = {"User-Agent": "Mozilla/5.0"}
        for scheme in ["https", "http"]:
            try:
                r    = requests.get(f"{scheme}://{target}", headers=headers, timeout=10)
                soup = BeautifulSoup(r.text, "lxml")
                for tag in soup.find_all("script", src=True):
                    src = tag["src"]
                    if src.startswith("http"):
                        js_files.append(src)
                    elif src.startswith("//"):
                        js_files.append(f"https:{src}")
                    else:
                        js_files.append(f"{scheme}://{target}/{src.lstrip('/')}")
                break
            except:
                continue
    except Exception as e:
        console.print(f"[red]Error fetching JS files: {e}[/red]")
    return js_files

def analyze_js_file(url):
    findings = []
    try:
        headers = {"User-Agent": "Mozilla/5.0"}
        r       = requests.get(url, headers=headers, timeout=10)
        content = r.text

        for pattern_name, pattern in SECRET_PATTERNS.items():
            matches = re.findall(pattern, content, re.IGNORECASE)
            if matches:
                for match in matches[:3]:  # Max 3 per pattern
                    match_str = str(match)[:80]
                    findings.append({
                        "type":    pattern_name,
                        "match":   match_str,
                        "url":     url
                    })
    except:
        pass
    return findings

def run_js_analyzer(target):
    console.print(Panel(f"[bold cyan]JS File Analyzer: {target}[/bold cyan]"))

    all_findings = []

    # Get JS files
    console.print("[yellow]Finding JS files...[/yellow]")
    js_files = get_js_files(target)

    if not js_files:
        console.print("[yellow]No JS files found[/yellow]")
        return all_findings

    console.print(f"[green]Found {len(js_files)} JS files[/green]")
    for f in js_files[:5]:
        console.print(f"  [cyan]→ {f}[/cyan]")

    # Analyze each JS file
    console.print("\n[yellow]Analyzing JS files for secrets...[/yellow]\n")

    for js_url in js_files[:10]:  # Max 10 files
        findings = analyze_js_file(js_url)
        all_findings.extend(findings)

    # Display results
    if all_findings:
        table = Table(show_header=True, header_style="bold magenta")
        table.add_column("Type",    style="red",   width=22)
        table.add_column("Found",   style="white", width=45)
        table.add_column("JS File", style="cyan",  width=25)

        for f in all_findings:
            js_short = f["url"].split("/")[-1][:25]
            table.add_row(f["type"], f["match"][:45], js_short)

        console.print(table)
        console.print(f"\n[bold red]SECRETS FOUND: {len(all_findings)}![/bold red]")

    else:
        console.print("[green]No secrets found in JS files[/green]")

    return all_findings