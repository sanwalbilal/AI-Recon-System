import requests
import re
from bs4 import BeautifulSoup
from rich.console import Console
from rich.table import Table
from rich.panel import Panel

console = Console()

TECH_SIGNATURES = {
    "CMS": {
        "WordPress": {
            "body":    ["/wp-content/", "/wp-includes/", "wp-json"],
            "headers": [],
            "meta":    ["generator.*wordpress"]
        },
        "Joomla": {
            "body":    ["/components/com_", "Joomla!"],
            "headers": [],
            "meta":    ["generator.*joomla"]
        },
        "Drupal": {
            "body":    ["Drupal.settings", "/sites/default/files"],
            "headers": ["x-drupal-cache", "x-generator"],
            "meta":    ["generator.*drupal"]
        },
        "Magento": {
            "body":    ["Mage.Cookies", "/skin/frontend/", "magento"],
            "headers": [],
            "meta":    []
        },
        "Shopify": {
            "body":    ["cdn.shopify.com", "Shopify.theme"],
            "headers": ["x-shopify-stage"],
            "meta":    []
        }
    },
    "Web Server": {
        "Apache":    {"headers": ["server.*apache"],    "body": []},
        "Nginx":     {"headers": ["server.*nginx"],     "body": []},
        "IIS":       {"headers": ["server.*iis", "x-powered-by.*asp"], "body": []},
        "LiteSpeed": {"headers": ["server.*litespeed"], "body": []},
        "Cloudflare":{"headers": ["server.*cloudflare"],"body": []}
    },
    "Programming Language": {
        "PHP":    {"headers": ["x-powered-by.*php"], "body": [".php"]},
        "ASP.NET":{"headers": ["x-powered-by.*asp", "x-aspnet-version"], "body": [".aspx"]},
        "Python": {"headers": ["x-powered-by.*python", "server.*python"], "body": []},
        "Ruby":   {"headers": ["x-powered-by.*ruby",  "server.*ruby"],   "body": []},
        "Node.js":{"headers": ["x-powered-by.*express","server.*node"],  "body": []}
    },
    "JavaScript Framework": {
        "React":   {"body": ["react", "__REACT", "data-reactroot"]},
        "Angular": {"body": ["ng-version", "angular", "ng-app"]},
        "Vue.js":  {"body": ["vue.js", "__vue__", "data-v-"]},
        "jQuery":  {"body": ["jquery.min.js", "jquery-", "/jquery/"]},
        "Bootstrap":{"body": ["bootstrap.min.css", "bootstrap.min.js"]}
    },
    "CDN": {
        "Cloudflare": {"headers": ["cf-ray", "cf-cache-status"], "body": []},
        "Fastly":     {"headers": ["x-served-by", "fastly"],     "body": []},
        "CloudFront": {"headers": ["x-amz-cf-id"],               "body": []},
        "Akamai":     {"headers": ["x-check-cacheable"],         "body": []}
    }
}

def run_tech_fingerprint(target):
    console.print(Panel(f"[bold cyan]Technology Fingerprinting: {target}[/bold cyan]"))

    results = {}

    try:
        headers = {
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"
        }
        r = None
        for scheme in ["https", "http"]:
            try:
                r = requests.get(f"{scheme}://{target}", headers=headers, timeout=10, allow_redirects=True)
                console.print(f"[green]Connected via {scheme.upper()}[/green]")
                break
            except:
                continue

        if not r:
            console.print("[red]Could not connect to target[/red]")
            return results

        resp_headers = {k.lower(): v.lower() for k, v in r.headers.items()}
        resp_body    = r.text.lower()
        soup         = BeautifulSoup(r.text, "lxml")

        # Meta tags
        meta_tags = []
        for tag in soup.find_all("meta"):
            content = str(tag).lower()
            meta_tags.append(content)

        table = Table(show_header=True, header_style="bold magenta")
        table.add_column("Category",   style="cyan",  width=22)
        table.add_column("Technology", style="green", width=20)
        table.add_column("Confidence", style="white", width=12)

        for category, techs in TECH_SIGNATURES.items():
            found_in_category = []

            for tech_name, sigs in techs.items():
                score = 0

                # Header check
                for h in sigs.get("headers", []):
                    for hk, hv in resp_headers.items():
                        if re.search(h, f"{hk}: {hv}"):
                            score += 3

                # Body check
                for b in sigs.get("body", []):
                    if b.lower() in resp_body:
                        score += 2

                # Meta check
                for m in sigs.get("meta", []):
                    for mt in meta_tags:
                        if re.search(m, mt):
                            score += 3

                if score > 0:
                    confidence = (
                        "High"   if score >= 6 else
                        "Medium" if score >= 3 else
                        "Low"
                    )
                    found_in_category.append((tech_name, confidence))

            if found_in_category:
                results[category] = found_in_category
                for i, (tech, conf) in enumerate(found_in_category):
                    conf_color = (
                        "green"  if conf == "High"   else
                        "yellow" if conf == "Medium" else
                        "white"
                    )
                    table.add_row(
                        category if i == 0 else "",
                        tech,
                        f"[{conf_color}]{conf}[/{conf_color}]"
                    )

        console.print(table)

        # Server header direct check
        server = r.headers.get("Server", "")
        x_powered = r.headers.get("X-Powered-By", "")

        if server:
            console.print(f"\n[cyan]Server Header:[/cyan] {server}")
            results["Server"] = [( server, "High")]
            table.add_row("Server", server, "[green]High[/green]")

        if x_powered:
            console.print(f"[cyan]X-Powered-By:[/cyan] {x_powered}")
            results["Language"] = [(x_powered, "High")]
            table.add_row("Language", x_powered, "[green]High[/green]")

        # Cookies check
        cookies = dict(r.cookies)
        if cookies:
            console.print(f"\n[cyan]Cookies Found:[/cyan] {list(cookies.keys())}")
            results["Cookies"] = [(str(list(cookies.keys())), "Medium")]

        if not results:
            console.print("[yellow]No technologies detected[/yellow]")

    except Exception as e:
        console.print(f"[red]Tech Fingerprint Error: {e}[/red]")

    return results