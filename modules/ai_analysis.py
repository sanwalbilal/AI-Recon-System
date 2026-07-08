from groq import Groq
from rich.console import Console
from rich.panel import Panel
from modules.config import GROQ_API_KEY
import json

console = Console()

if not GROQ_API_KEY:
    console.print("[bold red]❌ Error: GROQ_API_KEY not found![/bold red]")
    console.print("[yellow]Please set the GROQ_API_KEY environment variable.[/yellow]")
    console.print("[dim]Example: export GROQ_API_KEY='your-api-key'[/dim]")

client = Groq(api_key=GROQ_API_KEY)

def run_ai_analysis(target, whois_data, dns_data, port_data, subdomain_data, header_data):
    console.print(Panel(f"[bold cyan]🤖 AI Analysis Engine: {target}[/bold cyan]"))
    console.print("[yellow]⏳ AI analyzing all findings...[/yellow]\n")

    # Saara data ek jagah compile karo
    summary = f"""
    TARGET: {target}

    WHOIS INFO:
    - Registrar: {whois_data.get('registrar', 'N/A')}
    - Creation Date: {whois_data.get('creation_date', 'N/A')}
    - Expiry Date: {whois_data.get('expiry_date', 'N/A')}
    - Organization: {whois_data.get('org', 'N/A')}
    - Country: {whois_data.get('country', 'N/A')}

    DNS RECORDS:
    - A Records: {dns_data.get('A', [])}
    - MX Records: {dns_data.get('MX', [])}
    - NS Records: {dns_data.get('NS', [])}
    - SPF: {dns_data.get('TXT', [])}

    OPEN PORTS:
    {json.dumps(port_data.get('open_ports', []), indent=2)}

    HIGH RISK PORTS: {port_data.get('high_risk', [])}
    MEDIUM RISK PORTS: {port_data.get('medium_risk', [])}

    SUBDOMAINS FOUND:
    {json.dumps(subdomain_data, indent=2)}

    HTTP SECURITY HEADERS:
    - Present: {header_data.get('present', [])}
    - Missing: {header_data.get('missing', [])}
    - Server: {header_data.get('server', 'N/A')}
    """

    prompt = f"""
    You are an expert penetration tester. Analyze this recon data and provide:

    1. EXECUTIVE SUMMARY (2-3 lines about overall security posture)
    2. CRITICAL FINDINGS (list top vulnerabilities found)
    3. RISK RATINGS (High/Medium/Low for each finding)
    4. ATTACK VECTORS (possible ways attacker could exploit)
    5. RECOMMENDATIONS (how to fix each issue)
    6. NEXT PENTEST STEPS (what to test next)

    Be specific, technical, and professional. Format clearly.

    RECON DATA:
    {summary}
    """

    try:
        response = client.chat.completions.create(
            model="llama-3.3-70b-versatile",
            messages=[
                {
                    "role": "system",
                    "content": "You are a professional penetration tester writing a security assessment report."
                },
                {
                    "role": "user",
                    "content": prompt
                }
            ],
            max_tokens=2000,
            temperature=0.3
        )

        analysis = response.choices[0].message.content

        console.print(Panel(
            analysis,
            title="[bold green]🤖 AI Security Analysis[/bold green]",
            border_style="green"
        ))

        return analysis

    except Exception as e:
        console.print(f"[bold red]❌ AI Analysis Error: {e}[/bold red]")
        return "AI Analysis failed"