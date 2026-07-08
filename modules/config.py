# Configuration file for subdomain enumeration
import os

GROQ_API_KEY = os.getenv("GROQ_API_KEY")  # Load from environment variable

# Baaki sab same rehne do
DEFAULT_PORTS = "21-443"
DNS_RECORD_TYPES = ["A", "MX", "NS", "TXT", "CNAME"]
SUBDOMAINS_WORDLIST = [
    "www",
    "mail",

]
REPORT_OUTPUT_DIR = "reports/output"
TOOL_NAME = "AI Recon Tool"
VERSION = "2.0.0"
