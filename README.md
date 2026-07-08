# 🔍 AI Recon Tool v2.0

**An AI-Powered Penetration Testing Reconnaissance Tool**

A comprehensive, automated reconnaissance and security analysis tool for authorized penetration testing. This tool combines multiple security scanning techniques with AI-powered analysis to provide detailed security assessments.

⚠️ **DISCLAIMER**: This tool is designed for authorized penetration testing only. Unauthorized access to computer systems is illegal. Only use this tool on systems you own or have explicit written permission to test.

---

## ✨ Features

### Core Reconnaissance Modules
- **WHOIS Scanning** — Domain registration and ownership information
- **DNS Enumeration** — DNS record discovery (A, MX, NS, TXT, CNAME)
- **Subdomain Discovery** — Automated subdomain enumeration
- **Port Scanning** — Network service and port discovery
- **Header Analysis** — HTTP security header assessment
- **SSL/TLS Analysis** — Certificate validation and vulnerability detection
- **Technology Fingerprinting** — Web server and CMS detection
- **WAF Detection** — Web Application Firewall identification
- **JavaScript Analysis** — Client-side vulnerability scanning and secret detection
- **WordPress Scanning** — CMS-specific vulnerability detection
- **Directory Bruteforce** — Hidden directory and file discovery

### Advanced Features
- **AI-Powered Analysis** — Groq AI integration for intelligent vulnerability assessment
- **Risk Scoring** — Automated security grading (A-F scale)
- **PDF Report Generation** — Professional security assessment reports
- **Threading Support** — Multi-threaded scanning for faster results
- **Rich CLI Output** — Beautiful, formatted terminal output with tables and panels

---

## 📋 Requirements

- **Python 3.8+**
- **Nmap** (optional, for enhanced port scanning)

---

## 🚀 Installation

### 1. Clone the Repository
```bash
git clone https://github.com/yourusername/ai-recon-tool.git
cd ai-recon-tool
```

### 2. Create Virtual Environment (Recommended)
```bash
# Windows
python -m venv venv
venv\Scripts\activate

# Linux/macOS
python3 -m venv venv
source venv/bin/activate
```

### 3. Install Dependencies
```bash
pip install -r requirements.txt
```

### 4. Configure API Keys
Edit `modules/config.py` and add your Groq API key:
```python
GROQ_API_KEY = "your_api_key_here"
```

Get a free Groq API key from [Groq Console](https://console.groq.com)

### 5. Optional: Install Nmap
- **Windows**: Download from [nmap.org](https://nmap.org/download.html)
- **Linux**: `sudo apt-get install nmap`
- **macOS**: `brew install nmap`

---

## 💻 Usage

### Basic Usage
```bash
python main.py -t example.com
```

### Full Scan with All Modules
```bash
python main.py -t example.com --full
```

### Custom Port Range
```bash
python main.py -t example.com --ports 1-65535
```

### Generate PDF Report
```bash
python main.py -t example.com --report
```

### Available Options
```
-t, --target TARGET          Target domain or IP address (required)
--full                       Run all scanning modules
--ports PORTS               Custom port range (default: 21-443)
--report                    Generate PDF report
--threads THREADS           Number of threads for scanning
--timeout TIMEOUT           Request timeout in seconds
```

---

## 📊 Output

The tool provides:
- **Live console output** with real-time scanning progress
- **Summary table** with all findings
- **Risk assessment** with security grading
- **PDF reports** with detailed vulnerability analysis

### Scan Report Includes:
- Domain WHOIS information
- DNS records and configuration
- Open ports and services
- Subdomains discovered
- Missing security headers
- SSL/TLS certificate issues
- Technology stack identification
- WAF bypass recommendations
- JavaScript secrets and vulnerabilities
- WordPress-specific findings
- Comprehensive risk score

---

## 🏗️ Project Structure

```
ai-recon-tool/
├── main.py                 # Main application entry point
├── requirements.txt        # Python dependencies
├── modules/
│   ├── whois_scan.py      # WHOIS enumeration
│   ├── dns_enum.py        # DNS record discovery
│   ├── port_scan.py       # Port scanning
│   ├── subdomain.py       # Subdomain finder
│   ├── header_analysis.py # Security header check
│   ├── ssl_analysis.py    # SSL/TLS validation
│   ├── tech_fingerprint.py# Technology detection
│   ├── waf_detection.py   # WAF detection
│   ├── js_analyzer.py     # JavaScript analysis
│   ├── wordpress_scan.py  # WordPress vulnerabilities
│   ├── dir_bruteforce.py  # Directory enumeration
│   ├── ai_analysis.py     # AI-powered analysis
│   ├── risk_score.py      # Risk calculation
│   └── config.py          # Configuration file
├── reports/
│   └── generator.py       # PDF report generator
└── wordlists/
    ├── directories.txt    # Directory list
    ├── subdomains.txt     # Subdomain list
    └── sensitive_files.txt# Sensitive files list
```

---

## 🔧 Configuration

Edit `modules/config.py` to customize:
- Groq API key
- Default port ranges
- DNS record types
- Subdomain wordlist
- Report output directory
- Tool version and name

---

## 📦 Dependencies

| Package | Version | Purpose |
|---------|---------|---------|
| requests | 2.31.0 | HTTP requests |
| dnspython | 2.6.1 | DNS enumeration |
| whois | 0.9.7 | WHOIS lookups |
| beautifulsoup4 | 4.12.2 | HTML parsing |
| groq | 0.4.1 | AI analysis |
| rich | 13.7.0 | CLI formatting |
| reportlab | 4.0.9 | PDF generation |
| python-nmap | 0.7.1 | Nmap integration |

---

## 🛡️ Security Notes

1. **API Keys**: Never commit API keys to version control. Use environment variables or `.env` files.
2. **Legal Compliance**: Obtain written authorization before scanning any systems.
3. **Network Impact**: Some scanning techniques may impact network resources.
4. **Rate Limiting**: Implement delays to avoid overwhelming target servers.

---

## 🤝 Contributing

Contributions are welcome! Please:
1. Fork the repository
2. Create a feature branch (`git checkout -b feature/AmazingFeature`)
3. Commit changes (`git commit -m 'Add AmazingFeature'`)
4. Push to branch (`git push origin feature/AmazingFeature`)
5. Open a Pull Request

---

## 📝 License

This project is licensed under the MIT License - see the LICENSE file for details.

---

## ⚠️ Legal Disclaimer

**AUTHORIZED USE ONLY**

This tool is intended for authorized security testing and educational purposes only. Unauthorized access to computer systems is illegal and unethical. The authors are not responsible for misuse or damage caused by this tool. Users assume all responsibility for compliance with applicable laws and regulations.

---

## 📞 Support

For issues, questions, or suggestions:
- Open an issue on GitHub
- Check existing documentation
- Review the code comments

---

## 🎓 Learning Resources

- [OWASP Top 10](https://owasp.org/www-project-top-ten/)
- [HackTricks](https://book.hacktricks.xyz/)
- [PortSwigger Web Security Academy](https://portswigger.net/web-security)
- [Groq API Documentation](https://console.groq.com/docs)

---

**Happy Testing! 🚀**

*Remember: With great power comes great responsibility.*
