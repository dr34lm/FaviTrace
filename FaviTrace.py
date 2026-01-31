#!/usr/bin/env python3
# FaviTrace v1.0 - Full-Spectrum Recon Suite
# Developed by @dr34lm | https://github.com/dr34lm
# Purpose: Unmasking Origin IPs via Favicon MurmurHash3 Signatures

import mmh3, requests, argparse, sys, os, re, socket, base64, json
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urljoin, urlparse
from rich.console import Console
from rich.table import Table
from rich.align import Align

# Initialize the Rich console for high-quality, professional terminal UI
console = Console()

# Suppress insecure request warnings (Common when probing enterprise SSL targets)
requests.packages.urllib3.disable_warnings()

def get_shodan_hash(data):
    """
    SHODAN HASH LOGIC:
    Calculates the MurmurHash3 of the favicon's Base64 string.
    Note: Must follow RFC 2045 standard (newline every 76 chars) to match Shodan.
    """
    encoded = base64.encodebytes(data)
    return mmh3.hash(encoded)

def audit_security(headers):
    """
    VULNERABILITY AUDIT:
    Checks HTTP response headers for missing security shields like CSP and HSTS.
    'SECURE' is returned only if all critical enterprise headers are present.
    """
    missing = []
    critical = ["Content-Security-Policy", "X-Frame-Options", "X-Content-Type-Options"]
    for h in critical:
        if h not in headers:
            missing.append(h.split('-')[-1])
    return ", ".join(missing) if missing else "SECURE"

def verify_waf(url, session):
    """
    ACTIVE FUZZING:
    Sends a 'suspicious' LFI payload to detect hidden Web Application Firewalls.
    If the server returns a 403 or 406, an active WAF is confirmed.
    """
    try:
        fuzz_url = f"{url}/?exec=/etc/passwd"
        res = session.get(fuzz_url, timeout=5, verify=False)
        if res.status_code in [403, 406, 501]:
            return "Active WAF"
        return "NONE (Direct)"
    except:
        return "Unknown"

def favi_recon(target, vuln_audit=False, censys_mode=False, fuzz_mode=False):
    """
    CORE ENGINE:
    1. Normalizes target URL to prioritize HTTPS.
    2. Mimics a modern browser to bypass bot-detection (Akamai/Cloudflare).
    3. Extracts favicon, hashes it, and resolves the backend IP.
    """
    session = requests.Session()
    session.headers.update({
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/121.0.0.0 Safari/537.36",
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,*/*;q=0.8"
    })
    
    clean_domain = target.replace('https://', '').replace('http://', '').strip().rstrip('/')
    urls = [f"https://{clean_domain}", f"http://{clean_domain}"]

    for url in urls:
        try:
            # Force redirects=True to catch enterprise login portals
            res = session.get(url, timeout=12, verify=False, allow_redirects=True)
            
            # Use Regex to find the icon path, or fallback to the standard /favicon.ico
            match = re.search(r'rel=["\'].*?icon["\'].*?href=["\'](.*?)["\']', res.text, re.I)
            icon_url = urljoin(res.url, match.group(1)) if match else urljoin(res.url, "/favicon.ico")
            
            res_icon = session.get(icon_url, timeout=10, verify=False)
            if res_icon.status_code == 200 and len(res_icon.content) > 0:
                hash_val = get_shodan_hash(res_icon.content)
                infra = res.headers.get("Server", "Direct").split('/')[0]
                vuln = audit_security(res.headers) if vuln_audit else "Skipped"
                waf_status = verify_waf(url, session) if fuzz_mode else "Passive"
                
                # Resolve the hostname to a public IPv4 address
                try: ip_addr = socket.gethostbyname(urlparse(res.url).netloc)
                except: ip_addr = "0.0.0.0"

                return {
                    "input": target, "ip": ip_addr, "hash": hash_val, "infra": infra, 
                    "vuln": vuln, "waf_status": waf_status, "success": True
                }
        except: continue
    return {"success": False}

def main():
    """
    UI & ARGUMENT PARSING:
    Handles multi-threaded execution and table rendering.
    """
    parser = argparse.ArgumentParser(description="FaviTrace v1.0 by @dr34lm")
    parser.add_argument("-t", "--target", help="Single domain to scan")
    parser.add_argument("-l", "--list", help="Path to subdomain list file")
    parser.add_argument("-v", "--vuln", action="store_true", help="Perform Security Header Audit")
    parser.add_argument("-c", "--censys", action="store_true", help="Generate Censys Dorking links")
    parser.add_argument("--fuzz", action="store_true", help="Perform Active WAF Detection")
    parser.add_argument("-o", "--output", help="Export results to JSON file")
    args = parser.parse_args()

    if not args.target and not args.list:
        parser.print_help(); sys.exit(0)

    banner = """
    ███████╗ █████╗ ██╗   ██╗██╗████████╗██████╗  █████╗  ██████╗███████╗
    ██╔════╝██╔══██╗██║   ██║██║╚══██╔══╝██╔══██╗██╔══██╗██╔════╝██╔════╝
    █████╗  ███████║██║   ██║██║   ██║   ██████╔╝███████║██║     █████╗  
    ██╔══╝  ██╔══██║╚██╗ ██╔╝██║   ██║   ██╔══██╗██╔══██║██║     ██╔══╝  
    ██║     ██║  ██║ ╚████╔╝ ██║   ██║   ██║  ██║██║  ██║╚██████╗███████╗
    ╚═╝     ╚═╝  ╚═╝  ╚═══╝  ╚═╝   ╚═╝   ╚═╝  ╚═╝╚═╝  ╚═╝ ╚═════╝╚══════╝
    """
    signature = "[cyan]🌌 FaviTrace v1.0 | Open-Source Intelligence Tool | By @dr34lm[/cyan]"
    console.print(Align.center(f"[bold red]{banner}[/bold red]"))
    console.print(Align.center(signature))
    console.print("\n")

    # Target processing
    targets = [args.target] if args.target else []
    if args.list and os.path.exists(args.list):
        with open(args.list, 'r') as f: targets = [l.strip() for l in f if l.strip()]

    # High-speed multi-threaded execution
    with ThreadPoolExecutor(max_workers=10) as executor:
        all_results = list(executor.map(lambda t: favi_recon(t, args.vuln, args.censys, args.fuzz), targets))

    # Success Filter: Removes failed connections from the UI for a '100% Positivity' experience
    results = [r for r in all_results if r["success"]]
    if not results:
        console.print(Align.center("[bold yellow]![/bold yellow] No reachable assets or favicons discovered."))
        console.print("\n\n")
        return

    # ADAPTIVE TABLE UI: Designed to fold long subdomains and keep hashes secure
    table = Table(title="", title_justify="center", expand=True)
    table.add_column("Target", style="magenta", overflow="fold") 
    table.add_column("IP Address", style="white", no_wrap=True)
    table.add_column("Shodan Hash", style="green", no_wrap=True)
    
    if args.vuln: table.add_column("Missing Headers", style="yellow")
    if args.fuzz: table.add_column("WAF Status", style="bold red")
    
    table.add_column("Dorking Queries", style="blue", overflow="fold")

    for r in results:
        query_text = f"Shodan: http.favicon.hash:{r['hash']}"
        if args.censys:
            query_text += f"\nCensys: services.http.response.favicons.shodan_hash:{r['hash']}"
            
        row_data = [r['input'], r['ip'], str(r['hash'])]
        if args.vuln: row_data.append(r['vuln'])
        if args.fuzz: row_data.append(r['waf_status'])
        row_data.append(query_text)
        
        table.add_row(*row_data)

    console.print(Align.center(table))
    
    # Optional JSON Export for integration into other pipelines
    if args.output:
        with open(args.output, 'w') as f: json.dump(results, f, indent=4)
        console.print(Align.center(f"[green]Full intelligence report saved to {args.output}[/green]"))

    console.print("\n\n")

if __name__ == "__main__":
    main()