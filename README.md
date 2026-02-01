🌌 FaviTrace v1.0 - Full-Spectrum Recon Suite

Developed by dr34lm

FaviTrace is an elite reconnaissance tool designed to unmask Origin IPs by analyzing favicon MurmurHash3 signatures. It is specifically engineered to bypass enterprise-grade bot managers (like Akamai and Cloudflare) and provide 100% Shodan-compliant results.
🛡️ Overview

In modern web security, origin servers are often hidden behind Web Application Firewalls (WAFs). FaviTrace finds the unique "fingerprint" of a site's favicon, hashes it using the MurmurHash3 algorithm (RFC 2045), and allows you to pivot that hash on Shodan or Censys to find the real, unprotected IP address of the backend server.
🚀 Key Features

    Adaptive UI: Intelligent table folding ensures long subdomains never cut off your data in the terminal.

    RFC 2045 Compliance: Precise hashing logic for 1:1 Shodan/Censys matches.

    Security Audit (-v): Identifies missing critical security headers (CSP, HSTS, X-Frame-Options).

    Active WAF Detection (--fuzz): Detects hidden firewalls via malicious payload injection.

    Multi-Source Dorking: Generates ready-to-use search queries for both Shodan and Censys.

🛠️ Installation

FaviTrace is cross-platform and works on Linux (Parrot/Kali), Windows, and macOS.
1. Clone the Repository
Bash

git clone https://github.com/dr34lm/FaviTrace.git
cd FaviTrace

2. Install Dependencies

Linux / macOS:
Bash

pip3 install -r requirements.txt

Windows (PowerShell or CMD):
Bash

pip install -r requirements.txt

⚡ Power Usage & Examples
1. Basic Single Target Recon

Quickly grab the hash and IP of a single domain.
Bash

# Linux / macOS
python3 favitrace.py -t example.com

# Windows
python favitrace.py -t example.com

2. Full Security Audit (The "Agency" Mode)

Check for hashes while simultaneously auditing the server for missing security headers.
Bash

python3 favitrace.py -t target.com -v

3. Deep Infrastructure Probing

Find the hash, generate Censys dorks, and actively fuzz the target to see if a WAF is blocking requests.
Bash

python3 favitrace.py -t target.com -c --fuzz

4. Mass Subdomain Intelligence

Process a list of thousands of subdomains at high speed using the built-in multi-threading engine and save the results to a JSON file.
Bash

python3 favitrace.py -l subdomains.txt -v --fuzz -o results.json

📊 Output Explained

    Infrastructure: Identifies the server technology (Nginx, Apache, Cloudflare, etc.).

    Missing Headers: Highlights "Policy" (CSP), "Options" (X-Frame), or "Transport" (HSTS) if they are missing.

    WAF Status: Detects if the server is "Direct" or protected by an "Active WAF."

⚖️ License

This project is licensed under the MIT License - see the LICENSE file for details.