#!/usr/bin/env python3
"""
BUNNY RECON v1.0  —  Deep OSINT + Recon Terminal
Bunny-themed interactive Linux-style TUI recon suite.
Finds: IPs, DNS, subdomains, ports, emails, endpoints, tech, headers,
certs, WHOIS-ish, sitemaps/robots, basic vuln surface, JS endpoints, and more.
"""

import sys
import os
import re
import socket
import ssl
import json
import time
import random
import concurrent.futures
from urllib.parse import urljoin, urlparse
from datetime import datetime

# Optional but strongly recommended: pip install rich requests dnspython beautifulsoup4 lxml
try:
    from rich.console import Console
    from rich.panel import Panel
    from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn, TimeElapsedColumn
    from rich.table import Table
    from rich.prompt import Prompt
    from rich.live import Live
    from rich.layout import Layout
    from rich.text import Text
    from rich.align import Align
    from rich.syntax import Syntax
    RICH = True
except ImportError:
    RICH = False
    print("[!] Install rich for the full bunny experience: pip install rich")

try:
    import requests
    from bs4 import BeautifulSoup
    REQUESTS = True
except ImportError:
    REQUESTS = False
    print("[!] pip install requests beautifulsoup4 lxml")

try:
    import dns.resolver
    DNS = True
except ImportError:
    DNS = False

console = Console() if RICH else None

# ──────────────────────────────────────────────
# Bunny ASCII + theme
# ──────────────────────────────────────────────
BUNNY_BANNER = r"""
[bold magenta]
    (\_/)
    ( •_•)   B U N N Y   R E C O N
   / >🥕    Deep domain intel hopper
[/bold magenta]
[dim]  hop hop... gathering everything...[/dim]
"""

HOP_MSGS = [
    "Bunny hopping across DNS records...",
    "Sniffing carrots (subdomains)...",
    "Thumping the ground for open ports...",
    "Digging for emails and secrets...",
    "Chewing through robots.txt & sitemaps...",
    "Wiggling nose at SSL certs...",
    "Looking for juicy endpoints...",
    "Checking for low-hanging vulns...",
    "Bunny is proud of this haul 🥕",
]

COMMON_SUBS = [
    "www", "mail", "ftp", "localhost", "webmail", "smtp", "pop", "ns1", "webdisk",
    "ns2", "cpanel", "whm", "autodiscover", "autoconfig", "m", "imap", "test",
    "ns", "blog", "pop3", "dev", "www2", "admin", "forum", "news", "vpn",
    "ns3", "mail2", "new", "mysql", "old", "lists", "support", "mobile", "mx",
    "static", "docs", "beta", "shop", "sql", "secure", "demo", "cp", "calendar",
    "wiki", "web", "media", "email", "images", "img", "www1", "intranet",
    "portal", "video", "sip", "dns2", "api", "cdn", "stats", "dns1", "ns4",
    "www3", "dns", "search", "staging", "server", "mx1", "chat", "wap", "my",
    "svn", "mail1", "sites", "proxy", "ads", "online", "staging", "api", "app",
    "backend", "dashboard", "grafana", "jenkins", "git", "gitlab", "status",
    "monitor", "prometheus", "kibana", "elastic", "db", "database", "phpmyadmin"
]

COMMON_PORTS = [21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 993, 995, 1723, 3306, 3389, 5432, 5900, 6379, 8080, 8443, 8888, 27017]

COMMON_PATHS = [
    "/", "/robots.txt", "/sitemap.xml", "/sitemap_index.xml", "/.well-known/security.txt",
    "/admin", "/administrator", "/login", "/wp-login.php", "/wp-admin", "/api", "/api/v1",
    "/api/v2", "/graphql", "/swagger", "/swagger-ui", "/swagger.json", "/openapi.json",
    "/.env", "/.git/HEAD", "/.git/config", "/backup", "/backups", "/config", "/debug",
    "/phpinfo.php", "/test", "/console", "/actuator", "/actuator/health", "/metrics",
    "/server-status", "/server-info", "/.DS_Store", "/crossdomain.xml", "/clientaccesspolicy.xml",
    "/api/docs", "/docs", "/redoc", "/favicon.ico", "/humans.txt", "/security.txt",
    "/.svn/entries", "/.htaccess", "/web.config", "/package.json", "/composer.json",
    "/yarn.lock", "/package-lock.json", "/.dockerenv", "/trace", "/error", "/status"
]

EMAIL_RE = re.compile(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}")
JS_ENDPOINT_RE = re.compile(r'["\'](/[^"\']{3,}|https?://[^"\']+)["\']')

session = requests.Session() if REQUESTS else None
if session:
    session.headers.update({
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    })
    session.verify = False  # lab use; suppress warnings if needed
    import urllib3
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

def banner():
    if RICH:
        console.print(BUNNY_BANNER)
        console.print(Panel.fit("[bold green]Interactive Recon Terminal[/]  |  Type a domain and watch the bunny dig", border_style="magenta"))
    else:
        print(BUNNY_BANNER)
        print("=== BUNNY RECON ===")

def hop(msg=None):
    m = msg or random.choice(HOP_MSGS)
    if RICH:
        console.print(f"[magenta](\\(\\ [/][cyan]{m}[/]")
    else:
        print(f"[hop] {m}")

def resolve_ip(domain):
    try:
        return socket.gethostbyname(domain)
    except:
        return None

def dns_records(domain):
    results = {}
    if not DNS:
        return {"error": "dnspython not installed"}
    types = ["A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA"]
    for t in types:
        try:
            answers = dns.resolver.resolve(domain, t)
            results[t] = [str(r) for r in answers]
        except Exception:
            results[t] = []
    return results

def crtsh_subdomains(domain):
    subs = set()
    if not REQUESTS:
        return list(subs)
    try:
        r = session.get(f"https://crt.sh/?q=%25.{domain}&output=json", timeout=15)
        if r.status_code == 200:
            data = r.json()
            for entry in data:
                name = entry.get("name_value", "")
                for line in name.splitlines():
                    line = line.strip().lower()
                    if line.endswith(domain) and "*" not in line:
                        subs.add(line)
    except Exception:
        pass
    return sorted(subs)

def brute_subdomains(domain, wordlist=COMMON_SUBS, threads=30):
    found = []
    def check(sub):
        full = f"{sub}.{domain}"
        try:
            ip = socket.gethostbyname(full)
            return (full, ip)
        except:
            return None
    with concurrent.futures.ThreadPoolExecutor(max_workers=threads) as exe:
        futures = {exe.submit(check, s): s for s in wordlist}
        for fut in concurrent.futures.as_completed(futures):
            res = fut.result()
            if res:
                found.append(res)
    return found

def port_scan(ip, ports=COMMON_PORTS, timeout=0.8):
    open_ports = []
    def scan(port):
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(timeout)
            result = s.connect_ex((ip, port))
            s.close()
            if result == 0:
                return port
        except:
            pass
        return None
    with concurrent.futures.ThreadPoolExecutor(max_workers=50) as exe:
        for res in exe.map(scan, ports):
            if res:
                open_ports.append(res)
    return sorted(open_ports)

def get_ssl_info(domain):
    info = {}
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((domain, 443), timeout=5) as sock:
            with ctx.wrap_socket(sock, server_hostname=domain) as ssock:
                cert = ssock.getpeercert()
                info["subject"] = dict(x[0] for x in cert.get("subject", []))
                info["issuer"] = dict(x[0] for x in cert.get("issuer", []))
                info["version"] = cert.get("version")
                info["serial"] = cert.get("serialNumber")
                info["notBefore"] = cert.get("notBefore")
                info["notAfter"] = cert.get("notAfter")
                info["san"] = cert.get("subjectAltName", [])
    except Exception as e:
        info["error"] = str(e)
    return info

def fetch(url, timeout=8):
    if not REQUESTS:
        return None
    try:
        r = session.get(url, timeout=timeout, allow_redirects=True)
        return r
    except:
        return None

def parse_robots(domain):
    urls = [f"https://{domain}/robots.txt", f"http://{domain}/robots.txt"]
    content = ""
    for u in urls:
        r = fetch(u)
        if r and r.status_code == 200:
            content = r.text
            break
    disallows = re.findall(r"Disallow:\s*(.+)", content, re.I)
    sitemaps = re.findall(r"Sitemap:\s*(.+)", content, re.I)
    return {"raw": content[:2000], "disallows": [d.strip() for d in disallows], "sitemaps": [s.strip() for s in sitemaps]}

def parse_sitemap(url):
    """XML parsing for sitemaps — better coverage than regex alone"""
    urls = set()
    r = fetch(url)
    if not r or r.status_code != 200:
        return list(urls)
    try:
        # lxml/BS4 XML parser is more robust
        soup = BeautifulSoup(r.content, "xml")
        for loc in soup.find_all("loc"):
            if loc.text:
                urls.add(loc.text.strip())
        # sitemap index
        for sitemap in soup.find_all("sitemap"):
            loc = sitemap.find("loc")
            if loc and loc.text:
                urls.update(parse_sitemap(loc.text.strip()))
    except Exception:
        # fallback regex
        urls.update(re.findall(r"<loc>(.*?)</loc>", r.text, re.I))
    return list(urls)[:500]  # cap

def harvest_emails_and_endpoints(domain):
    emails = set()
    endpoints = set()
    base_urls = [f"https://{domain}", f"http://{domain}", f"https://www.{domain}"]
    pages = set()
    for b in base_urls:
        r = fetch(b)
        if r:
            pages.add(b)
            emails.update(EMAIL_RE.findall(r.text))
            # links
            soup = BeautifulSoup(r.text, "lxml") if REQUESTS else None
            if soup:
                for a in soup.find_all("a", href=True):
                    href = a["href"]
                    full = urljoin(b, href)
                    if domain in full:
                        endpoints.add(full.split("#")[0])
                        pages.add(full.split("#")[0])
                for script in soup.find_all("script", src=True):
                    endpoints.add(urljoin(b, script["src"]))
            # JS inline endpoints
            for m in JS_ENDPOINT_RE.findall(r.text):
                if m.startswith("/") or domain in m:
                    endpoints.add(urljoin(b, m) if m.startswith("/") else m)
    # crawl a few more pages lightly
    for p in list(pages)[:15]:
        if p in base_urls:
            continue
        r = fetch(p)
        if r and "text" in r.headers.get("content-type", ""):
            emails.update(EMAIL_RE.findall(r.text))
            for m in JS_ENDPOINT_RE.findall(r.text):
                if m.startswith("/") or domain in m:
                    endpoints.add(urljoin(p, m) if m.startswith("/") else m)
    return sorted(emails), sorted(endpoints)[:300]

def check_paths(domain):
    found = []
    bases = [f"https://{domain}", f"http://{domain}"]
    def probe(path):
        for b in bases:
            url = urljoin(b, path)
            r = fetch(url, timeout=5)
            if r and r.status_code in (200, 301, 302, 403, 401, 500):
                return {"url": url, "status": r.status_code, "length": len(r.content), "title": ""}
        return None
    with concurrent.futures.ThreadPoolExecutor(max_workers=20) as exe:
        for res in exe.map(probe, COMMON_PATHS):
            if res:
                found.append(res)
    return found

def tech_headers(domain):
    info = {"headers": {}, "tech": []}
    r = fetch(f"https://{domain}") or fetch(f"http://{domain}")
    if not r:
        return info
    info["headers"] = dict(r.headers)
    server = r.headers.get("Server", "")
    powered = r.headers.get("X-Powered-By", "")
    if server:
        info["tech"].append(f"Server: {server}")
    if powered:
        info["tech"].append(f"X-Powered-By: {powered}")
    # crude fingerprint
    body = r.text.lower()
    fingerprints = {
        "WordPress": ["wp-content", "wp-includes"],
        "Drupal": ["drupal"],
        "Joomla": ["joomla"],
        "React": ["react", "__NEXT_DATA__"],
        "Angular": ["ng-version", "angular"],
        "Vue": ["vue.js", "__vue"],
        "Laravel": ["laravel"],
        "Django": ["csrfmiddlewaretoken"],
        "Express": ["x-powered-by: express"],
        "Nginx": ["nginx"],
        "Apache": ["apache"],
        "IIS": ["iis", "microsoft-iis"],
        "Cloudflare": ["cf-ray", "cloudflare"],
    }
    for name, sigs in fingerprints.items():
        for s in sigs:
            if s in body or s in str(r.headers).lower():
                info["tech"].append(name)
                break
    return info

def basic_vuln_surface(domain, headers_info, open_ports, paths):
    findings = []
    h = {k.lower(): v for k, v in headers_info.get("headers", {}).items()}
    if "x-frame-options" not in h:
        findings.append("Missing X-Frame-Options (clickjacking possible)")
    if "content-security-policy" not in h:
        findings.append("Missing CSP")
    if "strict-transport-security" not in h:
        findings.append("Missing HSTS")
    if "x-content-type-options" not in h:
        findings.append("Missing X-Content-Type-Options")
    if "server" in h and h["server"]:
        findings.append(f"Server header disclosed: {h['server']}")
    if any(p["url"].endswith("/.env") and p["status"] == 200 for p in paths):
        findings.append("Critical: .env publicly accessible")
    if any(p["url"].endswith("/.git/HEAD") and p["status"] == 200 for p in paths):
        findings.append("Critical: .git exposed")
    if 22 in open_ports:
        findings.append("SSH (22) open — check key auth / versions")
    if 3306 in open_ports:
        findings.append("MySQL (3306) exposed")
    if 27017 in open_ports:
        findings.append("MongoDB (27017) exposed")
    if 6379 in open_ports:
        findings.append("Redis (6379) exposed")
    if 3389 in open_ports:
        findings.append("RDP (3389) open")
    return findings

def run_recon(domain):
    domain = domain.strip().lower().replace("https://", "").replace("http://", "").split("/")[0]
    if not domain or "." not in domain:
        if RICH:
            console.print("[red]Invalid domain[/]")
        else:
            print("Invalid domain")
        return

    results = {"domain": domain, "timestamp": datetime.utcnow().isoformat() + "Z"}

    if RICH:
        console.print(Panel(f"[bold cyan]Target:[/] [yellow]{domain}[/]", title="🥕 Bunny locked on", border_style="green"))
    else:
        print(f"Target: {domain}")

    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        BarColumn(),
        TimeElapsedColumn(),
        console=console,
        transient=False,
    ) if RICH else dummy_progress() as progress:

        # 1. IP + DNS
        task = progress.add_task("[magenta]DNS & IP hop...", total=100) if RICH else None
        hop("Resolving IP and DNS records...")
        ip = resolve_ip(domain)
        results["ip"] = ip
        results["dns"] = dns_records(domain)
        if RICH:
            progress.update(task, completed=100)

        # 2. Subdomains
        task = progress.add_task("[magenta]Subdomain carrot hunt (crt.sh + brute)...", total=100) if RICH else None
        hop("Sniffing subdomains via crt.sh + wordlist brute...")
        crt_subs = crtsh_subdomains(domain)
        brute = brute_subdomains(domain)
        all_subs = sorted(set(crt_subs + [b[0] for b in brute]))
        results["subdomains"] = all_subs
        results["subdomains_resolved"] = brute
        if RICH:
            progress.update(task, completed=100)

        # 3. Ports
        task = progress.add_task("[magenta]Port thumping...", total=100) if RICH else None
        hop("Scanning common ports...")
        open_ports = port_scan(ip) if ip else []
        results["open_ports"] = open_ports
        if RICH:
            progress.update(task, completed=100)

        # 4. SSL
        task = progress.add_task("[magenta]SSL cert sniff...", total=100) if RICH else None
        hop("Inspecting SSL certificate...")
        results["ssl"] = get_ssl_info(domain)
        if RICH:
            progress.update(task, completed=100)

        # 5. Robots + Sitemaps (XML parse)
        task = progress.add_task("[magenta]robots.txt + XML sitemap dig...", total=100) if RICH else None
        hop("Parsing robots.txt and XML sitemaps (lxml/BS4)...")
        robots = parse_robots(domain)
        results["robots"] = robots
        sitemap_urls = []
        for sm in robots.get("sitemaps", []) or [f"https://{domain}/sitemap.xml", f"https://{domain}/sitemap_index.xml"]:
            sitemap_urls.extend(parse_sitemap(sm))
        results["sitemap_urls"] = sitemap_urls[:200]
        if RICH:
            progress.update(task, completed=100)

        # 6. Emails + endpoints
        task = progress.add_task("[magenta]Email & endpoint harvest...", total=100) if RICH else None
        hop("Harvesting emails and discovering endpoints...")
        emails, endpoints = harvest_emails_and_endpoints(domain)
        results["emails"] = emails
        results["endpoints"] = endpoints
        if RICH:
            progress.update(task, completed=100)

        # 7. Path brute
        task = progress.add_task("[magenta]Common path & sensitive file probe...", total=100) if RICH else None
        hop("Probing common and sensitive paths...")
        paths = check_paths(domain)
        results["interesting_paths"] = paths
        if RICH:
            progress.update(task, completed=100)

        # 8. Tech + headers
        task = progress.add_task("[magenta]Tech fingerprint & headers...", total=100) if RICH else None
        hop("Fingerprinting stack and security headers...")
        tech = tech_headers(domain)
        results["tech"] = tech
        if RICH:
            progress.update(task, completed=100)

        # 9. Basic vuln surface
        task = progress.add_task("[magenta]Vulnerability surface check...", total=100) if RICH else None
        hop("Checking basic vulnerability surface...")
        vulns = basic_vuln_surface(domain, tech, open_ports, paths)
        results["vuln_surface"] = vulns
        if RICH:
            progress.update(task, completed=100)

    # ── Pretty output ──
    if RICH:
        console.print("\n")
        console.rule("[bold magenta]🥕 BUNNY RECON RESULTS 🥕[/]")

        # Summary table
        summary = Table(title="Quick Summary", border_style="cyan")
        summary.add_column("Field", style="bold")
        summary.add_column("Value")
        summary.add_row("Domain", domain)
        summary.add_row("IP", str(ip))
        summary.add_row("Open Ports", ", ".join(map(str, open_ports)) or "None found")
        summary.add_row("Subdomains", str(len(all_subs)))
        summary.add_row("Emails", str(len(emails)))
        summary.add_row("Endpoints", str(len(endpoints)))
        summary.add_row("Interesting Paths", str(len(paths)))
        summary.add_row("Vuln notes", str(len(vulns)))
        console.print(summary)

        if all_subs:
            t = Table(title="Subdomains", show_header=True, border_style="green")
            t.add_column("Subdomain")
            for s in all_subs[:50]:
                t.add_row(s)
            if len(all_subs) > 50:
                t.add_row(f"... +{len(all_subs)-50} more")
            console.print(t)

        if emails:
            console.print(Panel("\n".join(emails), title="Emails found", border_style="yellow"))

        if open_ports:
            console.print(Panel(", ".join(map(str, open_ports)), title="Open Ports", border_style="red"))

        if vulns:
            console.print(Panel("\n".join(f"• {v}" for v in vulns), title="Vuln Surface / Misconfigs", border_style="red"))

        if paths:
            pt = Table(title="Interesting Paths", border_style="blue")
            pt.add_column("Status")
            pt.add_column("URL")
            pt.add_column("Len")
            for p in paths:
                pt.add_row(str(p["status"]), p["url"], str(p["length"]))
            console.print(pt)

        if tech.get("tech"):
            console.print(Panel(", ".join(set(tech["tech"])), title="Tech detected", border_style="magenta"))

        console.print(Panel(json.dumps({k: results[k] for k in results if k not in ("robots",)}, indent=2, default=str)[:3000] + "\n... (truncated)", title="Raw JSON snapshot", border_style="dim"))

        # Save full
        fname = f"bunny_recon_{domain}_{int(time.time())}.json"
        with open(fname, "w") as f:
            json.dump(results, f, indent=2, default=str)
        console.print(f"\n[bold green]Full results saved to[/] [yellow]{fname}[/]")
        console.print(Align.center("[bold magenta](\\(\\  Bunny done. Hop safe. 🥕[/]"))
    else:
        print(json.dumps(results, indent=2, default=str))

class dummy_progress:
    def __enter__(self): return self
    def __exit__(self, *a): pass
    def add_task(self, *a, **k): return 0
    def update(self, *a, **k): pass

def main():
    banner()
    if RICH:
        domain = Prompt.ask("\n[bold green]Enter domain[/] (e.g. example.com)")
    else:
        domain = input("\nEnter domain: ").strip()
    if not domain:
        print("No domain given.")
        sys.exit(1)
    run_recon(domain)

if __name__ == "__main__":
    main()
