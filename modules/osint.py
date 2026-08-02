import requests
import socket
from concurrent.futures import ThreadPoolExecutor, as_completed

def fetch_crt_sh(domain):
    """Source 1: CRT.sh Certificate Transparency Logs"""
    subdomains = set()
    url = f"https://crt.sh/?q=%.{domain}&output=json"
    headers = {"User-Agent": "Mozilla/5.0 (Security OSINT Scanner)"}
    try:
        resp = requests.get(url, headers=headers, timeout=10)
        if resp.status_code == 200 and resp.text.strip():
            for entry in resp.json():
                name_value = entry.get("name_value", "")
                for sub in name_value.split("\n"):
                    sub = sub.strip().lower()
                    if sub.startswith("*."):
                        sub = sub[2:]
                    if sub.endswith(domain) and sub != domain:
                        subdomains.add(sub)
    except Exception:
        pass
    return subdomains

def fetch_hackertarget(domain):
    """Source 2: Hackertarget Passive DNS Lookup (Real Live Data)"""
    subdomains = set()
    url = f"https://api.hackertarget.com/hostsearch/?q={domain}"
    try:
        resp = requests.get(url, timeout=10)
        if resp.status_code == 200 and "error" not in resp.text:
            lines = resp.text.strip().split("\n")
            for line in lines:
                if "," in line:
                    sub = line.split(",")[0].strip().lower()
                    if sub.endswith(domain) and sub != domain:
                        subdomains.add(sub)
    except Exception:
        pass
    return subdomains

def fetch_alienvault(domain):
    """Source 3: AlienVault Open Threat Exchange (OTX)"""
    subdomains = set()
    url = f"https://otx.alienvault.com/api/v1/indicators/domain/{domain}/passive_dns"
    try:
        resp = requests.get(url, timeout=10)
        if resp.status_code == 200:
            data = resp.json()
            for record in data.get("passive_dns", []):
                sub = record.get("hostname", "").strip().lower()
                if sub.endswith(domain) and sub != domain:
                    subdomains.add(sub)
    except Exception:
        pass
    return subdomains

def resolve_dns_and_http(subdomain):
    """
    Performs REAL-TIME Live Checks on Target Server:
    1. Real IP Resolution via socket
    2. Real HTTP Code via Direct Connection
    """
    result = {
        "subdomain": subdomain,
        "ip": "N/A",
        "is_live": False,
        "status_code": "N/A"
    }

    # 1. Real DNS Lookup
    try:
        ip = socket.gethostbyname(subdomain)
        result["ip"] = ip
        result["is_live"] = True
    except socket.gaierror:
        return result

    # 2. Real HTTP/HTTPS Request to the Actual Server
    for proto in ["https://", "http://"]:
        try:
            resp = requests.get(f"{proto}{subdomain}", timeout=3, allow_redirects=True, verify=False)
            result["status_code"] = resp.status_code
            break
        except requests.RequestException:
            pass

    return result

def run_full_recon(domain, threads=20):
    """
    Combines 3 Real OSINT APIs + Multi-threaded Live DNS/HTTP checks.
    100% Real Live Target Data only.
    """
    requests.packages.urllib3.disable_warnings()

    # Gather Real Subdomains from Multi-Sources
    crt_subs = fetch_crt_sh(domain)
    ht_subs = fetch_hackertarget(domain)
    otx_subs = fetch_alienvault(domain)

    # Combine & Deduplicate Real Domains
    all_real_subdomains = sorted(list(crt_subs.union(ht_subs).union(otx_subs)))

    resolved_results = []
    with ThreadPoolExecutor(max_workers=threads) as executor:
        futures = [executor.submit(resolve_dns_and_http, sub) for sub in all_real_subdomains]
        for future in as_completed(futures):
            resolved_results.append(future.result())

    # Sort: Live hosts on top
    resolved_results.sort(key=lambda x: x["is_live"], reverse=True)

    return {
        "target_domain": domain,
        "total_passive_found": len(all_real_subdomains),
        "results": resolved_results
    }