import requests
import re
import concurrent.futures

# These addresses MUST be ignored as they indicate a default template
# Converted to ALL LOWERCASE for case-insensitive matching
UNREPORTABLE = {
    "0x8d6dee13685299c487f461faa83d4d96531c1b6f", # ETH [cite: 51]
    "txebj49ekxbe7qdzzjqmxdtshwir2cjxqr",         # TRON [cite: 52]
    "0x719dea9ea99adcb55b7f03f2fc5ce98580b13249", # ETH RECHARGE [cite: 54]
    "0x719dea9ea99adcb55b7f03f2fc5ce9858cb13249", # USDT-ERC (Added missing variant) 
    "3cd74q6wnckiklztjsw6wpsrtxhq9asd99",         # BTC [cite: 56]
    "tdkanygrmh7xfgkdpwovczmroccnbk9um3",          # USDT-TRC [cite: 57]
    "3CD74Q6WNcKik1Ztjsw6wpSRtxhq9ASD99",
    "3cd74q6wnckik1ztjsw6wpsrtxhq9asd99",
    "3cd74q6wnckiklztjsw6wpsrtxhq9asd99"
}

def fetch_domains_from_urlscan(max_pages=25):
    """Fetches live domains from the URLScan API using pagination."""
    # You can increase max_pages to dig deeper, but be careful of rate limits!
    print(f"[*] Fetching live domains from URLScan API (up to {max_pages} pages)...")
    
    base_url = 'https://urlscan.io/api/v1/search/?q=filename:"api/common/getCoinList"&size=100'
    headers = {
        'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) ScamBusters-Project/1.0',
        'Accept': 'application/json'
    }
    
    all_domains = set()
    search_after = None
    
    for page in range(max_pages):
        # Construct the URL. If we have a search_after token from the previous page, append it.
        url = base_url
        if search_after:
            url += f"&search_after={search_after}"
            
        print(f"[*] Fetching page {page + 1}...")
        
        try:
            response = requests.get(url, headers=headers, timeout=15)
            if response.status_code != 200:
                print(f"[!] API returned status {response.status_code}. Rate limit reached. Stopping fetch.")
                break
                
            data = response.json()
            results = data.get('results', [])
            
            if not results:
                print("[-] No more results found.")
                break 
                
            # Extract the domains from the current page
            for res in results:
                if 'page' in res and 'apexDomain' in res['page']:
                    all_domains.add(res['page']['apexDomain'])
            
            # Grab the 'sort' array from the very last result on this page
            last_result = results[-1]
            if 'sort' in last_result:
                # URLScan requires the sort values to be comma-separated in the URL
                sort_values = last_result['sort']
                search_after = f"{sort_values[0]},{sort_values[1]}"
            else:
                break # If there's no sort key, we've hit the absolute end of the data
                
        except Exception as e:
            print(f"[!] API Fetch Error on page {page + 1}: {e}")
            break
            
    print(f"[*] Successfully retrieved {len(all_domains)} unique domains from URLScan.")
    return list(all_domains)

# IMPORTANT: You also need to update the process_live_data function 
# where it calls this function so it knows how many pages to fetch!
# Change: domains = fetch_domains_from_urlscan()
# To:     domains = fetch_domains_from_urlscan(max_pages=10) # Set this to whatever you want

def extract_wallets(js_text):
    """Parses JS content using Regex to find wallets."""
    pattern = r'[\'"]?([A-Za-z0-9\-\_]+)[\'"]?\s*:\s*[\'"]([a-zA-Z0-9]{10,})[\'"]'
    matches = re.findall(pattern, js_text)
    
    active_wallets = {}
    for coin, address in matches:
        # Strip whitespace and convert to lowercase for the check
        clean_address = address.strip()
        
        # If the lowercase extracted address is NOT in our lowercase UNREPORTABLE list, keep it
        if clean_address and clean_address.lower() not in UNREPORTABLE:
            # We save the original clean_address to preserve original casing for reporting
            active_wallets[coin] = clean_address
            
    return active_wallets

def process_target(domain):
    """Worker function to check both HTTP and HTTPS for the config file."""
    for protocol in ["https://", "http://"]:
        url = f"{protocol}{domain}/platform/dev/config.js" 
        try:
            r = requests.get(url, timeout=5, headers={'User-Agent': 'Mozilla/5.0'})
            
            if r.status_code == 200 and len(r.text) > 10:
                wallets = extract_wallets(r.text)
                if wallets:
                    return {"domain": domain, "status": "active", "wallets": wallets}
                else:
                    return {"domain": domain, "status": "default_template", "wallets": {}}
        except Exception:
            continue
            
    return {"domain": domain, "status": "offline_or_hidden", "wallets": {}}

def process_live_data(max_workers=20):
    """Main function to run the multi-threaded scan."""
    domains = fetch_domains_from_urlscan()
    
    if not domains:
        print("[-] No domains to process. Exiting.")
        return

    results = []
    print(f"[*] Starting multi-threaded scan of {len(domains)} domains...")

    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as executor:
        future_to_domain = {executor.submit(process_target, domain): domain for domain in domains}
        
        for future in concurrent.futures.as_completed(future_to_domain):
            domain = future_to_domain[future]
            try:
                data = future.result()
                results.append(data)
                if data['status'] == 'active':
                    print(f"[+] ACTIVE: {domain} -> Found {len(data['wallets'])} reportable wallets!")
            except Exception as e:
                print(f"[!] Thread crashed on {domain}: {e}")

    print("\n" + "="*50)
    print("SCAN COMPLETE - IDENTIFIED SCAM INFRASTRUCTURE")
    print("="*50)
    
    with open("hunted.txt", "a") as file:
        for r in results:
            if r['status'] == 'active':
                print(f"\nTarget: {r['domain']}")
                file.write(f"\nTarget: {r['domain']}\n")
                
                for coin, addr in r['wallets'].items():
                    print(f"  - {coin}: {addr}")
                    file.write(f"  - {coin}: {addr}\n")

if __name__ == "__main__":
    process_live_data()
