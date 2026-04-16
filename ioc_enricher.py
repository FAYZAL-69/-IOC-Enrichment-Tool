#!/usr/bin/env python3
"""
IOC Enrichment Automation Tool
Automates threat intelligence lookups for IPs, domains, and file hashes
Author: Fayzal
Version: 1.0
"""

import requests
import csv
import json
import time
import os
import re
import argparse
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional
from dotenv import load_dotenv

# Load environment variables
load_dotenv()

API_KEYS = {
    'virustotal': os.getenv("VT_API_KEY"),
    'abuseipdb': os.getenv("ABUSE_API_KEY"),
    'otx': os.getenv("OTX_API_KEY")
}

# Valid TLDs for domain validation
COMMON_TLDS = {
    'com', 'org', 'net', 'edu', 'gov', 'mil', 'int', 'info', 'biz', 'name',
    'io', 'co', 'uk', 'us', 'ca', 'au', 'de', 'fr', 'jp', 'cn', 'in', 'ru',
    'br', 'it', 'nl', 'se', 'no', 'es', 'mx', 'ar', 'pl', 'tr', 'za', 'nz',
    'sg', 'hk', 'kr', 'tw', 'th', 'my', 'id', 'ph', 'vn', 'ua', 'ro', 'cz',
    'pt', 'gr', 'dk', 'fi', 'hu', 'at', 'ch', 'be', 'ie', 'il', 'ae', 'sa',
    'xyz', 'online', 'site', 'app', 'dev', 'cloud', 'store', 'tech', 'ai'
}


class IOCEnricher:
    """Main class for enriching IOCs using multiple threat intelligence APIs"""
    
    def __init__(self, api_keys: Dict[str, Optional[str]]):
        self.vt_key = api_keys.get('virustotal')
        self.abuse_key = api_keys.get('abuseipdb')
        self.otx_key = api_keys.get('otx')
        self.stats = {
            'api_calls': 0,
            'api_errors': 0,
            'rate_limits': 0
        }

    def safe_request(self, url: str, headers: Dict, params: Optional[Dict] = None) -> Optional[requests.Response]:
        """Make HTTP request with retry logic and error handling"""
        for attempt in range(3):
            try:
                response = requests.get(url, headers=headers, params=params, timeout=10)
                self.stats['api_calls'] += 1

                if response.status_code == 200:
                    return response

                elif response.status_code == 429:
                    self.stats['rate_limits'] += 1
                    print("   Rate limit hit, waiting...")
                    time.sleep(5)

                elif response.status_code == 401:
                    print("   Invalid API key")
                    return None
                
                elif response.status_code in [400, 404, 422]:
                    # Bad request or not found - don't retry
                    return None

                else:
                    self.stats['api_errors'] += 1
                    if attempt < 2:
                        print(f"   API error {response.status_code}, retrying...")
                    time.sleep(2)

            except requests.exceptions.Timeout:
                if attempt < 2:
                    print("   Request timeout, retrying...")
                time.sleep(2)
                
            except requests.exceptions.RequestException as e:
                if attempt < 2:
                    print(f"   Network error, retrying...")
                time.sleep(2)

        return None

    def check_virustotal(self, ioc: str, ioc_type: str) -> Dict:
        """Query VirusTotal API v3"""
        if not self.vt_key:
            return {}

        headers = {'x-apikey': self.vt_key}
        
        endpoint_map = {
            'ip': f'ip_addresses/{ioc}',
            'domain': f'domains/{ioc}',
            'hash': f'files/{ioc}'
        }
        
        url = f'https://www.virustotal.com/api/v3/{endpoint_map.get(ioc_type)}'
        response = self.safe_request(url, headers)

        if response:
            try:
                data = response.json()
                stats = data['data']['attributes']['last_analysis_stats']
                return {
                    'malicious': stats.get('malicious', 0),
                    'suspicious': stats.get('suspicious', 0),
                    'harmless': stats.get('harmless', 0),
                    'undetected': stats.get('undetected', 0),
                    'total': sum(stats.values())
                }
            except (KeyError, json.JSONDecodeError):
                return {}

        return {}

    def check_abuseipdb(self, ip: str) -> Dict:
        """Query AbuseIPDB API v2"""
        if not self.abuse_key:
            return {}

        url = 'https://api.abuseipdb.com/api/v2/check'
        headers = {'Key': self.abuse_key, 'Accept': 'application/json'}
        params = {'ipAddress': ip, 'maxAgeInDays': '90', 'verbose': ''}

        response = self.safe_request(url, headers, params)

        if response:
            try:
                data = response.json()['data']
                return {
                    'abuse_score': data.get('abuseConfidenceScore', 0),
                    'total_reports': data.get('totalReports', 0),
                    'country': data.get('countryCode', 'Unknown'),
                    'usage_type': data.get('usageType', 'Unknown'),
                    'isp': data.get('isp', 'Unknown')
                }
            except (KeyError, json.JSONDecodeError):
                return {}

        return {}

    def check_otx(self, ioc: str, ioc_type: str) -> Dict:
        """Query AlienVault OTX API"""
        if not self.otx_key:
            return {}

        headers = {'X-OTX-API-KEY': self.otx_key}
        
        endpoint_map = {
            'ip': f'IPv4/{ioc}/general',
            'domain': f'domain/{ioc}/general',
            'hash': f'file/{ioc}/general'
        }
        
        url = f'https://otx.alienvault.com/api/v1/indicators/{endpoint_map.get(ioc_type)}'
        response = self.safe_request(url, headers)

        if response:
            try:
                data = response.json()
                pulse_info = data.get('pulse_info', {})
                pulse_count = pulse_info.get('count', 0)
                
                return {
                    'pulse_count': pulse_count,
                    'reputation': 'Malicious' if pulse_count > 0 else 'Clean',
                    'references': pulse_info.get('references', [])[:3]  # Top 3 references
                }
            except (KeyError, json.JSONDecodeError):
                return {}

        return {}

    def calculate_risk_score(self, vt_data: Dict, abuse_data: Dict, otx_data: Dict) -> int:
        """
        Calculate risk score (0-100) based on multiple threat intel sources
        
        Scoring breakdown:
        - VirusTotal: 0-40 points (based on malicious detections)
        - AbuseIPDB: 0-30 points (based on abuse confidence score)
        - OTX: 0-30 points (based on pulse count)
        """
        score = 0

        # VirusTotal contribution (0-40)
        malicious = vt_data.get('malicious', 0)
        if malicious > 10:
            score += 40
        elif malicious > 5:
            score += 30
        elif malicious > 2:
            score += 20
        elif malicious > 0:
            score += 10

        # AbuseIPDB contribution (0-30)
        abuse_score = abuse_data.get('abuse_score', 0)
        score += min(int(abuse_score * 0.3), 30)

        # OTX contribution (0-30)
        pulse_count = otx_data.get('pulse_count', 0)
        if pulse_count > 10:
            score += 30
        elif pulse_count > 5:
            score += 20
        elif pulse_count > 0:
            score += 10

        return min(score, 100)

    def determine_risk_level(self, score: int) -> str:
        """Determine risk level from score"""
        if score >= 70:
            return 'CRITICAL'
        elif score >= 50:
            return 'HIGH'
        elif score >= 30:
            return 'MEDIUM'
        elif score >= 10:
            return 'LOW'
        else:
            return 'CLEAN'

    def enrich_ioc(self, ioc: str, ioc_type: str) -> Dict:
        """Enrich a single IOC with threat intelligence data"""
        print(f"   Enriching {ioc_type.upper()}: {ioc}")

        result = {
            'ioc': ioc,
            'type': ioc_type,
            'timestamp': datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        }

        # Query all sources
        vt_data = self.check_virustotal(ioc, ioc_type)
        abuse_data = self.check_abuseipdb(ioc) if ioc_type == 'ip' else {}
        otx_data = self.check_otx(ioc, ioc_type)

        # Populate results
        result['vt_malicious'] = vt_data.get('malicious', 0)
        result['vt_suspicious'] = vt_data.get('suspicious', 0)
        result['vt_total_scans'] = vt_data.get('total', 0)
        
        result['abuse_score'] = abuse_data.get('abuse_score', 0)
        result['abuse_reports'] = abuse_data.get('total_reports', 0)
        result['country'] = abuse_data.get('country', 'N/A')
        result['isp'] = abuse_data.get('isp', 'N/A')
        
        result['otx_pulses'] = otx_data.get('pulse_count', 0)
        result['otx_reputation'] = otx_data.get('reputation', 'Unknown')

        # Calculate risk
        risk_score = self.calculate_risk_score(vt_data, abuse_data, otx_data)
        result['risk_score'] = risk_score
        result['risk_level'] = self.determine_risk_level(risk_score)

        # Rate limiting delay
        time.sleep(1)
        
        return result

    def get_stats(self) -> Dict:
        """Get API usage statistics"""
        return self.stats


# ============================================================================
# IOC VALIDATION FUNCTIONS
# ============================================================================

def is_valid_ip(ip: str) -> bool:
    """Validate IPv4 address format and ranges"""
    parts = ip.split('.')
    if len(parts) != 4:
        return False
    
    try:
        # Check each octet is 0-255
        octets = [int(part) for part in parts]
        if not all(0 <= octet <= 255 for octet in octets):
            return False
        
        # Reject private/reserved IPs (optional - comment out if you want to scan private IPs)
        # if octets[0] in [10, 127] or (octets[0] == 172 and 16 <= octets[1] <= 31) or (octets[0] == 192 and octets[1] == 168):
        #     return False
        
        return True
    except ValueError:
        return False


def is_valid_domain(domain: str) -> bool:
    """Validate domain name format and TLD"""
    # Basic format check
    if not re.match(r'^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+$', domain):
        return False
    
    # Must have at least one dot
    if '.' not in domain:
        return False
    
    parts = domain.split('.')
    
    # Must have at least 2 parts (domain.tld)
    if len(parts) < 2:
        return False
    
    # Check TLD is valid
    tld = parts[-1].lower()
    if tld not in COMMON_TLDS and len(tld) < 2:
        return False
    
    # Each part should not be empty or too long
    if any(len(part) == 0 or len(part) > 63 for part in parts):
        return False
    
    return True


def is_valid_hash(hash_str: str) -> bool:
    """Validate file hash (MD5, SHA1, SHA256)"""
    hash_str = hash_str.strip().lower()
    
    # MD5: 32 hex chars
    # SHA1: 40 hex chars
    # SHA256: 64 hex chars
    valid_lengths = {32, 40, 64}
    
    if len(hash_str) not in valid_lengths:
        return False
    
    # Check if all characters are hexadecimal
    return bool(re.fullmatch(r'[a-f0-9]+', hash_str))


def detect_ioc_type(ioc: str) -> str:
    """Detect and validate IOC type"""
    ioc = ioc.strip()

    # Hash detection
    if is_valid_hash(ioc):
        return 'hash'
    
    # IP detection
    elif re.fullmatch(r'(\d{1,3}\.){3}\d{1,3}', ioc):
        return 'ip' if is_valid_ip(ioc) else 'invalid'
    
    # Domain detection
    elif is_valid_domain(ioc):
        return 'domain'
    
    else:
        return 'invalid'


# ============================================================================
# FILE I/O FUNCTIONS
# ============================================================================

def read_iocs(file_path: str) -> List[str]:
    """Read IOCs from text or CSV file"""
    iocs = []
    path = Path(file_path)

    try:
        if path.suffix == '.csv':
            with open(file_path, 'r', encoding='utf-8') as f:
                reader = csv.reader(f)
                for row in reader:
                    if row and not row[0].strip().startswith('#'):
                        iocs.append(row[0].strip())
        else:
            with open(file_path, 'r', encoding='utf-8') as f:
                for line in f:
                    line = line.strip()
                    if line and not line.startswith('#'):
                        iocs.append(line)
    except UnicodeDecodeError:
        print("   Warning: File encoding issue, trying with latin-1...")
        with open(file_path, 'r', encoding='latin-1') as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith('#'):
                    iocs.append(line)

    # Remove duplicates while preserving order
    return list(dict.fromkeys(iocs))


def save_results(results: List[Dict], output_dir: str = 'reports') -> None:
    """Save enrichment results to CSV and JSON files"""
    if not results:
        print("\n   No results to save")
        return
    
    Path(output_dir).mkdir(exist_ok=True)
    timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')

    csv_file = f"{output_dir}/ioc_report_{timestamp}.csv"
    json_file = f"{output_dir}/ioc_report_{timestamp}.json"

    # CSV export
    try:
        with open(csv_file, 'w', newline='', encoding='utf-8') as f:
            writer = csv.DictWriter(f, fieldnames=results[0].keys())
            writer.writeheader()
            writer.writerows(results)
        print(f"   CSV: {csv_file}")
    except Exception as e:
        print(f"   Error saving CSV: {e}")

    # JSON export
    try:
        with open(json_file, 'w', encoding='utf-8') as f:
            json.dump(results, f, indent=2)
        print(f"   JSON: {json_file}")
    except Exception as e:
        print(f"   Error saving JSON: {e}")


def export_high_risk_only(results: List[Dict], output_dir: str = 'reports') -> None:
    """Export only HIGH and CRITICAL risk IOCs to a separate file"""
    high_risk = [r for r in results if r['risk_level'] in ['HIGH', 'CRITICAL']]
    
    if not high_risk:
        return
    
    Path(output_dir).mkdir(exist_ok=True)
    timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
    high_risk_file = f"{output_dir}/high_risk_iocs_{timestamp}.csv"
    
    try:
        with open(high_risk_file, 'w', newline='', encoding='utf-8') as f:
            writer = csv.DictWriter(f, fieldnames=high_risk[0].keys())
            writer.writeheader()
            writer.writerows(high_risk)
        print(f"   High-Risk IOCs: {high_risk_file}")
    except Exception as e:
        print(f"   Error saving high-risk file: {e}")


# ============================================================================
# REPORTING FUNCTIONS
# ============================================================================

def print_summary(results: List[Dict], stats: Dict) -> None:
    """Print comprehensive enrichment summary"""
    if not results:
        print("\n   No results to summarize")
        return

    critical = sum(1 for r in results if r['risk_level'] == 'CRITICAL')
    high = sum(1 for r in results if r['risk_level'] == 'HIGH')
    medium = sum(1 for r in results if r['risk_level'] == 'MEDIUM')
    low = sum(1 for r in results if r['risk_level'] == 'LOW')
    clean = sum(1 for r in results if r['risk_level'] == 'CLEAN')

    print("\n")
    print("ENRICHMENT SUMMARY")
    print("\n")
    print(f" Total IOCs Processed: {len(results)}")
    print(f"   🔴 CRITICAL: {critical:>3} ({critical/len(results)*100:>5.1f}%)")
    print(f"   🟠 HIGH:     {high:>3} ({high/len(results)*100:>5.1f}%)")
    print(f"   🟡 MEDIUM:   {medium:>3} ({medium/len(results)*100:>5.1f}%)")
    print(f"   🟢 LOW:      {low:>3} ({low/len(results)*100:>5.1f}%)")
    print(f"   ⚪ CLEAN:    {clean:>3} ({clean/len(results)*100:>5.1f}%)")
    print("\n")
    print(f" API Calls Made: {stats['api_calls']}")
    print(f"  API Errors: {stats['api_errors']}")
    print(f" Rate Limits Hit: {stats['rate_limits']}")
    print("\n")


def print_top_threats(results: List[Dict], top_n: int = 5) -> None:
    """Print top N highest risk IOCs"""
    sorted_results = sorted(results, key=lambda x: x['risk_score'], reverse=True)
    top_threats = sorted_results[:top_n]
    
    if not top_threats:
        return
    
    print(f"\n Top {min(top_n, len(top_threats))} Highest Risk IOCs:")
    print("-"*60)
    for i, threat in enumerate(top_threats, 1):
        print(f"{i}. {threat['ioc']:<45} | {threat['risk_level']:<10} | Score: {threat['risk_score']}")


# ============================================================================
# MAIN FUNCTION
# ============================================================================

def main():
    """Main execution function"""
    parser = argparse.ArgumentParser(
        description='IOC Enrichment Tool - Automate threat intelligence lookups',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python ioc_enricher.py iocs.txt
  python ioc_enricher.py iocs.csv --output results/
  python ioc_enricher.py threats.txt --top 10
        """
    )
    parser.add_argument('input_file', help='Input file containing IOCs (one per line)')
    parser.add_argument('-o', '--output', default='reports', help='Output directory for reports (default: reports/)')
    parser.add_argument('-t', '--top', type=int, default=5, help='Show top N threats (default: 5)')
    parser.add_argument('--no-high-risk', action='store_true', help='Skip creating separate high-risk file')
    
    args = parser.parse_args()

    # Print banner
    print("\n")
    print("  IOC ENRICHMENT AUTOMATION TOOL")
    print("\n")

    # Check API keys
    missing_keys = [k for k, v in API_KEYS.items() if not v]
    if missing_keys:
        print(f"\n  Warning: Missing API keys: {', '.join(missing_keys)}")
        print("   Results may be incomplete. Check your .env file.")
        print("   Get free API keys from:")
        print("   - VirusTotal: https://www.virustotal.com/gui/join-us")
        print("   - AbuseIPDB: https://www.abuseipdb.com/account/api")
        print("   - OTX: https://otx.alienvault.com/api\n")

    # Initialize enricher
    enricher = IOCEnricher(API_KEYS)
    
    # Read IOCs
    try:
        iocs = read_iocs(args.input_file)
        print(f" Loaded {len(iocs)} unique IOCs from {args.input_file}\n")
    except FileNotFoundError:
        print(f" Error: File '{args.input_file}' not found")
        return
    except Exception as e:
        print(f" Error reading file: {e}")
        return

    if not iocs:
        print(" No valid IOCs found in file")
        return

    # Process IOCs
    print(" Starting enrichment...\n")
    results = []
    skipped = []
    
    for ioc in iocs:
        ioc_type = detect_ioc_type(ioc)
        
        if ioc_type == 'invalid':
            print(f"   Skipping invalid IOC: {ioc}")
            skipped.append(ioc)
            continue
        
        try:
            result = enricher.enrich_ioc(ioc, ioc_type)
            results.append(result)
        except Exception as e:
            print(f"   Error processing {ioc}: {e}")
            skipped.append(ioc)

    # Save results
    if results:
        print(f"\n Saving results to {args.output}/")
        save_results(results, args.output)
        
        if not args.no_high_risk:
            export_high_risk_only(results, args.output)
        
        # Print summary and top threats
        print_summary(results, enricher.get_stats())
        print_top_threats(results, args.top)
    
    if skipped:
        print(f"\n Skipped {len(skipped)} invalid IOCs")
        if len(skipped) <= 10:
            for s in skipped:
                print(f"   - {s}")

    print("\n Enrichment completed\n")


if __name__ == "__main__":
    main()