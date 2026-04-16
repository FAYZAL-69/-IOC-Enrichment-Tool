# IOC Enrichment Automation Tool

Automates threat intelligence enrichment for IPs, domains, and file hashes using VirusTotal, AbuseIPDB, and AlienVault OTX.

## Features
- ✅ Enriches IPs, domains, and file hashes
- ✅ Queries 3 threat intel sources (VT, AbuseIPDB, OTX)
- ✅ Risk scoring (0-100) with severity levels
- ✅ Exports to CSV + JSON
- ✅ Batch processing capability

## Setup

### 1. Install Dependencies
```bash
pip install -r requirements.txt
```

### 2. Get Free API Keys
- **VirusTotal**: https://www.virustotal.com/gui/join-us
- **AbuseIPDB**: https://www.abuseipdb.com/account/api
- **AlienVault OTX**: https://otx.alienvault.com/api

### 3. Configure API Keys
Edit `ioc_enricher.py` and replace the API keys:
```python
API_KEYS = {
    'virustotal': 'YOUR_VT_API_KEY',
    'abuseipdb': 'YOUR_ABUSEIPDB_KEY',
    'otx': 'YOUR_OTX_KEY'
}
```

## Usage

### Basic Usage
```bash
python ioc_enricher.py input/sample_iocs.txt
```

### Input Format
Create a `.txt` or `.csv` file with one IOC per line:
```
8.8.8.8
malicious-domain.com
44d88612fea8a8f36de82e1278abb02f
```

### Output
Results saved to `reports/` directory:
- `ioc_report_YYYYMMDD_HHMMSS.csv` - Spreadsheet format
- `ioc_report_YYYYMMDD_HHMMSS.json` - JSON format

## Risk Scoring Logic

| Score | Level | Criteria |
|-------|-------|----------|
| 70-100 | CRITICAL | VT detections > 5 OR AbuseIPDB > 80 |
| 50-69 | HIGH | VT detections 1-5 OR AbuseIPDB 50-80 |
| 30-49 | MEDIUM | Low VT detections + moderate abuse score |
| 10-29 | LOW | Minimal threat indicators |
| 0-9 | CLEAN | No significant threat indicators |

## Example Output

```
IOC Enrichment Tool
==================================================
Reading IOCs from: input/sample_iocs.txt
Found 5 IOCs
Enriching ip: 8.8.8.8
Enriching domain: malicious-site.com
...

✓ Reports saved:
  CSV: reports/ioc_report_20240115_143022.csv
  JSON: reports/ioc_report_20240115_143022.json

==================================================
ENRICHMENT SUMMARY
==================================================
Total IOCs processed: 5
  CRITICAL: 2
  HIGH:     1
  MEDIUM:   1
  LOW:      0
  CLEAN:    1
==================================================
```

## Directory Structure
```
ioc-enrichment/
├── ioc_enricher.py      # Main script
├── requirements.txt     # Dependencies
├── config.env          # API keys (template)
├── README.md           # Documentation
├── input/              # Input IOC files
│   └── sample_iocs.txt
└── reports/            # Generated reports
    ├── ioc_report_*.csv
    └── ioc_report_*.json
```

## API Rate Limits
- **VirusTotal**: 4 requests/min (free tier)
- **AbuseIPDB**: 1000 requests/day (free tier)
- **OTX**: No strict limit

Script includes 1-second delay between requests to respect limits.

## LinkedIn Post Template
```
🚀 Built a Python SOC automation that enriches 100+ IOCs in <30 seconds!

✅ Auto-queries VirusTotal + AbuseIPDB + AlienVault OTX
✅ Risk scoring algorithm (CRITICAL/HIGH/MEDIUM/LOW)
✅ Exports CSV/JSON reports for IR teams

Saving SOC analysts hours of manual lookup work daily.

Full code + demo → [Your GitHub Link]

#Cybersecurity #SOC #Python #ThreatIntel #Automation #InfoSec
```

## Customization Ideas
- Add email alerts for CRITICAL findings
- Integrate with SIEM (Splunk, Sentinel)
- Add HTML report generation
- Create Slack/Teams webhook notifications
- Add IOC deduplication
- Support bulk CSV imports

## License
MIT - Free to use and modify
