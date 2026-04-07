\# 🛡️ SOC Phishing Analyzer



An automated, intelligence-driven Email Phishing Triage tool designed for Security Operations Center (SOC) Tier 1/Tier 2 Analysts. 



This tool drastically reduces the time required to analyze suspicious emails (from minutes to seconds) by automating IOC extraction, header analysis, Threat Intelligence enrichment, and actionable SIEM query generation.



\## ✨ Key Features



\- \*\*Multi-Format Ingestion:\*\* Parses both standard `.eml` and Outlook `.msg` files.

\- \*\*Smart IOC Extraction:\*\* Automatically extracts IPs, URLs, and calculates SHA256 hashes for all attachments.

\- \*\*Header \& Spoofing Analysis:\*\* Evaluates SPF, DKIM, and DMARC records to detect email spoofing and impersonation attempts.

\- \*\*Threat Intelligence Integration:\*\*

&#x20; - \*\*VirusTotal API:\*\* Scans extracted URLs and attachment hashes.

&#x20; - \*\*AbuseIPDB API:\*\* Checks sender and extracted IP addresses for malicious reputation.

&#x20; - \*\*URLScan.io API:\*\* Safely detonates URLs in a sandbox and retrieves visual screenshots of phishing landing pages.

\- \*\*Risk Scoring Engine:\*\* Automatically classifies emails into `SAFE`, `SUSPICIOUS`, or `MALICIOUS` based on a weighted scoring system.

\- \*\*Actionable Output \& Defanging:\*\* Generates a clean Markdown report with defanged IOCs (e.g., `hxxp://...`) to prevent accidental clicks.

\- \*\*Smart Threat Hunting:\*\* Automatically filters for \*malicious\* IOCs and generates ready-to-use hunting queries for \*\*Splunk (SPL)\*\* and \*\*Microsoft Sentinel/Defender (KQL)\*\*.



\## ⚙️ Installation



1\. Clone this repository:

&#x20;  ```bash

&#x20;  git clone \[https://github.com/sinbat911/phishing\_analyzer.git](https://github.com/sinbat911/phishing\_analyzer.git)

&#x20;  cd phishing\_analyzer

Install the required Python dependencies:



Bash

pip install requests extract-msg

Configure your API Keys:

Open soc\_phishing.py and insert your free API keys at the top of the file:



Python

VT\_API\_KEY = "YOUR\_VIRUSTOTAL\_API\_KEY"

ABUSEIPDB\_KEY = "YOUR\_ABUSEIPDB\_API\_KEY"

URLSCAN\_KEY = "YOUR\_URLSCAN\_API\_KEY"

🚀 Usage

Run the script from the command line and pass the email file using the -f flag:



Bash

python soc\_phishing.py -f suspicious\_email.eml

📄 Example Output

The tool generates a Markdown report (SOC\_Report\_\[filename].md) in the same directory.



Example of a generated Threat Hunting Query for a malicious attachment:



Splunk SPL

// --- Splunk (SPL) ---

index=endpoint\_logs | search hash="263f18680b864de7c8d5edd7622f07606205201976c755dd7fa98c80a8a770d4"



// --- Microsoft Sentinel (KQL) ---

DeviceFileEvents | where SHA256 in\~ ('263f18680b864de7c8d5edd7622f07606205201976c755dd7fa98c80a8a770d4')

(Check the Example\_Outputs folder in this repository for full report samples).



⚠️ Disclaimer

This tool is designed for educational and professional SOC analysis purposes. Always handle real phishing emails and malware samples in an isolated, secure environment (Sandbox/VM). The author is not responsible for any damage caused by accidental execution of malicious payloads.

