# Intern Id:CIS489

# CyberSentinel – Snort IDS Alert Dashboard

An educational defensive-security project. Snort performs network intrusion detection; this Flask dashboard imports and visualizes Snort JSON/JSONL alert logs. It does not capture traffic itself or perform active scanning.

## Features

* Import Snort alert records in JSON or JSONL format
* Dashboard counters for high, medium and low severity
* View timestamp, signature, SID, source/destination and protocol
* Store up to 1,000 local alert records
* Export CSV and clear local history
* Synthetic demo alerts for testing the interface

## Run on Windows

1. Extract the ZIP and open the `CyberSentinel` folder in VS Code.
2. In its terminal run:

```powershell
   python -m venv .venv
   .venv\\\\Scripts\\\\activate
   pip install -r requirements.txt
   python app.py
   ```

3. Open http://127.0.0.1:5003 and keep the terminal running.

## Run on macOS/Linux

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python app.py
```

Open http://127.0.0.1:5003.

## Connect Snort

Install Snort 3 using the official documentation for your operating system: https://docs.snort.org/
Configure Snort in IDS/alerting mode on an interface and network you own or are explicitly authorized to monitor. Enable its JSON alert logger (often named `alert\_json`) and save the resulting JSON/JSONL output to a file. Use **Import Snort logs** in this dashboard to load that file. Snort configuration and output options vary by version and operating system; follow the official Snort 3 documentation for your installation.

A sample file is included at `logs/sample\_alerts.jsonl`. You can import it to check the dashboard. The **Load demo alerts** button creates synthetic events only.

## Project structure

```text
CyberSentinel/
├── app.py
├── requirements.txt
├── README.md
├── templates/index.html
├── static/style.css
├── static/app.js
└── logs/sample\_alerts.jsonl
```

## Severity convention

The dashboard maps Snort severity 1 to High, 2 to Medium and 3 to Low. Confirm the meaning and configuration of severity values in your own Snort ruleset before using the classification in a report.

## Limitations and responsible use

This is a student prototype, not a production SIEM or a replacement for Snort. It does not authenticate dashboard users and is intended for localhost coursework use only. Do not expose the Flask development server publicly. Do not monitor networks without permission. Demo events are clearly synthetic and must not be described as actual attacks or detections.

