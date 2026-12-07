# Windows EDR Lab — Local Event Log & Sysmon Detection Workbench

A safe, local-only Windows Endpoint Detection & Response (EDR) educational lab and web dashboard built for defensive security analysis and student portfolios. It ingests Windows Event Logs and Sysmon exports (`.evtx`, `.xml`, `.json`, `.jsonl`, `.csv`) or built-in sample datasets, evaluates explainable detection rules, supports live rule tuning and allowlist auditing, and exports JSON/CSV incident reports.

> **Safety & Privacy Guarantee:** All log parsing, correlation, and rule evaluation run 100% locally on your machine (`127.0.0.1`). The application does not upload logs, send telemetry, scan networks, collect credentials, establish persistence, or modify Windows security settings.

---

## Features

1. **Multi-Format Log Ingestion & Clear Provenance**
   - Imports Windows Event Log exports in **`.evtx`** (converted locally via Windows built-in `wevtutil.exe`), **`.xml`** (Event Viewer or `wevtutil /f:xml`), **`.json` / `.jsonl`**, and **`.csv`**.
   - Optional read-only local Windows channel reader (`Application`, `System`, `Windows PowerShell`, `Microsoft-Windows-PowerShell/Operational`, `Microsoft-Windows-Sysmon/Operational`, and `Security` when elevated).
   - Built-in **Lab Sample** and **Benign False-Positive Test Pack** so every feature works without installing Sysmon.
   - Displays prominent provenance badges (**SAMPLE DATA**, **IMPORTED LOGS**, **LOCAL WINDOWS LOGS**, **MIXED SOURCES**) across the UI and exported reports.

2. **Explainable Detection Rules**
   - **Repeated Failed Logins (`failed_login_burst`)**: Correlates Event IDs `4625` and `4771` per `(host, target_user, source_ip)` within a configurable sliding time window.
   - **Unusual PowerShell Process Launches (`unusual_powershell`)**: Scores Sysmon `1` and Security `4688` launches of `powershell.exe` / `pwsh.exe` using multiple indicators (unusual parent processes such as Office/WMI/script hosts, `-EncodedCommand` with safe read-only Base64 preview, hidden window flags, execution policy bypass, download cradles, and user-writable directories). Single isolated keywords do **not** trigger alerts under default tuning.
   - **New or Changed Startup Entries (`startup_persistence_change`)**: Detects Run/RunOnce/Winlogon registry edits (Sysmon `12/13/14`, Security `4657`), Startup folder file creation (Sysmon `11`), and optional Scheduled Task (`4698/4702`) or Service (`7045`) creation.
   - Every alert includes **severity**, **confidence score (0–100 + label)**, **timestamp**, **host**, **matched event fields**, **weighted indicators**, and a plain-English explanation.

3. **Interactive Analyst Dashboard**
   - KPI summary cards (events analyzed, active alerts, allowlist-suppressed count, severity breakdown).
   - Responsive SVG **Event & Alert Timeline**, **Alerts by Severity**, and **Top Detection Rules** charts (zero external CDNs).
   - Multi-facet search and filtering by **search query**, **date range**, **severity**, **detection rule**, **host**, and **allowlist-suppressed toggle**.
   - Slide-over **Alert Inspector** showing reasoning, matched fields, and full supporting events.
   - One-click **JSON** and **CSV** report export respecting active filters.

4. **Rule Tuning & Allowlist Blind-Spot Visibility**
   - Tune failed-login thresholds/windows, PowerShell minimum risk score and indicator counts, startup task/service toggles, and allowlists.
   - Clearly warns that allowlists can hide real attacker activity and maintains a live **Allowlist Impact Audit** list so suppressed alerts remain inspectable.

---

## Windows Setup Instructions

### Requirements
- **OS:** Windows 10 / Windows 11 (uses native `C:\Windows\System32\wevtutil.exe` for `.evtx` and local channel reads).
- **Python:** Python 3.10 or newer (uses only the Python standard library — **no `pip install` dependencies required**).

### Launch the Lab
1. Open PowerShell or Command Prompt in the project root directory.
2. Start the local server:
   ```powershell
   py app.py
   ```
   *(Or `python app.py`; pass `--no-browser` to avoid opening a browser tab automatically, or `--port 9000` to choose a custom port.)*
3. Open your browser to `http://127.0.0.1:8765`.

---

## Architecture

```text
endpoint detection and response lab/
├── app.py                        # Local CLI entrypoint (starts ThreadingHTTPServer on 127.0.0.1)
├── edr_lab/
│   ├── models.py                 # NormalizedEvent, Alert, TuningConfig, timestamp normalization
│   ├── parsers.py                # EVTX (wevtutil), XML, JSON/JSONL, CSV parsers & read-only local channel reader
│   ├── detection.py              # 3 explainable detection rules + multi-signal scoring + allowlist tracking
│   ├── filtering.py              # Search/facet filtering, timeline/chart aggregations, JSON/CSV report export
│   ├── samples.py                # Built-in Lab Sample & Benign False-Positive Test Pack
│   └── server.py                 # Thread-safe local HTTP API & static file server
├── sample_data/                  # Ready-to-import sample files (.json, .xml, .csv)
├── static/                       # Offline HTML5 / CSS3 / ES6+ dashboard & inline SVG charts
└── tests/                        # Automated unittest suite (parsers, rules, filtering, HTTP API)
```

---

## Sample Data Format

Events are normalized internally to the schema below (and exported JSON files follow this structure):

```json
{
  "timestamp": "2026-12-07T09:24:15Z",
  "event_id": 1,
  "channel": "Microsoft-Windows-Sysmon/Operational",
  "provider": "Microsoft-Windows-Sysmon",
  "host": "WS-FINANCE-04.corp.local",
  "level": "Warning",
  "message": "Sysmon Process Create: powershell.exe spawned by WINWORD.EXE",
  "data": {
    "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
    "CommandLine": "powershell.exe -NoP -W Hidden -ExecutionPolicy Bypass -EncodedCommand ...",
    "ParentImage": "C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE",
    "User": "CORP\\m.carter"
  }
}
```

The parser also accepts native Windows Event XML (`<Events>` or concatenated `<Event>` elements), PowerShell `Get-WinEvent | ConvertTo-Json` objects, Event Viewer CSV exports, and binary `.evtx` files.

---

## Detection Logic & Anti-False-Positive Design

| Rule | Event IDs | Logic Summary | Single-Keyword Protection |
| --- | --- | --- | --- |
| **Repeated Failed Logins** | `4625`, `4771` | Sliding time-window count grouped by `(host, user, source_ip)` | Isolated typos (e.g., 2–3 attempts) remain below default threshold (5 in 10 min) |
| **Unusual PowerShell Launches** | `1` (Sysmon), `4688` (Security) | Weighted score across parent process, `-EncodedCommand`, hidden window, bypass flags, download cradles, and temp/user-writable paths | Requires **both** `score >= 45` and `indicators >= 2` by default so a lone flag like `-NoProfile` or `Invoke-RestMethod` in a dev terminal does not alert |
| **New or Changed Startup Entry** | `11`, `12`, `13`, `14` (Sysmon), `4657`, `4698`, `4702`, `7045` | Matches autostart registry keys (`Run`, `RunOnce`, `Winlogon`, etc.), Startup folder writes, scheduled tasks, and new services | Highlights updater paths and lets analysts allowlist trusted updaters while keeping suppressed alerts visible in the audit log |

---

## Safe Testing Guide

1. **Test Built-In Scenarios (Zero Setup):**
   - Launch `py app.py`. The **Lab Sample** loads automatically with 6 active alerts and 1 default-allowlisted event (`MicrosoftEdgeUpdate.exe`).
   - Click any alert row to open the **Alert Inspector** and review matched fields, indicator weights, decoded Base64 preview, and raw events.
2. **Practice False-Positive Tuning Safely:**
   - Click **Benign Test Pack** (or switch to **Rule Tuning & False Positives** -> **Load Benign Test Events**).
   - Observe that 3 mistyped logins (`admin.taylor`) and a VS Code `Invoke-RestMethod` launch do **not** create noise by default, while `CompanyUpdater.exe` triggers a low-severity Startup Entry alert.
   - Add `C:\Program Files\CorpTools\CompanyUpdater.exe` to **Allowlisted Updater / Program Paths**, click **Apply & Re-evaluate**, and verify that it moves into the **Allowlist Impact Audit** section rather than disappearing silently.
3. **Test Importing Sample Exports:**
   - Open **Log Ingestion & Event Feed** and import `sample_data/sample_events.xml`, `sample_data/sample_events.csv`, or `sample_data/benign_test_events.json`.
   - Try importing a `.txt` file or malformed JSON to verify clear error handling.
4. **Export Benign Real Windows Logs (Optional, No Malware or Security Changes Needed):**
   - Export your local `Application` or `Windows PowerShell` log safely with `wevtutil`:
     ```powershell
     wevtutil epl Application .\local_application.evtx
     ```
   - Import `local_application.evtx` in the dashboard or use the **Read Local Channel** panel with `Application` selected.

---

## Limitations

- **Single-Host / Batch Analysis:** Evaluates exported log files or point-in-time local channel snapshots rather than acting as a continuous kernel-level or ETW real-time agent.
- **No Network or Threat-Intel Enrichment:** Does not contact external APIs, GeoIP services, or VirusTotal; all analysis stays offline.
- **Windows Dependency for `.evtx`:** Binary `.evtx` import relies on Windows `wevtutil.exe` (`XML`, `JSON`, and `CSV` imports work without `wevtutil`).
- **Privilege Boundaries:** Reading the local `Security` or `Microsoft-Windows-Sysmon/Operational` channels directly requires running the terminal as Administrator and having Sysmon installed; otherwise, export `.evtx`/`.xml` logs separately and import them.

---

## Running Automated Tests

Run the full `unittest` suite (parsing, all 3 detection rules, filtering, report export, and HTTP API integration):

```powershell
py -m unittest discover -s tests -v
```
