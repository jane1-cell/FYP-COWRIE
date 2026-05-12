# Sentinel Watcher / Cowrie Honeypot FYP Codebase Analysis

## 1. System Implementation Overview

This project is a multi-component cyber-security honeypot and SOC dashboard system. The system combines:

- The upstream Cowrie SSH/Telnet honeypot runtime in `src/cowrie/**`.
- A custom web honeypot in `apps/web_honeypot/app.py`.
- A custom SOC dashboard in `apps/soc_dashboard/app.py`.
- A Cowrie JSON log ingestion pipeline in `ingestion/insert_logs.py`.
- Rule-based and file-based detection services in `services/**` and `yara_scanner.py`.
- YARA rule files in `yara_rules/**`.
- SQL Server persistence through `services/sql_config.py`.

The current launcher is `/home/cowrie/start.sh`. It starts Cowrie, the web upload watcher, the Cowrie DB sync loop, the SOC dashboard, and the web honeypot. The older `/home/cowrie/run_sentinel.sh` is legacy because it references deleted files such as `unified_parser.py`.

Important note: this codebase does not contain audio, video, deepfake, or general scam-text ML modules. The detection logic is focused on web attacks, SSH honeypot behavior, uploaded-file malware indicators, threat intelligence, YARA signatures, and dashboard correlation. Any “text scam / audio spoof / video deepfake” logic requested in a generic template is not implemented here.

## 2. Codebase Structure Overview

| Purpose | Files / folders | Status |
|---|---|---|
| Main launcher | `/home/cowrie/start.sh` | Active launcher |
| Legacy launcher | `/home/cowrie/run_sentinel.sh` | Legacy / not suitable for current tree |
| Upstream Cowrie honeypot | `src/cowrie/**`, `src/twisted/plugins/cowrie_plugin.py`, `etc/cowrie.cfg`, `honeyfs/**`, `var/lib/cowrie/**` | Active through `cowrie start` |
| Web honeypot backend | `apps/web_honeypot/app.py` | Active Flask app on port 5003 |
| Web honeypot UI | `apps/web_honeypot/templates/*.html` | Active web portal pages |
| Web upload storage | `apps/web_honeypot/uploads/**` | Runtime uploaded/captured files |
| SOC dashboard backend | `apps/soc_dashboard/app.py` | Active Flask app on port 5002 |
| SOC dashboard UI | `apps/soc_dashboard/templates/*.html` | Active dashboard pages |
| Cowrie log ingestion | `ingestion/insert_logs.py`, `ingestion/.cowrie_import_state.json` | Active DB sync loop |
| SQL config | `services/sql_config.py` | Active shared database connector |
| Geo enrichment | `services/geo.py` | Active in web logging; external lookup fallback style |
| Threat intel | `services/threat_intel.py` | Active in dashboard manual lookup and optional ingestion |
| Web/SSH detection engine | `services/soc_detection_engine.py` | Available batch classifier; not directly launched by `start.sh` |
| Report classification helper | `services/siem_report_logic.py` | Active in SOC reports |
| OWASP mapping | `services/detection_taxonomy.py` | Active in web honeypot and SOC dashboard |
| File analysis service | `services/file_analysis.py` | Active from web upload and security orchestrator |
| YARA scanner | `yara_scanner.py`, `yara_rules/*.yar` | Active for upload scanning |
| Web upload watcher | `security_orchestrator.py` | Active from `start.sh` |
| SSH artifact analyzer | `services/artifact_analyzer.py` | Intended active, but current log shows import failure |
| Old network sniffer | `services/detector.py`, `services/db.py` | Appears unused by current launcher |
| Simulation helper | `scripts/global_attack_simulator.py` | Manual/testing helper |
| SQL schemas | `apps/soc_dashboard/file_analysis_schema.sql`, `apps/soc_dashboard/yara_scan_schema.sql`, `apps/soc_dashboard/report_schema.sql`, `docs/sql/*.sql` | Schema/reference files |
| Generated reports/logs | `reports/**`, `logs/**`, `SOC_Report_Latest.txt` | Runtime output |
| Deleted legacy files | `unified_parser.py`, `sentinel_watcher.py`, `summary_report.py`, `generate_soc_report.py`, `generate_csv_report.py`, `services/logger.py` | Deleted in current working tree |

### 2.1 Codebase Structure Flowchart Diagrams

The following diagrams expand every item in the codebase structure table into a file-level flow. Active components show their runtime path, optional/manual components show their trigger path, and deleted legacy files are marked as removed so they are not mistaken for current implementation files.

#### `/home/cowrie/start.sh` - Active launcher

```mermaid
flowchart TD
    A["User/admin runs /home/cowrie/start.sh"] --> B["Resolve SCRIPT_DIR and COWRIE_ROOT"]
    B --> C{"Cowrie root, virtualenv, and Python exist?"}
    C -- "No" --> X["Print error and exit"]
    C -- "Yes" --> D["Activate cowrie-env"]
    D --> E["Create logs directory"]
    E --> F{"cowrie command available?"}
    F -- "No" --> X
    F -- "Yes" --> G["Start Cowrie SSH/Telnet honeypot"]
    G --> H["Launch services/artifact_analyzer.py"]
    H --> I["Launch security_orchestrator.py"]
    I --> J["Start ingestion/insert_logs.py loop every 5 seconds"]
    J --> K{"Port 5002 free?"}
    K -- "Yes" --> L["Launch apps/soc_dashboard/app.py"]
    K -- "No" --> M["Skip SOC dashboard launch"]
    L --> N{"Port 5003 free?"}
    M --> N
    N -- "Yes" --> O["Launch apps/web_honeypot/app.py"]
    N -- "No" --> P["Keep remaining services alive"]
    O --> Q["Runtime system is active"]
    P --> Q
    Q --> R["Ctrl+C or TERM"]
    R --> S["cleanup(): stop web, dashboard, sync, orchestrator, analyzer, Cowrie"]
```

#### `/home/cowrie/run_sentinel.sh` - Legacy launcher

```mermaid
flowchart TD
    A["User runs run_sentinel.sh"] --> B["Kill process on port 5000"]
    B --> C["Activate Cowrie environment"]
    C --> D["Stop then start old Cowrie command path"]
    D --> E["Delete sentinel_data.db"]
    E --> F["Run python3 unified_parser.py"]
    F --> G{"Does unified_parser.py exist?"}
    G -- "No in current tree" --> H["Legacy flow breaks"]
    G -- "Yes in older tree" --> I["Populate old SQLite database"]
    I --> J["Start ~/sentinel_web/dashboard_app.py"]
    J --> K["Old dashboard on port 5000"]
```

#### Upstream Cowrie honeypot files

```mermaid
flowchart TD
    A["Attacker connects to SSH/Telnet service"] --> B["src/twisted/plugins/cowrie_plugin.py"]
    B --> C["src/cowrie/** runtime"]
    C --> D["etc/cowrie.cfg configuration"]
    C --> E["honeyfs/** fake filesystem"]
    C --> F["var/lib/cowrie/** session and download artifacts"]
    C --> G["var/log/cowrie/cowrie.json JSON events"]
    G --> H["ingestion/insert_logs.py reads appended events"]
    F --> I["services/artifact_analyzer.py watches downloaded files"]
    H --> J["dbo.CowrieLogs"]
    I --> K["YARA and file analysis evidence"]
```

#### `apps/web_honeypot/app.py` - Web honeypot backend

```mermaid
flowchart TD
    A["HTTP request on port 5003"] --> B["Flask route handler"]
    B --> C["Collect IP, session, method, path, query, payload"]
    C --> D["log_event()"]
    D --> E["classify_request()"]
    E --> F["Scanner, SQLi, XSS, traversal, command injection checks"]
    E --> G["Request burst and authentication abuse counters"]
    E --> H["Upload filename and extension checks"]
    F --> I["Attack type, category, stage, score, level"]
    G --> I
    H --> I
    I --> J["build_attack_enrichment()"]
    J --> K["map_owasp_top10() and geo.enrich_ip()"]
    K --> L["Insert dbo.WebHoneypotLogs"]
    B --> M{"Was a file uploaded?"}
    M -- "No" --> N["Render decoy template or JSON response"]
    M -- "Yes" --> O["Save file to uploads folder"]
    O --> P["yara_scanner.scan_file()"]
    P --> Q["services.file_analysis.build_file_analysis()"]
    Q --> R["persist_file_analysis()"]
    R --> S["update_web_log_with_scan()"]
    S --> T["persist_scan_result()"]
    T --> N
```

#### `apps/web_honeypot/templates/*.html` - Web honeypot UI

```mermaid
flowchart TD
    A["Browser requests fake business page"] --> B["apps/web_honeypot/app.py route"]
    B --> C{"Selected template"}
    C --> D["index.html home portal"]
    C --> E["login.html authentication bait"]
    C --> F["search.html decoy data search"]
    C --> G["upload.html upload bait"]
    C --> H["dashboard.html fake admin console"]
    C --> I["customer_detail.html decoy customer record"]
    D --> J["User interaction creates new request"]
    E --> J
    F --> J
    G --> J
    H --> J
    I --> J
    J --> K["Request returns to app.py detection/logging"]
```

#### `apps/web_honeypot/uploads/**` - Web upload storage

```mermaid
flowchart TD
    A["File submitted through /upload"] --> B["Save under apps/web_honeypot/uploads"]
    B --> C["Immediate scan in web route"]
    B --> D["security_orchestrator.py watchdog sees new file"]
    C --> E["YARA scan"]
    D --> E
    E --> F["File analysis: hash, MIME, extension, filename, VT cache"]
    F --> G["dbo.YaraScanResults"]
    F --> H["dbo.FileAnalysisResults"]
    F --> I["dbo.WebHoneypotLogs notes and risk fields"]
    G --> J["SOC Malware page and reports"]
    H --> J
    I --> J
```

#### `apps/soc_dashboard/app.py` - SOC dashboard backend

```mermaid
flowchart TD
    A["Analyst opens dashboard on port 5002"] --> B["Optional Basic Auth check"]
    B --> C{"Requested route or API"}
    C --> D["Overview and analytics builders"]
    C --> E["Live monitor builders"]
    C --> F["Attack path and storyline builders"]
    C --> G["Threat intel, geo, auth, malware, sessions builders"]
    C --> H["Report generation handlers"]
    D --> I["fetch_all_logs(), fetch_web_logs(), fetch_cowrie_logs()"]
    E --> I
    F --> I
    G --> I
    H --> I
    I --> J["SQL Server tables: CowrieLogs, WebHoneypotLogs, YaraScanResults, FileAnalysisResults"]
    J --> K["Normalize, classify, correlate, aggregate"]
    K --> L{"Response type"}
    L --> M["Render Jinja dashboard template"]
    L --> N["Return JSON polling/API payload"]
    L --> O["Write DOCX/PDF/TXT report"]
```

#### `apps/soc_dashboard/templates/*.html` - Analyst UI

```mermaid
flowchart TD
    A["SOC dashboard route"] --> B["Build page-specific context"]
    B --> C{"Template rendered"}
    C --> D["overview.html KPIs and charts"]
    C --> E["live_monitor.html live event table"]
    C --> F["analytics.html trend analysis"]
    C --> G["attack_path.html kill-chain view"]
    C --> H["threat_intel.html reputation lookup"]
    C --> I["norse_map.html or geo.html map view"]
    C --> J["auth.html, malware.html, sessions.html, reports.html"]
    D --> K["Analyst reviews event evidence"]
    E --> L["Client polls JSON APIs"]
    F --> K
    G --> K
    H --> M["Manual lookup calls /api/threat-intel/check"]
    I --> N["Map calls coordinate APIs"]
    J --> K
    L --> K
    M --> K
    N --> K
```

#### `ingestion/insert_logs.py` - Cowrie log ingestion

```mermaid
flowchart TD
    A["start.sh DB sync loop"] --> B["Run ingestion/insert_logs.py"]
    B --> C["load_state()"]
    C --> D["Open var/log/cowrie/cowrie.json at saved offset"]
    D --> E["Read only new JSON lines"]
    E --> F{"Allowed Cowrie eventid?"}
    F -- "No" --> G["Skip line"]
    F -- "Yes" --> H["Parse timestamp, src IP, session, username, command"]
    H --> I["classify_attack(eventid, command)"]
    I --> J["calculate_risk_score(command)"]
    J --> K["get_geo() and get_threat_intel() fallback or external"]
    K --> L["Prepare normalized Cowrie row"]
    L --> M["Insert dbo.CowrieLogs"]
    M --> N["save_state() with new offset"]
    G --> N
    N --> O["Exit; start.sh runs again after 5 seconds"]
```

#### `services/sql_config.py` - SQL connection helper

```mermaid
flowchart TD
    A["Any DB-backed module requests connection"] --> B["connect_sentinellogs() or connect_decoydb()"]
    B --> C["connect_to_database(database_name)"]
    C --> D["build_sqlserver_conn_str(database_name)"]
    D --> E["Read SQL Server host, user, password, driver env values"]
    E --> F["pyodbc.connect(connection string)"]
    F --> G{"Requested database"}
    G --> H["SentinelLogs: security events and analysis"]
    G --> I["Decoy DB: fake business data"]
    H --> J["Caller executes queries"]
    I --> J
```

#### `services/geo.py` - IP geolocation helper

```mermaid
flowchart TD
    A["Caller passes source IP"] --> B["enrich_ip(ip)"]
    B --> C{"Private, loopback, or invalid?"}
    C -- "Yes" --> D["Return lab/internal location profile"]
    C -- "No" --> E["Query ipinfo.io"]
    E --> F{"Lookup succeeds?"}
    F -- "Yes" --> G["Return country, region, city, latitude, longitude"]
    F -- "No" --> H["Return unknown/external fallback"]
    D --> I["Stored with web log or displayed in dashboard"]
    G --> I
    H --> I
```

#### `services/threat_intel.py` - AbuseIPDB enrichment

```mermaid
flowchart TD
    A["SOC dashboard or ingestion requests IP reputation"] --> B["lookup_abuseipdb(ip)"]
    B --> C{"IP valid and public?"}
    C -- "No" --> D["Return private/invalid status without external call"]
    C -- "Yes" --> E{"ABUSEIPDB_API_KEY configured?"}
    E -- "No" --> F["Return not configured/mock-safe result"]
    E -- "Yes" --> G["Call AbuseIPDB check endpoint"]
    G --> H{"HTTP success?"}
    H -- "Yes" --> I["Return confidence score, reports, ISP, country"]
    H -- "No" --> J["Return lookup error/fallback status"]
    D --> K["Dashboard Threat Intel result"]
    F --> K
    I --> K
    J --> K
```

#### `services/detection_taxonomy.py` - OWASP mapping

```mermaid
flowchart TD
    A["Attack type, eventid, payload, path, auth result"] --> B["map_owasp_top10()"]
    B --> C{"Detection family"}
    C --> D["SQLi, XSS, command injection"]
    C --> E["Path traversal or unauthorized access"]
    C --> F["Login abuse"]
    C --> G["Scanner or misconfiguration probe"]
    C --> H["Other/unknown"]
    D --> I["A03:2021 Injection"]
    E --> J["A01:2021 Broken Access Control"]
    F --> K["A07:2021 Identification and Authentication Failures"]
    G --> L["A05:2021 Security Misconfiguration"]
    H --> M["General/Unmapped OWASP label"]
    I --> N["Web logs, dashboard labels, reports"]
    J --> N
    K --> N
    L --> N
    M --> N
```

#### `services/siem_report_logic.py` - Report classifier

```mermaid
flowchart TD
    A["SOC report generation passes Cowrie event"] --> B["classify_cowrie_event()"]
    B --> C["Inspect eventid, command, risk level, login success"]
    C --> D{"Dominant evidence"}
    D --> E["Destructive or impact command"]
    D --> F["C2 or payload retrieval"]
    D --> G["Credential access indicators"]
    D --> H["Persistence/lateral movement/execution"]
    D --> I["Recon or login abuse"]
    E --> J["ClassifiedEvent with phase, severity, score, explanation"]
    F --> J
    G --> J
    H --> J
    I --> J
    J --> K["Executive report narrative and tables"]
```

#### `services/file_analysis.py` - Hybrid file risk engine

```mermaid
flowchart TD
    A["File path and optional YARA result"] --> B["build_file_analysis()"]
    B --> C["compute_sha256()"]
    B --> D["detect_mime_type()"]
    B --> E["suspicious_extension() and suspicious_filename()"]
    B --> F["summarize_yara()"]
    C --> G["Check cached VirusTotal result"]
    D --> H["has_mime_mismatch()"]
    E --> I["Collect static file indicators"]
    F --> I
    G --> J{"VT query allowed and needed?"}
    J -- "Yes" --> K["query_virustotal_hash()"]
    J -- "No" --> L["Use cached/default VT result"]
    K --> M["apply_vt_result()"]
    L --> M
    H --> N["calculate_risk()"]
    I --> N
    M --> N
    N --> O["persist_file_analysis()"]
    O --> P["update_web_log_file_analysis() when related LogID exists"]
    O --> Q["schedule_vt_lookup_update() for background refresh"]
```

#### `yara_scanner.py` - Signature scanner

```mermaid
flowchart TD
    A["File submitted for signature scan"] --> B["compute_sha256(file_path)"]
    B --> C["load_yara_rules()"]
    C --> D["_current_rules_signature() checks rule cache freshness"]
    D --> E{"Rules available and compile?"}
    E -- "No" --> F["Return scan error/no rules status"]
    E -- "Yes" --> G["Run compiled YARA rules against file"]
    G --> H{"Matches found?"}
    H -- "No" --> I["Return CLEAN result with hash"]
    H -- "Yes" --> J["_infer_severity() per match"]
    J --> K["Return MATCH result, matched rules, overall severity"]
    I --> L["persist_scan_result()"]
    K --> L
    L --> M["ensure_yara_scan_table()"]
    M --> N["Insert dbo.YaraScanResults"]
```

#### `yara_rules/*.yar` - Malware signature rules

```mermaid
flowchart TD
    A["yara_rules/*.yar files"] --> B["php_webshells.yar"]
    A --> C["powershell_payloads.yar"]
    A --> D["reverse_shells.yar"]
    A --> E["shell_payloads.yar"]
    A --> F["suspicious_command_exec.yar"]
    B --> G["Compiled by yara_scanner.load_yara_rules()"]
    C --> G
    D --> G
    E --> G
    F --> G
    G --> H["scan_file() applies signatures to uploaded/downloaded artifacts"]
    H --> I["Matched rule names and severity"]
    I --> J["YaraScanResults, FileAnalysisResults, Malware dashboard"]
```

#### `security_orchestrator.py` - Web upload watcher

```mermaid
flowchart TD
    A["start.sh launches security_orchestrator.py"] --> B["Scan existing files in uploads folder"]
    B --> C["Compute SHA256"]
    C --> D{"scan_already_recorded(hash, WEB)?"}
    D -- "Yes" --> E["Skip duplicate scan write"]
    D -- "No" --> F["scan_file() with YARA"]
    F --> G["update_db_with_analysis() appends WebHoneypotLogs notes"]
    G --> H["build_file_analysis()"]
    H --> I["persist_file_analysis()"]
    I --> J["schedule_vt_lookup_update()"]
    J --> K["persist_scan_result()"]
    K --> L["Start watchdog Observer"]
    L --> M["UploadHandler.on_created()"]
    M --> C
```

#### `services/artifact_analyzer.py` - SSH artifact analyzer

```mermaid
flowchart TD
    A["start.sh launches services/artifact_analyzer.py"] --> B{"Import path healthy?"}
    B -- "No in current logs" --> C["ModuleNotFoundError for services import; analyzer stops"]
    B -- "Yes after path fix" --> D["Watch var/lib/cowrie/downloads"]
    D --> E["MultiLayerAnalyzer.on_closed() sees completed artifact"]
    E --> F["_analyse_and_persist()"]
    F --> G["Quarantine/copy artifact"]
    F --> H["YARA scan"]
    F --> I["Entropy calculation"]
    F --> J["AIAnomalyDetector TF-IDF + IsolationForest score"]
    H --> K["Combine signature, entropy, anomaly, regex evidence"]
    I --> K
    J --> K
    K --> L["Persist artifact/file analysis evidence for SOC malware reporting"]
```

#### `services/soc_detection_engine.py` - Manual batch classifier

```mermaid
flowchart TD
    A["Admin manually runs soc_detection_engine.py"] --> B["Connect to SentinelLogs"]
    B --> C["ensure_stage_columns()"]
    C --> D["fetch_web_rows()"]
    C --> E["fetch_cowrie_rows()"]
    D --> F["classify_web_rows()"]
    F --> G["detect_web_attack_type(), auth counters, risk scoring"]
    E --> H["classify_cowrie_rows()"]
    H --> I["infer_ssh_attack_type(), prior failed auth count, risk scoring"]
    G --> J["apply_web_updates()"]
    I --> K["apply_cowrie_updates()"]
    J --> L["Commit normalized web classifications"]
    K --> M["Commit normalized Cowrie classifications"]
    L --> N["Dashboard reads cleaner historical data"]
    M --> N
```

#### `services/detector.py` and `services/db.py` - Old network sniffer path

```mermaid
flowchart TD
    A["Manual/legacy execution"] --> B["services/detector.py"]
    B --> C["network_sniffer() uses Scapy"]
    C --> D["Detect TCP SYN packet patterns"]
    D --> E["Build simplified scan row"]
    E --> F["services/db.py save_to_database(row)"]
    F --> G["connect_sentinellogs()"]
    G --> H["Insert simplified row into dbo.CowrieLogs"]
    H --> I["Not launched by current start.sh"]
```

#### `scripts/global_attack_simulator.py` - Manual test helper

```mermaid
flowchart TD
    A["Tester runs global_attack_simulator.py"] --> B["parse_args()"]
    B --> C["load_recent_metadata(cowrie.json)"]
    C --> D["Generate random public IP and session ID"]
    D --> E["build_connect_event()"]
    E --> F["build_command_event()"]
    F --> G["append_events() to Cowrie JSON log"]
    G --> H["ingestion/insert_logs.py imports simulated events"]
    H --> I["SOC dashboard displays test attack activity"]
```

#### SQL schema/reference files

```mermaid
flowchart TD
    A["SQL schema/reference files"] --> B["apps/soc_dashboard/file_analysis_schema.sql"]
    A --> C["apps/soc_dashboard/yara_scan_schema.sql"]
    A --> D["apps/soc_dashboard/report_schema.sql"]
    A --> E["docs/sql/*.sql Cowrie reference schemas and migrations"]
    B --> F["Create/describe FileAnalysisResults"]
    C --> G["Create/describe YaraScanResults"]
    D --> H["Create/describe report metadata/scheduling tables"]
    E --> I["Reference upstream Cowrie SQL layouts"]
    F --> J["Used by setup, troubleshooting, and documentation"]
    G --> J
    H --> J
    I --> J
```

#### `reports/**`, `logs/**`, `SOC_Report_Latest.txt` - Runtime outputs

```mermaid
flowchart TD
    A["Runtime components produce output"] --> B["start.sh service logs under logs/**"]
    A --> C["SOC report generation under reports/**"]
    A --> D["SOC_Report_Latest.txt latest report artifact"]
    B --> E["Troubleshooting startup, dashboard, sync, analyzer, orchestrator"]
    C --> F["Downloadable executive/security reports"]
    D --> F
    E --> G["Developer/admin reviews system health"]
    F --> H["Analyst includes evidence in FYP/reporting"]
```

#### Deleted legacy files

```mermaid
flowchart TD
    A["Deleted legacy files listed in analysis"] --> B["unified_parser.py"]
    A --> C["sentinel_watcher.py"]
    A --> D["summary_report.py"]
    A --> E["generate_soc_report.py"]
    A --> F["generate_csv_report.py"]
    A --> G["services/logger.py"]
    B --> H["Referenced by older run_sentinel.sh flow"]
    C --> H
    D --> I["Replaced by current SOC report/dashboard logic"]
    E --> I
    F --> I
    G --> J["Replaced by current logging/database helpers"]
    H --> K["Not part of active current runtime"]
    I --> K
    J --> K
```

## 3. Main Data Flow

1. User or attacker interacts with the web honeypot on port 5003.
2. `apps/web_honeypot/app.py` classifies the request using regex, authentication counters, upload checks, and scanner patterns.
3. `log_event()` writes the classified event into `dbo.WebHoneypotLogs`.
4. Uploaded files are saved into `apps/web_honeypot/uploads`.
5. Upload route and/or `security_orchestrator.py` scan files with `yara_scanner.scan_file()` and `services.file_analysis.build_file_analysis()`.
6. Cowrie SSH/Telnet activity is written by Cowrie into `var/log/cowrie/cowrie.json`.
7. `ingestion/insert_logs.py` reads only new JSON log lines and writes classified rows into `dbo.CowrieLogs`.
8. `apps/soc_dashboard/app.py` reads `CowrieLogs`, `WebHoneypotLogs`, `YaraScanResults`, and `FileAnalysisResults`.
9. The SOC dashboard renders Overview, Live Monitor, Analytics, Geo, Auth Abuse, Malware, Sessions, Attack Path, Threat Intel, and Reports.

## 4. File-by-File Explanation

### `/home/cowrie/start.sh`

Main system launcher. It activates the Python virtual environment and starts:

- Cowrie honeypot using `cowrie start`.
- `services/artifact_analyzer.py` for SSH downloaded artifact analysis.
- `security_orchestrator.py` for web upload folder monitoring.
- A loop running `ingestion/insert_logs.py` every 5 seconds.
- SOC dashboard: `apps/soc_dashboard/app.py`.
- Web honeypot: `apps/web_honeypot/app.py`.

Contribution: this file connects all independent runtime services into one system.

### `apps/web_honeypot/app.py`

Main web honeypot backend. It acts as both a fake business portal and the first layer of web attack detection.

Key functions:

| Function | Input | Logic | Output / contribution |
|---|---|---|---|
| `get_db_connection()` | None | Uses `connect_sentinellogs()` | SQL Server connection for logging |
| `get_decoy_db_connection()` | None | Uses `connect_decoydb()` | Reads fake business data |
| `get_client_ip()` | Flask request | Uses `X-Forwarded-For` or `remote_addr` | Source IP |
| `get_session_id()` | Flask session | Creates UUID session ID | Correlates web events |
| `detect_sqli(value)` | Payload text | Regex for SQL terms, quotes, comments, union/select, sleep | Boolean SQL injection signal |
| `detect_xss(value)` | Payload text | Regex for `<script>`, `alert()`, event handlers | Boolean XSS signal |
| `detect_traversal(value)` | Path/payload | Regex for `../`, encoded traversal, `/etc/passwd`, `php://filter` | Boolean traversal signal |
| `detect_command_injection(value)` | Payload text | Regex for shell metacharacters plus commands | Boolean command injection signal |
| `detect_scanner(path, user_agent)` | URL path and user-agent | Known scanner paths and tools such as sqlmap, nikto, nmap | Boolean scanner signal |
| `track_request_burst(src_ip, path)` | IP and path | Counts requests within 20 seconds | Abnormal Traffic or DDoS classification |
| `track_auth_failure(...)` | IP, username, path, response | Counts failures in 60/120/300 second windows | Brute force or credential stuffing evidence |
| `classify_request(...)` | Request fields | Combines burst, scanner, injection, auth, upload filename logic | `(attack_type, category, score, level, notes, OWASP, enrichment)` |
| `build_attack_enrichment(...)` | Attack type/path/payload | Maps to CWE, OWASP, MITRE, known CVE | Enrichment object stored in RawJSON/Notes |
| `log_event(...)` | Normalized request data | Calls `classify_request()`, `enrich_ip()`, `map_owasp_top10()`, inserts row | New `WebHoneypotLogs.LogID` |
| `scan_file()` usage | Uploaded file path | Calls YARA scanner | Malware signature result |
| `build_file_analysis()` usage | Uploaded file and scan result | MIME, hash, extension, filename, YARA, VT cache | File risk result |
| `update_web_log_with_scan()` | Log ID and scan result | Updates web log with file analysis fields | Stronger upload event evidence |

Dependencies:

- `services.geo.enrich_ip`
- `services.detection_taxonomy.map_owasp_top10`
- `services.file_analysis`
- `services.sql_config`
- `yara_scanner`
- Flask/Jinja templates in `apps/web_honeypot/templates`

### `apps/soc_dashboard/app.py`

Main analyst dashboard backend. It does not capture attacks directly. Instead, it reads the SQL Server event tables and builds dashboard views, API responses, reports, correlation stories, and charts.

Important function groups:

| Group | Key functions | Purpose |
|---|---|---|
| Authentication | `env_flag`, `build_unauthorized_response`, `is_authorized_dashboard_request`, `enforce_dashboard_auth` | Optional Basic Auth protection |
| Common mapping | `normalize_ip`, `infer_attack_type`, `infer_owasp_top10`, `map_mitre_attack` | Normalizes raw DB rows into report-ready labels |
| Threat intel | `get_cached_threat_intel`, `set_cached_threat_intel`, `build_manual_threat_intel_result` | Manual AbuseIPDB lookup with cache/mock fallback |
| Fetching logs | `fetch_cowrie_logs`, `fetch_web_logs`, `fetch_all_logs` | Reads SSH and web logs from SQL Server |
| Overview data | `build_dashboard_data`, `build_overview_data` | Produces KPIs, charts, top attackers, timeline |
| Attack storyline | `build_attacker_storyline_engine`, `build_behavioral_profiling_data` | Groups events by attacker IP/session |
| Attack path | `classify_attack_path_phase`, `build_attack_path_view_data`, `build_attack_path_insights` | Converts events into kill-chain style path view |
| Live monitor | `fetch_paginated_live_logs`, `build_live_monitor_snapshot`, `build_live_monitor_event` | Polling API for live analyst table |
| Analytics pages | `build_analytics_data`, `build_threat_intel_data`, `build_geo_view_data`, `build_auth_data`, `build_malware_data`, `build_sessions_data` | Page-specific datasets |
| Reports | `generate_executive_report`, `write_docx_report`, `write_pdf_report`, `list_generated_reports`, `schedule_report` | Generates downloadable report files |

Dependencies:

- `services.threat_intel.lookup_abuseipdb`
- `services.detection_taxonomy.map_owasp_top10`
- `services.siem_report_logic.classify_cowrie_event`
- `services.sql_config.SENTINELLOGS_CONN_STR`
- SQL tables: `CowrieLogs`, `WebHoneypotLogs`, `YaraScanResults`, `FileAnalysisResults`
- Templates in `apps/soc_dashboard/templates`

Contribution: this is the main reporting and visualization controller.

### `ingestion/insert_logs.py`

Reads Cowrie JSON logs and imports only new events into SQL Server.

Key functions:

| Function | Purpose |
|---|---|
| `build_geo_fallback(ip)` | Creates deterministic offline geo profile for public IPs and internal label for private IPs |
| `build_threat_intel_fallback(ip)` | Returns safe default TI when external lookup disabled |
| `get_geo(ip)` | Uses fallback unless `COWRIE_USE_EXTERNAL_ENRICHMENT=1` |
| `get_threat_intel(ip)` | Uses fallback unless external enrichment is enabled |
| `calculate_risk_score(cmd)` | Scores SSH command strings: payload execution 95, credential access 80, recon 50, otherwise 10 |
| `classify_attack(eventid, cmd)` | Maps Cowrie event IDs and commands to attack type/category |
| `load_state()` / `save_state()` | Tracks file inode, device, and offset to avoid duplicate ingestion |
| `load_new_events()` | Reads new lines from `var/log/cowrie/cowrie.json`, filters allowed event IDs, enriches rows |
| `main()` | Inserts prepared rows into `dbo.CowrieLogs` |

Contribution: bridges upstream Cowrie logs into the custom SOC database.

### `services/soc_detection_engine.py`

Batch classification engine for both `WebHoneypotLogs` and `CowrieLogs`. It is not launched by `start.sh`, but can be run manually.

Key logic:

- Web regex detection: `detect_sqli`, `detect_command_injection`, XSS regexes, traversal regexes.
- Web classification: `detect_web_attack_type()` returns attack type and base score.
- Authentication classification: `classify_web_rows()` tracks failed logins and distinct usernames to identify brute force and credential stuffing.
- SSH classification: `infer_ssh_attack_type()` maps Cowrie event IDs and commands to Unauthorized Login, Brute Force, Payload Execution, Credential Access, Reconnaissance, or Other.
- Persistence: `apply_web_updates()` and `apply_cowrie_updates()` update attack type, stage, risk score, and risk level.

Contribution: a maintenance/backfill classifier for stored events.

### `services/file_analysis.py`

Hybrid file-analysis service used by the web upload route and upload watchers.

Key functions:

| Function | Purpose |
|---|---|
| `compute_sha256(file_path)` | Produces file identity hash |
| `detect_mime_type(file_path)` | Uses `python-magic` if available, then manual signature checks |
| `expected_mime_types(filename)` | Returns expected MIME types by extension |
| `has_mime_mismatch(filename, actual_mime)` | Flags suspicious content-extension mismatch |
| `suspicious_extension(filename)` | Flags `.php`, `.exe`, `.sh`, `.py`, etc. |
| `suspicious_filename(filename)` | Flags names such as shell, cmd, payload, webshell |
| `summarize_yara(scan_result)` | Extracts YARA rule/severity summary |
| `query_virustotal_hash(sha256_hash)` | Optional VirusTotal hash lookup |
| `calculate_risk(analysis)` | Converts file signals to risk score and level |
| `ensure_file_analysis_schema(conn)` | Creates/extends SQL tables and columns |
| `build_file_analysis(...)` | Main analysis function combining hash, MIME, extension, filename, YARA, VT cache |
| `persist_file_analysis(analysis)` | Writes or updates `dbo.FileAnalysisResults` |
| `update_web_log_file_analysis(log_id, analysis)` | Pushes file-analysis evidence back into `WebHoneypotLogs` |
| `schedule_vt_lookup_update(analysis)` | Starts background VT lookup if required |

Risk logic:

- YARA + VirusTotal malicious: `100 / VERY_CRITICAL`
- VirusTotal malicious/detected: `98 / CRITICAL`
- YARA match: `96 / CRITICAL`
- MIME mismatch: `88 / HIGH`
- Suspicious extension/name: `82 / HIGH`
- Otherwise: `25 / LOW`

Contribution: gives uploaded or downloaded artifacts a structured malware risk profile.

### `yara_scanner.py` and `yara_rules/*.yar`

YARA signature engine.

Key functions:

| Function | Purpose |
|---|---|
| `compute_sha256(file_path)` | Hashes file |
| `_current_rules_signature()` | Tracks rule file modification state |
| `_infer_severity(match)` | Uses YARA metadata/tags/rule name to infer severity |
| `load_yara_rules()` | Compiles all `.yar`/`.yara` files in `yara_rules` |
| `scan_file(file_path)` | Returns status, hash, match list, severity |
| `ensure_yara_scan_table(conn)` | Creates `dbo.YaraScanResults` |
| `persist_scan_result(...)` | Stores each match or clean scan row |

Rule files:

- `php_webshells.yar`
- `powershell_payloads.yar`
- `reverse_shells.yar`
- `shell_payloads.yar`
- `suspicious_command_exec.yar`

Contribution: detects known malicious uploaded/downloaded artifacts.

### `security_orchestrator.py`

Web upload directory watcher.

Key functions:

- `scan_already_recorded(file_hash, source_type)` avoids duplicate scan records.
- `update_db_with_analysis(file_hash, vt_malicious, vt_positives, scan_result)` appends scan summary to matching web log notes.
- `UploadHandler.on_created(event)` scans new files in `apps/web_honeypot/uploads`.
- Main block scans existing upload files on startup, then monitors the folder using watchdog.

Dependencies:

- `services.file_analysis`
- `yara_scanner`
- `services.sql_config`

Contribution: background safety net for uploaded web files.

### `services/artifact_analyzer.py`

Intended SSH artifact analyzer for files captured by Cowrie downloads.

Key functions/classes:

- `AIAnomalyDetector`: trains a local TF-IDF character n-gram + IsolationForest model on normal command-like strings.
- `MultiLayerAnalyzer.calculate_entropy()`: identifies packed/obfuscated binary-like content.
- `MultiLayerAnalyzer.on_closed()`: watches newly completed files in `var/lib/cowrie/downloads`.
- `_analyse_and_persist()`: quarantines file, scans YARA, checks entropy/anomaly, classifies XSS/SQLi/anomaly/file upload, writes to DB.

Current status: `logs/analyzer.log` shows `ModuleNotFoundError: No module named 'services'` when launched from `services/`. Therefore it is intended but currently not healthy unless the import path is fixed.

### `services/siem_report_logic.py`

Used by report generation. It maps Cowrie event IDs and command strings to higher-level SIEM categories.

- `ClassifiedEvent`: dataclass containing `attack_type`, `attack_phase`, `severity`, `risk_score`, and explanation.
- `severity_from_score(score)`: Low/Medium/High/Critical label.
- `classify_cowrie_event(...)`: command keyword rules for destructive commands, C2, credential access, persistence, lateral movement, execution, recon, login success/failure.

Contribution: makes generated reports more explainable.

### `services/detection_taxonomy.py`

Maps attack types and request features to OWASP Top 10 labels.

- `map_owasp_top10(...)`: returns `{id, name, label}`.
- SQL/XSS/command injection map to `A03:2021 - Injection`.
- Path traversal maps to `A01:2021 - Broken Access Control`.
- Login abuse maps to `A07:2021 - Identification and Authentication Failures`.
- Scanner/misconfiguration indicators map to `A05:2021 - Security Misconfiguration`.

Contribution: gives academic/security taxonomy labels for dashboards and reports.

### `services/threat_intel.py`

Manual/external AbuseIPDB enrichment helper.

- `lookup_abuseipdb(ip)`: validates IP, handles private IPs, queries AbuseIPDB if `ABUSEIPDB_API_KEY` exists, returns confidence score, reports, ISP, country, and status.

Contribution: supports the Threat Intel dashboard and optional enrichment.

### `services/sql_config.py`

Central SQL Server connection configuration.

- `build_sqlserver_conn_str(database_name)`
- `connect_to_database(database_name)`
- `connect_sentinellogs()`
- `connect_decoydb()`

Contribution: prevents hard-coded database strings from being repeated across modules.

### `services/geo.py`

IP geolocation helper.

- `enrich_ip(ip)`: handles private/loopback IPs as lab/internal; otherwise attempts `ipinfo.io` lookup.

Contribution: adds country/region/city/lat/lon fields to web logs.

### `services/detector.py` and `services/db.py`

Older network sniffer path.

- `detector.network_sniffer()` uses Scapy to detect TCP SYN packets as possible port scans.
- `db.save_to_database(row)` writes a simplified row to `dbo.CowrieLogs`.

Current status: not launched by `start.sh`; likely old or experimental.

## 5. Backend Route Logic

### Web Honeypot Routes (`apps/web_honeypot/app.py`)

| Route | Methods | Handler | Trigger/UI | Data submitted | Detection/service logic | Output |
|---|---|---|---|---|---|---|
| `/` | GET | `index` | Home page | None | None | `index.html` |
| `/robots.txt` | GET | `robots` | Scanner/crawler | None | Baits scanners toward hidden paths | Text robots file |
| `/login` | GET/POST | `login` | `login.html` form | username/password | `log_event`, auth success/failure, brute force counters | Login page or redirect |
| `/admin/login` | GET/POST | `admin_login` | Alternate login path | username/password | Calls `login()` | Login behavior |
| `/api/admin-console` | GET | `admin_console_api` | Dashboard AJAX | Session cookie | Requires login; reads `CowrieLogs` | JSON attacks |
| `/admin-console` | GET | `admin_console` | Admin dashboard | Session cookie | Requires login | `dashboard.html` |
| `/search` | GET/POST | `search` | Search page | query | SQLi/traversal detection; decoy DB query | `search.html` |
| `/enterprise/users/search` | GET/POST | `enterprise_user_search` | Decoy user search | query | SQLi detection; fake SQL error | Inline HTML |
| `/vuln/search` | GET/POST | `vulnerable_search_simulator` | API/manual testing | query | SQLi detection | JSON result/error |
| `/vuln/ping` | GET/POST | `vulnerable_ping_simulator` | API/manual testing | host | Command injection detection | JSON output |
| `/ops/system-health` | GET/POST | `system_health_check` | Diagnostic page | host | Command injection detection | Inline HTML |
| `/vuln/download` | GET | `vulnerable_download_simulator` | Download simulator | file | Traversal detection | Text file/error |
| `/documents/viewer` | GET | `document_viewer` | Viewer page | file | Traversal detection | Inline HTML |
| `/feedback/portal` | GET/POST | `feedback_portal` | Feedback page | name/comment | Payload logging; XSS/SQLi through `log_event` | Inline HTML |
| `/admin_backup/` | GET | `admin_backup` | Scanner bait | None | Logs forbidden access | 403 text |
| `/api/debug/build-info` | GET | `debug_build_info` | Scanner bait | query string | Logs restricted debug hit | 403 JSON |
| `/customer/<customer_id>` | GET | `customer_detail` | Customer link | customer ID | Logs access, reads decoy DB | `customer_detail.html` |
| `/reports/finance` | GET | `finance_report` | Decoy report endpoint | None | Logs access, reads decoy DB | JSON preview |
| `/api/staff` | GET | `staff_directory` | Decoy API | None | Logs access, reads decoy DB | JSON staff |
| `/.env` | GET | `decoy_env` | Scanner bait | None | Logs access | Fake env text |
| `/config.php.bak` | GET | `decoy_config_backup` | Scanner bait | None | Logs access | Fake PHP config |
| `/backup.zip` | GET | `decoy_backup_manifest` | Scanner bait | None | Logs access | JSON fake archive |
| `/upload` | GET/POST | `upload` | `upload.html` form | file | `log_event`, `scan_file`, `build_file_analysis`, `persist_scan_result` | Upload page/flash |
| `/admin` | GET | `admin` | Admin URL | Session | Logs access and requires session | dashboard or login |
| `/logout` | GET | `logout` | Logout link | None | Clears session | Redirect login |
| 404 handler | any | `page_not_found` | Unknown paths | path/query | Logs scanner/unknown path | 404 text |

### SOC Dashboard Routes (`apps/soc_dashboard/app.py`)

| Route | Methods | Handler | UI/page | Backend functions | Output |
|---|---|---|---|---|---|
| `/` | GET | `index` | Landing redirect | redirects to `overview` | Redirect |
| `/overview` | GET | `overview` | Overview | `build_overview_data` | `overview.html` |
| `/live-monitor` | GET | `live_monitor` | Live Monitor | `build_live_monitor_data` | `live_monitor.html` |
| `/api/live-monitor/events` | GET | `api_live_monitor_events` | Vue polling | `build_live_monitor_snapshot` | JSON events |
| `/analytics` | GET | `analytics` | Analytics | `build_analytics_data` | `analytics.html` |
| `/attack-path` | GET | `attack_path` | Attack Path | `build_attack_path_view_data` | `attack_path.html` |
| `/api/attack-path/investigation` | GET | `api_attack_path_investigation` | Attack Path AJAX | `build_attack_path_view_data` | JSON story |
| `/attackers` | GET | `attackers` | Compatibility | redirects to `attack_path` | Redirect |
| `/attacker-storyline` | GET | `attacker_storyline` | Compatibility | redirects to `attack_path` | Redirect |
| `/api/attackers/storyline` | GET | `api_attacker_storyline` | Storyline AJAX | `build_behavioral_profiling_data` | JSON profiles |
| `/threat-intel` | GET | `threat_intel` | Threat Intel | `build_threat_intel_data` | `threat_intel.html` |
| `/api/threat-intel/check` | POST | `manual_threat_intel_check` | Manual lookup button | `build_manual_threat_intel_result`, `lookup_abuseipdb` | JSON |
| `/geo` | GET | `geo_view` | Map | `build_geo_view_data` | `norse_map.html` |
| `/get_map_data` | GET | `get_map_data` | Map AJAX | SQL coordinate query | JSON map data |
| `/api/cowrie/attack-coordinates` | GET | `api_cowrie_attack_coordinates` | Map/API | SQL coordinate query | JSON |
| `/auth` | GET | `auth_abuse` | Auth Abuse | `build_auth_data` | `auth.html` |
| `/malware` | GET | `malware_uploads` | Malware | `build_malware_data` | `malware.html` |
| `/sessions` | GET | `sessions` | Session Correlation | `build_sessions_data` | `sessions.html` |
| `/reports` | GET | `reports_center` | Reports page | `list_generated_reports`, schedules | `reports.html` |
| `/generate-report`, `/generate_report` | POST | `generate_report_ajax` | Report button | `generate_executive_report` | JSON file URL |
| `/reports/executive` | GET | `download_executive_report` | Direct report | `generate_executive_report` | File download |
| `/reports/history`, `/report_history` | GET | `reports_history` | Report history AJAX | `list_generated_reports` | JSON |
| `/reports/download/<filename>`, `/download_report/<filename>` | GET | `download_report_file` | Download link | `send_file` | Report file |
| `/delete_report/<filename>` | POST/DELETE | `delete_report` | Delete button | Removes file and metadata | JSON |
| `/schedule_report` | POST | `schedule_report` | Schedule form | `calculate_next_run` | JSON schedule |
| `/api/alerts/stream` | GET | `alert_stream` | Server-sent events | `fetch_all_logs`, `build_live_alert_payload` | SSE stream |
| `/api/dashboard`, `/api/dashboard/overview` | GET | `api_dashboard` | API consumers | `build_dashboard_data` | JSON |
| `/get_live_attacks` | GET | `get_live_attacks` | Legacy live map/feed | SQL Cowrie query | JSON |

## 6. Detection Logic Explanation

### Web request detection

Stored in `apps/web_honeypot/app.py`.

Function chain:

`route handler` -> `log_event()` -> `classify_request()` -> specific detector functions -> SQL insert.

Signals:

- SQL injection: `detect_sqli()`
- XSS: `detect_xss()`
- Path traversal: `detect_traversal()`
- Command injection: `detect_command_injection()`
- Scanner probe: `detect_scanner()`
- Traffic flood: `track_request_burst()`
- Brute force / credential stuffing: `track_auth_failure()`
- Malicious upload by filename/extension: upload filename checks

Score interpretation:

- Normal web traffic: 5 to 10, LOW
- Scanner probe: 60, MEDIUM
- Credential stuffing: 72, HIGH
- XSS: 80, HIGH
- SQL injection: 85, HIGH
- Path traversal: 90, HIGH
- Command injection: 92, CRITICAL
- Unauthorized login: 95, CRITICAL
- DDoS / flood: 90, CRITICAL

### Cowrie SSH detection

Stored mainly in `ingestion/insert_logs.py` for active ingestion and `services/soc_detection_engine.py` for batch reclassification.

Function chain:

`Cowrie daemon` -> `var/log/cowrie/cowrie.json` -> `ingestion/insert_logs.py` -> `calculate_risk_score()` + `classify_attack()` -> `dbo.CowrieLogs` -> SOC dashboard.

Signals:

- `cowrie.session.connect`: port scan / reconnaissance
- `cowrie.client.fingerprint`: service enumeration
- `cowrie.login.failed`: brute force
- `cowrie.login.success`: unauthorized login
- Commands containing `wget`, `curl`, `chmod +x`, `python3`, `bash`: payload execution
- Commands containing `passwd`, `shadow`, `.env`, `mysql`, `conf.d`: credential access
- Commands such as `whoami`, `uname`, `netstat`, `ifconfig`: reconnaissance

### File upload / malware detection

Stored in `apps/web_honeypot/app.py`, `services/file_analysis.py`, `security_orchestrator.py`, and `yara_scanner.py`.

Function chain for web uploads:

`/upload` -> save file -> `log_event()` -> `scan_file()` -> `build_file_analysis()` -> `persist_file_analysis()` -> `update_web_log_with_scan()` -> `persist_scan_result()`.

Signals:

- SHA256 hash.
- Suspicious extension or filename.
- MIME mismatch.
- YARA signature match.
- Optional VirusTotal hash verdict.

Final risk is calculated by `services.file_analysis.calculate_risk()`.

### AI/ML anomaly logic

Stored in `services/artifact_analyzer.py`.

This module trains an `IsolationForest` on TF-IDF character n-gram vectors of normal command/file-content strings. It also calculates entropy. It combines:

- YARA matches.
- Regex XSS/SQLi content patterns.
- IsolationForest anomaly result.
- Entropy above 5.5.

Current status: intended module, but current startup log indicates it fails due import path. Therefore the concept exists, but it is not currently operating in the active runtime until fixed.

### Multi-modal final decision logic

There is no audio/video/text multimodal final decision module in this codebase. The closest equivalent is a multi-source SOC correlation decision:

- `build_attacker_storyline_engine()` groups web and SSH events by IP/session.
- `classify_payload_stage()` and `classify_attack_path_phase()` map event payloads to stages such as Recon, Intrusion, Actions, Credential Access, Impact.
- `calculate_profile_score()` increases risk when behavior escalates or moves across stages.
- `build_attack_path_view_data()` converts these events into a visual attack path.

This is multi-source security correlation, not audio/video multimodal classification.

## 7. Relationship Between Main Logic and Detection Modules

The system uses a controller-service structure.

- `apps/web_honeypot/app.py` is the main controller for web attack collection.
- It directly contains web request detection functions because the honeypot must classify every request before writing it to SQL.
- It imports shared services for geolocation, OWASP mapping, SQL connections, YARA scanning, and file analysis.
- `apps/soc_dashboard/app.py` is the main controller for dashboard display. It does not directly capture attacks. It imports helper taxonomy/report logic and reads already-classified rows from SQL.
- `ingestion/insert_logs.py` is the bridge between upstream Cowrie and the database.
- `services/file_analysis.py`, `yara_scanner.py`, and `yara_rules/*.yar` form a separate file detection module.
- `services/soc_detection_engine.py` can reclassify stored web and SSH rows when historical data needs to be normalized.

## 8. UI / Dashboard Mapping

| UI page / dashboard feature | Route path | Backend file | Function called | Detection/service file used | Output shown | Contribution |
|---|---|---|---|---|---|---|
| Web home | `/` | web app | `index` | None | `index.html` | Entry to fake business portal |
| Web login | `/login` | web app | `login`, `log_event`, `classify_request` | OWASP, geo | Login success/failure | Captures auth abuse |
| Web search | `/search` | web app | `search` | SQLi/traversal detectors | Results or fake SQL error | Captures injection attempts |
| Web upload | `/upload` | web app | `upload` | `yara_scanner`, `file_analysis` | Upload status | Captures malware upload |
| Admin console | `/admin-console` | web app | `admin_console` | Session/auth | `dashboard.html` | Decoy admin view |
| SOC overview | `/overview` | SOC app | `overview`, `build_overview_data` | SQL fetch helpers | KPIs/charts | Main analyst summary |
| Live monitor | `/live-monitor` | SOC app | `live_monitor`, `build_live_monitor_data` | SQL fetch helpers | Live table | Real-time triage |
| Live API | `/api/live-monitor/events` | SOC app | `api_live_monitor_events` | `build_live_monitor_snapshot` | JSON events | Vue polling |
| Analytics | `/analytics` | SOC app | `analytics`, `build_analytics_data` | SQL + taxonomy | Charts | Attack trends |
| Geo map | `/geo` | SOC app | `geo_view` | Geo DB fields | Map/feed | Origin visualization |
| Threat intel | `/threat-intel` | SOC app | `threat_intel` | `threat_intel.py` | TI table | Reputation analysis |
| Auth abuse | `/auth` | SOC app | `auth_abuse` | SQL filters | Login abuse stats | Credential attack analysis |
| Malware | `/malware` | SOC app | `malware_uploads` | YARA/file analysis tables | Upload evidence | Malware triage |
| Sessions | `/sessions` | SOC app | `sessions` | Session grouping | Session timelines | Correlation |
| Attack path | `/attack-path` | SOC app | `attack_path` | Attack path classifiers | Kill-chain view | Storytelling/reporting |
| Reports | `/reports` | SOC app | `reports_center` | Report generator | Report UI | Documentation output |

## 9. File-to-Function Mapping Table

| File path | Main function/class | Purpose | Called by | Calls/depends on | Related route/UI | Status |
|---|---|---|---|---|---|---|
| `/home/cowrie/start.sh` | Shell service startup | Starts all components | User/admin | Cowrie, Python scripts | Whole system | Active |
| `apps/web_honeypot/app.py` | Flask `app`, `log_event`, `classify_request` | Web honeypot and web detection | `start.sh` | SQL, geo, file analysis, YARA | Web portal | Active |
| `apps/web_honeypot/templates/*.html` | Jinja templates | Web UI | web route handlers | Bootstrap/CDN | Web pages | Active |
| `apps/soc_dashboard/app.py` | Flask `app`, dashboard builders | SOC dashboard/reporting | `start.sh` | SQL, taxonomy, TI, report logic | SOC pages | Active |
| `apps/soc_dashboard/templates/*.html` | Jinja/Vue templates | Analyst UI | SOC route handlers | Chart.js/ECharts/Vue/CDN | Dashboard | Active |
| `ingestion/insert_logs.py` | `main`, `load_new_events` | Cowrie JSON to SQL | `start.sh` loop | SQL config, geo/TI fallback | SOC data | Active |
| `security_orchestrator.py` | `UploadHandler` | Watches web uploads | `start.sh` | YARA, file analysis | Malware data | Active |
| `services/sql_config.py` | `connect_sentinellogs`, `connect_decoydb` | DB connections | Most modules | pyodbc/env vars | All DB-backed features | Active |
| `services/geo.py` | `enrich_ip` | IP location | web app | ipinfo/request fallback | Dashboard geo fields | Active |
| `services/threat_intel.py` | `lookup_abuseipdb` | AbuseIPDB lookup | SOC app, ingestion optional | requests/env key | Threat Intel | Active/optional |
| `services/detection_taxonomy.py` | `map_owasp_top10` | OWASP labels | web app, SOC app | None | Reports/charts | Active |
| `services/siem_report_logic.py` | `classify_cowrie_event` | SIEM/report labels | SOC reports | None | Reports | Active |
| `services/file_analysis.py` | `build_file_analysis`, `calculate_risk` | File risk engine | web app, orchestrator, artifact analyzer | YARA/VT/SQL | Malware page | Active |
| `yara_scanner.py` | `scan_file`, `persist_scan_result` | Signature scanning | web app, orchestrator | YARA rules, SQL | Upload/malware | Active |
| `yara_rules/*.yar` | YARA rules | Malware signatures | `yara_scanner` | yara-python | Malware detection | Active |
| `services/soc_detection_engine.py` | `run_detection_engine` | Batch reclassifier | Manual | SQL | Data maintenance | Available, not auto-launched |
| `services/artifact_analyzer.py` | `AIAnomalyDetector`, `MultiLayerAnalyzer` | SSH artifact analysis | `start.sh` | sklearn, YARA, file analysis | Malware evidence | Intended, currently failing import |
| `services/detector.py` | `network_sniffer` | SYN scan detector | Manual only | Scapy, db.py | None current | Unused/legacy |
| `services/db.py` | `save_to_database` | Simple CowrieLogs insert | artifact/detector | SQL config | None current | Legacy/helper |
| `scripts/global_attack_simulator.py` | `main` | Generate sample Cowrie events | Manual | Cowrie log file | Testing | Manual |
| `/home/cowrie/run_sentinel.sh` | Shell script | Old SQLite/sentinel_web launcher | Manual only | deleted files | Old dashboard | Legacy/broken |
| `unified_parser.py` | Deleted | Old parser | None | None | None | Deleted/unused |
| `sentinel_watcher.py` | Deleted | Old watcher | None | None | None | Deleted/unused |

## 10. Active vs Unused Files

### Active or actively referenced

- `/home/cowrie/start.sh`
- `apps/web_honeypot/app.py`
- `apps/web_honeypot/templates/*.html`
- `apps/soc_dashboard/app.py`
- `apps/soc_dashboard/templates/*.html`
- `ingestion/insert_logs.py`
- `security_orchestrator.py`
- `services/sql_config.py`
- `services/geo.py`
- `services/threat_intel.py`
- `services/detection_taxonomy.py`
- `services/siem_report_logic.py`
- `services/file_analysis.py`
- `yara_scanner.py`
- `yara_rules/*.yar`
- Upstream Cowrie runtime files under `src/cowrie/**`, `etc/cowrie.cfg`, `honeyfs/**`, and `var/log/cowrie/**`

### Intended but currently not healthy

- `services/artifact_analyzer.py`: launched by `start.sh`, but `logs/analyzer.log` shows `ModuleNotFoundError: No module named 'services'` because it is run from the `services` directory and then imports `services.sql_config`.

### Available but not auto-triggered

- `services/soc_detection_engine.py`: useful manual batch classifier.
- `scripts/global_attack_simulator.py`: manual testing/simulation helper.

### Legacy or likely unused

- `/home/cowrie/run_sentinel.sh`: references old SQLite parser/dashboard path.
- `services/detector.py`: Scapy sniffer not launched.
- `services/db.py`: helper for old detector/artifact analyzer path.
- `/home/cowrie/sentinel_web/**`: older dashboard outside current launcher.

### Deleted in current worktree

- `unified_parser.py`
- `sentinel_watcher.py`
- `summary_report.py`
- `generate_soc_report.py`
- `generate_csv_report.py`
- `services/logger.py`

## 11. End-to-End System Flow

### Web attack flow

1. Attacker opens the fake web portal.
2. The user submits login/search/upload/diagnostic input.
3. Flask route in `apps/web_honeypot/app.py` receives the request.
4. The route calls `log_event()`.
5. `log_event()` calls `classify_request()`.
6. `classify_request()` checks scanner paths, SQLi, XSS, path traversal, command injection, auth abuse, traffic burst, and file upload indicators.
7. The result is enriched with CWE, OWASP, MITRE, optional CVE, geo data, risk score, and risk level.
8. A row is inserted into `dbo.WebHoneypotLogs`.
9. If a file was uploaded, it is scanned by YARA and `services.file_analysis`.
10. The SOC dashboard later reads the web log and file analysis results.
11. The analyst sees the event in Live Monitor, Analytics, Malware, Sessions, Attack Path, and Reports.

### SSH Cowrie flow

1. Attacker connects to Cowrie SSH/Telnet honeypot.
2. Upstream Cowrie writes JSON events to `var/log/cowrie/cowrie.json`.
3. `ingestion/insert_logs.py` reads new appended log lines.
4. It filters event IDs such as login failed/success, session connect, command input, and client fingerprint.
5. It classifies the event with `classify_attack()` and scores command risk with `calculate_risk_score()`.
6. It enriches IP location/threat intel with fallback logic.
7. It inserts rows into `dbo.CowrieLogs`.
8. SOC dashboard reads `CowrieLogs` and displays SSH activity.

### File analysis flow

1. File is uploaded through `/upload` or appears in a watched folder.
2. File is saved on disk.
3. SHA256 is calculated.
4. `yara_scanner.scan_file()` checks the file against YARA rules.
5. `services.file_analysis.build_file_analysis()` checks MIME type, filename, extension, YARA, and optional VirusTotal cache/API.
6. `calculate_risk()` assigns file risk.
7. `persist_file_analysis()` stores results.
8. `persist_scan_result()` stores YARA result rows.
9. The Malware dashboard and reports show the evidence.

## 12. Report-Friendly Explanation

### System Implementation Overview

The implemented system is a honeypot-based security monitoring platform. It contains two main attack collection surfaces: an SSH/Telnet honeypot powered by Cowrie and a custom web honeypot built using Flask. Both sources send their events into a SQL Server database. A separate SOC dashboard then reads the database and presents live monitoring, analytics, attack paths, malware evidence, geolocation, authentication abuse, and downloadable reports.

### Backend Route Logic

The web honeypot backend receives attacker requests through routes such as `/login`, `/search`, `/upload`, `/vuln/search`, `/vuln/ping`, and `/.env`. Each route is designed as a realistic enterprise portal feature or attacker bait. When a route is accessed, the backend logs the request by calling `log_event()`. This function standardizes the request data, classifies the attack, enriches it with security taxonomy labels, and stores it in `WebHoneypotLogs`.

The SOC dashboard backend provides routes such as `/overview`, `/live-monitor`, `/analytics`, `/attack-path`, `/malware`, `/sessions`, and `/reports`. These routes do not perform attack capture. Instead, they query the SQL database, transform stored events into dashboard-friendly structures, and render Jinja templates or JSON APIs.

### Detection Module Design

The detection design is rule-based and evidence-driven. Web attacks are detected using regular expressions and behavior counters. SSH attacks are detected from Cowrie event IDs and attacker commands. Uploaded files are detected using YARA signatures, filename checks, MIME checks, and optional VirusTotal reputation. The system also maps each detection to OWASP Top 10, CWE, MITRE ATT&CK, and risk levels so the output is understandable for analysts and suitable for reporting.

### Multi-Source Decision Logic

Although the project does not implement audio/video multimodal detection, it does combine multiple security sources. The SOC dashboard merges web and SSH events by source IP and session ID. Functions such as `build_attacker_storyline_engine()` and `build_attack_path_view_data()` convert individual events into a timeline and attack path. This allows the system to show whether an attacker only performed reconnaissance or progressed into intrusion, credential access, payload execution, or impact.

### Dashboard and User Interface Integration

The dashboard templates under `apps/soc_dashboard/templates` are directly linked to route handlers in `apps/soc_dashboard/app.py`. For example, `/live-monitor` renders `live_monitor.html`, and the page polls `/api/live-monitor/events` to refresh events. `/attack-path` renders `attack_path.html` using data produced by `build_attack_path_view_data()`. `/reports` renders `reports.html` and triggers report generation through `/generate-report`.

### Database and File Storage Logic

The database connection is centralized in `services/sql_config.py`. Web events are stored in `WebHoneypotLogs`; SSH events are stored in `CowrieLogs`; YARA results are stored in `YaraScanResults`; and full file-analysis evidence is stored in `FileAnalysisResults`. Uploaded files are stored in `apps/web_honeypot/uploads`. SSH downloaded files are intended to be quarantined under `data/quarantine`.

### Summary of File Contributions

The most important files for the FYP system are `apps/web_honeypot/app.py`, `apps/soc_dashboard/app.py`, `ingestion/insert_logs.py`, `services/file_analysis.py`, `yara_scanner.py`, `services/detection_taxonomy.py`, `services/siem_report_logic.py`, and `services/sql_config.py`. Together, these files implement attack collection, classification, evidence enrichment, persistent storage, live monitoring, analytics, and report generation.
