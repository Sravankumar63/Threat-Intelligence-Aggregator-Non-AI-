# Advanced Threat Intelligence Aggregator (Non-AI)

A defensive cybersecurity project for collecting, validating, normalizing, correlating and reporting Indicators of Compromise (IOCs) using Python, SQLite and Streamlit.

[Original online demonstration](https://advanced-threat-intelligence-aggregator.streamlit.app/)

## 1. Project overview

Security analysts receive threat intelligence from multiple publishers in inconsistent formats. Duplicate indicators, invalid records and overlapping sources make manual analysis difficult. This project consolidates published intelligence and analyst-provided files into a structured database and provides transparent, rule-based review priorities. The core workflow does not depend on artificial intelligence. An optional supervised learning experiment is separate from the operational assessment engine.

The application is a defensive lookup system, not a network scanner. It does not visit submitted URLs, download malware or automatically deploy blocklists.

## 2. Objectives

- Collect published threat intelligence without mandatory accounts or API keys.
- Support IP addresses, URLs, domains, file hashes and email addresses.
- Validate, normalize and deduplicate incoming records.
- Preserve source and timestamp metadata.
- Correlate sightings across independent feed families.
- Provide manual IOC analysis and evidence reports.
- Generate review-only candidate blocklists.
- Visualize intelligence and retain analysis history.
- Support local periodic refresh and browser-based demonstration.

## 3. Tools and environment

| Tool | Purpose |
| --- | --- |
| Python | Core processing and application logic |
| Streamlit | Interactive dashboard |
| pandas | Tables, aggregation and exports |
| requests | Published feed retrieval |
| SQLite | Local database and analysis history |
| Plotly | Dashboard charts |
| ReportLab | PDF reporting |
| stix2 | Listed dependency; simple STIX extraction is implemented directly |
| scikit-learn | Optional supervised experiment |
| Windows and VS Code | Development environment |
| GitHub | Version control |
| Streamlit Community Cloud | Original online demonstration |

## 4. Architecture

```mermaid
flowchart TD
    A[Published intelligence feeds] --> C[Parsers]
    B[Analyst file uploads] --> C
    C --> D[Validation and normalization]
    D --> E[SQLite sightings database]
    E --> F[Source correlation]
    F --> G[Rule-based review priority]
    G --> H[Dashboard]
    G --> I[Candidate blocklists]
    E --> J[Manual IOC analysis]
    J --> K[Evidence reports and history]
    G --> L[Project summary reports]
    M[Independent labeled dataset] --> N[Optional ML experiment]
```

## 5. Repository structure

```text
Threat-Intelligence-Aggregator-Non-AI-/
├── threat_intelligence_advanced.py
├── requirements.txt
├── README.md
├── .gitignore
└── examples/
```

The program creates tia_data/intel.sqlite3 and tia_data/exports at runtime. Local database files and credentials should not be committed. Example inputs are synthetic formatting tests, not verified threat evidence.

## 6. Implementation: beginning to end

### Step 1 — Environment setup

The project was developed initially as a local threat intelligence workflow and subsequently consolidated into a single-file Windows/Streamlit application.

Install Python, open the project folder in VS Code and run:

```bash
py -m pip install -r requirements.txt
py -m streamlit run threat_intelligence_advanced.py
```

Open the local URL printed in the terminal, normally http://localhost:8501. The built-in feed workflow does not require API credentials.

### Step 2 — Feed collection

The Feeds & Uploads tab retrieves published indicator metadata using fixed feed endpoints.

| Configured feed | Indicator type | Record limit per refresh |
| --- | --- | ---: |
| IPsum | IP | 20,000 |
| Phishing.Database domains | Domain | 20,000 |
| Phishing.Database URLs | URL | 10,000 |
| Phishing.Database IPs | IP | 20,000 |
| Public SHA-256 hash feed | Hash | 10,000 |

The URL feed is streamed to avoid loading an unnecessarily large response into memory. The implementation includes timeouts and size limits, including a 120 MB streaming limit and a 30 MB check for other responses. Feed failures are reported as unavailable and do not erase previously saved records. The non-streamed size check occurs after download. A legacy URLhaus parser remains in the source, but URLhaus is not an active configured feed in this version.

### Step 3 — File parsing

| Format | Supported input |
| --- | --- |
| CSV | type/value or kind/indicator columns; recognized email dataset columns |
| TXT | One indicator per line, optionally prefixed by type |
| JSON | Record lists or supported indicator containers |
| STIX | Selected simple equality patterns in indicator objects or bundles |
| EML | Sender and recipient header addresses |

Uploads are limited to 15 MB per file by the parser. Historical email CSV processing is limited to 100,000 rows. Email corpus addresses are parsing examples, not evidence of maliciousness. STIX support is partial rather than a complete expression evaluator.

### Step 4 — Validation and normalization

The normalize() function converts valid indicators into consistent representations.

| IOC type | Normalization |
| --- | --- |
| IP | Validate IPv4 or IPv6 with ipaddress |
| Domain | Lowercase, remove trailing dot, convert internationalized names using IDNA, validate labels |
| URL | Accept HTTP/HTTPS, normalize host, remove default port and fragment, reject embedded credentials |
| Hash | Accept hexadecimal MD5, SHA-1 or SHA-256 lengths and lowercase |
| Email | Validate basic address structure and normalize the domain |

Invalid values are rejected. Type inference is available for supported file inputs. Validation checks syntax, not whether an indicator is malicious.

### Step 5 — Database initialization and deduplication

SQLite runs in WAL mode. Two tables store sightings and manual analyses.

| Table | Fields |
| --- | --- |
| sightings | kind, indicator, source, first_seen, last_seen, source_weight |
| analyses | id, kind, indicator, priority, evidence, created_at |

The sightings primary key is (kind, indicator, source). Re-importing the same indicator from the same source updates its last-seen timestamp and source weight. The saved-record counter counts accepted insert/update operations, not necessarily newly created unique IOCs. Timestamps reflect local ingestion and assessment, not necessarily the original threat discovery time.

### Step 6 — Correlation and review priority

SQL aggregation groups sightings by indicator type and normalized value. It calculates distinct feed families, maximum source weight, first/last ingestion timestamps and source names.

Phishing.Database subfeeds are grouped into one publisher family. Generic uploads are excluded from distinct threat-feed counts. Historical email addresses are not treated as malicious evidence.

| Priority | Rule |
| --- | --- |
| High | At least three distinct feeds, or IP source weight at least five |
| Medium | At least two distinct feeds, or IP source weight at least three, unless High applies |
| Low | Remaining indicators with qualifying feed evidence |
| Unknown | Manual lookup without qualifying threat evidence; email and upload-only entries are treated conservatively in the dashboard |

Source weight is not equivalent to an independent publisher count. These rules prioritize analyst review rather than establish ground-truth maliciousness.

### Step 7 — Manual IOC analysis

The analyst selects an indicator type and enters a value. The application validates it, searches stored sightings, calculates review priority and returns structured evidence. The result includes normalized indicator, source names, distinct threat-feed count, timestamps, priority and caution statements.

The source contains an optional AbuseIPDB lookup helper, but the current dashboard explicitly disables external reputation lookup in login-free mode. External reputation therefore remains Unknown in ordinary dashboard use. No match is not proof of safety.

### Step 8 — Dashboard development

| Tab | Function |
| --- | --- |
| Dashboard | Unique IOC counts, priority metrics, distinct sources and charts |
| Manual IOC Analysis | Local evidence lookup and individual reports |
| Feeds & Uploads | Public feed refresh and supported file imports |
| Correlation & Blocklists | Multi-source matches and candidate exports |
| Reports & History | Database summary, full exports and manual analysis history |
| Machine Learning | Separate optional supervised experiment |

The dashboard presents source-based priority charts and a review alert when high-priority candidates exist.

### Step 9 — Candidate blocklist generation

The application filters eligible indicators by minimum review priority and exports separate IP, domain, URL and hash candidate lists in TXT, CSV and JSON formats. Email addresses and Unknown-priority entries are excluded. Lists require independent analyst validation and allowlisting before any operational use. No firewall, DNS filter or endpoint configuration is modified automatically.

### Step 10 — Reporting

Individual IOC analysis can be exported as JSON, CSV and PDF. The project-level report summarizes total unique indicators, distinct sources, IOC types and review priorities. Full normalized database exports are available in CSV, JSON and TXT, along with manual analysis history in CSV.

### Step 11 — Optional machine learning experiment

The core system is Non-AI. A separate optional Random Forest experiment accepts independently labeled CSV data with indicator, distinct_feeds, source_count_max and label columns. The implementation requires at least 40 labeled rows and both classes. It groups the train/test split by indicator identity to reduce duplicate leakage and reports classification metrics and a confusion matrix. This does not establish generalization to unseen threats. No verified model accuracy is claimed, and ML predictions are not used for operational review priority.

### Step 12 — Automation and deployment

The command-line refresh mode can be invoked locally:

```bash
python threat_intelligence_advanced.py --refresh
```

Windows Task Scheduler can optionally invoke this command periodically. A configured recurring task is not verified here. The original project was demonstrated through Streamlit Community Cloud. This shared repository has not been independently deployed to a new URL.

## 7. Practical testing and observations

The earlier local prototype reported 108 unique IOCs: 2 High, 4 Medium and 102 Low. These are historical prototype observations, not a benchmark for the final streaming version.

The later Windows dashboard demonstration reported three distinct sources, and a test JSON upload reported four accepted records. Manual IP, domain, URL and hash lookups and candidate file downloads were demonstrated. Live feed counts change with publisher availability, stored history and import limits.

| Test | Expected behavior / recorded observation |
| --- | --- |
| Feed refresh | Available feeds imported; unavailable feeds reported separately |
| JSON import | Four accepted records in the earlier test |
| Manual IOC lookup | Structured evidence or invalid-input message |
| Duplicate import | Existing source sighting updated |
| Correlation | Matches grouped by normalized indicator and feed family |
| Candidate exports | Downloadable review-only lists |
| PDF and history features | Implemented in source; not freshly regression-tested here |
| ML evaluation | Optional; no independently verified accuracy claimed |

No fresh end-to-end regression test was performed while transferring this repository.

## 8. Blue Team applications

The system supports SOC triage, consolidation of published intelligence, analyst review of suspicious indicators, preparation of candidate defensive lists and evidence documentation. It is designed to assist human decision-making rather than replace independent investigation.

## 9. Limitations

- Feed availability and quality depend on third-party publishers.
- Feed frequency is not proof of maliciousness.
- Syntax validation does not verify threat status.
- STIX parsing and email validation are limited.
- External reputation is disabled in the current login-free UI.
- Local SQLite history may reset on cloud hosting and is not isolated by user.
- Optional ML evaluation requires genuine independently labeled data.
- No automatic enforcement, malware execution or active scanning is implemented.

## 10. Future scope

Potential improvements include authenticated multi-user access, persistent managed storage, automated regression testing, richer provenance, feed freshness monitoring, comprehensive STIX parsing and independently validated reputation enrichment.

## 11. Conclusion

The project demonstrates an end-to-end defensive intelligence workflow: collection, parsing, normalization, storage, correlation, review prioritization, candidate blocklist generation and reporting. Python and Streamlit provide a lightweight environment for practical Blue Team learning without mandatory paid services. The core assessment remains transparent and rule-based.

## 12. Responsible use and references

Use synthetic or sanitized inputs on public demonstrations. Do not upload confidential logs, personal email datasets, credentials or private intelligence. Treat published indicators as untrusted data and independently validate them before taking defensive action.

Technical references: Python documentation, Streamlit documentation, SQLite documentation, OASIS STIX 2 specifications, IPsum and Phishing.Database project documentation, and ReportLab documentation.
