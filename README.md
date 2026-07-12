# Threat Intelligence Aggregator Toolkit

Blue Team automation project for extracting, validating, normalizing, correlating, and exporting Indicators of Compromise (IOCs).

## How to Run

Open VS Code terminal in this folder and run:

```powershell
py ti_aggregator.py
```

The toolkit uses controlled mock OSINT feeds. Because the feed data is fixed, repeated runs produce consistent output. If the feed data in `ti_modules/feeds.py` is changed, the output will change.

## Main Outputs

Generated files are saved in `outputs/`:

- `normalized_ioc_db.json`
- `parsed_iocs_by_type.json`
- `correlation_results_repeated_iocs.json`
- `final_ti_report.txt`
- `final_ti_report.json`
- `blocklist_ip.txt`
- `blocklist_domain.txt`
- `blocklist_hash.txt`
- `blocklist_url.txt`

## Deliverables

Project deliverables are saved in `deliverables/`:

- `TI_Aggregator_Project_Documentation.docx`
- `TI_Aggregator_Project_Documentation.pdf`
- `TI_Aggregator_Final_Presentation.pptx`
- `screenshots/`

## Project Modules

- `ti_aggregator.py` runs the full workflow.
- `ti_modules/feeds.py` loads mock threat feeds.
- `ti_modules/patterns.py` defines IOC regex patterns.
- `ti_modules/extractor.py` extracts IOCs from raw text.
- `ti_modules/validator.py` validates public IP addresses.
- `ti_modules/normalizer.py` normalizes IOCs into a unified schema.
- `ti_modules/correlator.py` assigns severity based on feed count.
- `ti_modules/exporter.py` creates reports and blocklists.
- `ti_modules/reporting.py` prints the executive summary.

## Note for Submission

Do not include Python cache folders such as `__pycache__` if they appear again after running the project.
