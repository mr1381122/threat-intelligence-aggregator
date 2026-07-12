# Project Feedback Video Script

Use this as a 2-3 minute video script for the final submission form.

## Suggested Video Flow

1. Introduce the project.

```text
Hello, my project is a Threat Intelligence Aggregator Toolkit. It is a Blue Team cybersecurity automation project built in Python.
```

2. Explain the problem.

```text
Security teams receive indicators of compromise from many threat intelligence feeds. These feeds can contain duplicate, noisy, or unstructured data, so analysts need a clean way to extract, validate, normalize, and correlate the indicators.
```

3. Explain the solution.

```text
My toolkit extracts IOCs such as IP addresses, domains, URLs, MD5 hashes, SHA256 hashes, and emails using regular expressions. It validates public IP addresses using Python's ipaddress library and removes private or loopback IPs to avoid blocking internal infrastructure.
```

4. Explain correlation.

```text
The toolkit correlates indicators across multiple mock OSINT feeds. If an indicator appears in three or more feeds it is marked High severity, if it appears in two feeds it is Medium severity, and if it appears in one feed it is Low severity.
```

5. Show output files.

```text
The output folder contains a normalized IOC database, parsed IOC lists, repeated correlation results, final TI reports, and deployment-ready blocklists for IPs, domains, URLs, and hashes.
```

6. Show deployment.

```text
I also deployed a GitHub Pages demo page that summarizes the project, shows the workflow, highlights results, and links to the project report and presentation.
```

7. Learning outcome.

```text
Through this project I learned how Blue Team automation pipelines work, how threat intelligence can be normalized and correlated, and how Python standard libraries can be used to build a practical cybersecurity toolkit without machine learning or AI dependencies.
```

## Links To Mention

```text
GitHub Repository:
https://github.com/mr1381122/threat-intelligence-aggregator

Deployed Project:
https://mr1381122.github.io/threat-intelligence-aggregator/

Detailed Project Report:
https://mr1381122.github.io/threat-intelligence-aggregator/assets/TI_Aggregator_Project_Documentation.pdf
```
