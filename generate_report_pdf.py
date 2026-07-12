#!/usr/bin/env python3
"""Generate the PDF project report from existing toolkit JSON output."""

from __future__ import annotations

import json
from pathlib import Path

from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer


ROOT = Path(__file__).resolve().parent
OUTPUTS = ROOT / "outputs"
DELIVERABLES = ROOT / "deliverables"


def main() -> None:
    """Create the PDF report deliverable."""

    report = json.loads((OUTPUTS / "final_ti_report.json").read_text(encoding="utf-8"))
    output_path = DELIVERABLES / "TI_Aggregator_Project_Documentation.pdf"
    styles = getSampleStyleSheet()

    story = [
        Paragraph("Threat Intelligence Aggregator Toolkit", styles["Title"]),
        Spacer(1, 12),
        Paragraph(
            "Blue Team automation project for IOC extraction, normalization, "
            "correlation, reporting, and blocklist generation.",
            styles["BodyText"],
        ),
        Spacer(1, 12),
        Paragraph("Executive Summary", styles["Heading1"]),
    ]

    for key, value in report["summary"].items():
        story.append(Paragraph(f"{key}: {value}", styles["BodyText"]))

    story.extend(
        [
            Spacer(1, 12),
            Paragraph("High-risk IPs Appearing in 5+ Feeds", styles["Heading1"]),
        ]
    )
    for item in report["high_risk_ips_5_plus_feeds"]:
        story.append(
            Paragraph(
                f"{item['value']} - {item['total_feed_count']} feeds",
                styles["BodyText"],
            )
        )

    story.extend(
        [
            Spacer(1, 12),
            Paragraph("Consolidated Malicious Domains", styles["Heading1"]),
        ]
    )
    for domain in report["consolidated_malicious_domains"]:
        story.append(Paragraph(domain, styles["BodyText"]))

    story.extend(
        [
            Spacer(1, 12),
            Paragraph("Hashes Flagged Across Multiple TI Sources", styles["Heading1"]),
        ]
    )
    for item in report["hashes_flagged_across_multiple_sources"]:
        story.append(
            Paragraph(
                f"{item['value']} - {item['total_feed_count']} feeds, {item['severity']}",
                styles["BodyText"],
            )
        )

    SimpleDocTemplate(str(output_path), pagesize=letter).build(story)
    print(f"Generated {output_path}")


if __name__ == "__main__":
    main()
