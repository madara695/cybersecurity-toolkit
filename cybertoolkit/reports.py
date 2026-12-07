"""Local JSON report generation."""
import json
from datetime import datetime, timezone
from pathlib import Path


def save_report(report_type: str, results: dict, output_path: str = "security_report.json") -> Path:
    report = {
        "project": "Cybersecurity Toolkit",
        "created_at_utc": datetime.now(timezone.utc).isoformat(),
        "report_type": report_type,
        "results": results,
    }
    destination = Path(output_path)
    destination.write_text(json.dumps(report, indent=2), encoding="utf-8")
    return destination
