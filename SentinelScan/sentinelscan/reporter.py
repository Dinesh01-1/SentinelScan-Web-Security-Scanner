from pathlib import Path
from datetime import datetime, timezone
import json
import html

def build_report(target, findings, summary):
    generated = datetime.now(timezone.utc).isoformat()
    rows = []

    for f in findings:
        rows.append(f"""
        <tr>
          <td>{html.escape(f.severity)}</td>
          <td>{html.escape(f.name)}</td>
          <td>{html.escape(f.category)}</td>
          <td>{html.escape(f.evidence)}</td>
          <td>{html.escape(f.recommendation)}</td>
        </tr>
        """)

    counts = summary["counts"]
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>SentinelScan Report</title>
<style>
body {{ font-family: Arial, sans-serif; margin: 0; background: #f4f6f8; color: #1f2937; }}
header {{ background: #111827; color: white; padding: 28px; }}
main {{ max-width: 1200px; margin: 24px auto; padding: 0 16px; }}
.cards {{ display: grid; grid-template-columns: repeat(auto-fit,minmax(150px,1fr)); gap: 12px; }}
.card {{ background: white; padding: 18px; border-radius: 10px; box-shadow: 0 1px 4px #ddd; }}
table {{ width: 100%; border-collapse: collapse; background: white; margin-top: 20px; }}
th,td {{ padding: 10px; border: 1px solid #e5e7eb; text-align: left; vertical-align: top; }}
th {{ background: #f9fafb; }}
code {{ background: #eef2ff; padding: 2px 5px; }}
</style>
</head>
<body>
<header>
<h1>SentinelScan Security Assessment</h1>
<p>Authorized passive assessment report</p>
</header>
<main>
<div class="card">
<h2>Target</h2>
<p><code>{html.escape(target)}</code></p>
<p>Generated: {html.escape(generated)}</p>
<h2>Overall Risk: {html.escape(summary["rating"])} ({summary["score"]}/10)</h2>
</div>
<div class="cards">
<div class="card"><b>Critical</b><h2>{counts["CRITICAL"]}</h2></div>
<div class="card"><b>High</b><h2>{counts["HIGH"]}</h2></div>
<div class="card"><b>Medium</b><h2>{counts["MEDIUM"]}</h2></div>
<div class="card"><b>Low</b><h2>{counts["LOW"]}</h2></div>
<div class="card"><b>Info</b><h2>{counts["INFO"]}</h2></div>
</div>
<table>
<thead><tr><th>Severity</th><th>Finding</th><th>Category</th><th>Evidence</th><th>Recommendation</th></tr></thead>
<tbody>{''.join(rows)}</tbody>
</table>
</main>
</body>
</html>"""

def write_reports(output_dir, target, findings, summary):
    output = Path(output_dir)
    output.mkdir(parents=True, exist_ok=True)

    json_path = output / "report.json"
    html_path = output / "report.html"

    payload = {
        "target": target,
        "summary": summary,
        "findings": [f.to_dict() for f in findings],
    }
    json_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    html_path.write_text(build_report(target, findings, summary), encoding="utf-8")

    return json_path, html_path
