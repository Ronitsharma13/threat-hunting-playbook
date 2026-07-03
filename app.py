#!/usr/bin/env python3
from __future__ import annotations

import argparse
import csv
import json
import math
import re
import statistics
import textwrap
from collections import Counter, defaultdict
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any

try:
    import yaml  # type: ignore
except Exception:  # pragma: no cover
    yaml = None

PROJECT = {
  "name": "threat-hunting-playbook",
  "title": "Threat Hunting Playbook",
  "category": "keyword",
  "problem": "Hunts are easier to repeat when hypotheses, evidence, and ATT&CK mapping live in one executable playbook.",
  "approach": "The playbook encodes hunts as keywords and expected artifacts, then runs them against Atomic Red Team-style demo logs.",
  "mitre": "T1059, T1083 (File and Directory Discovery), T1041 (Exfiltration Over C2 Channel)",
  "results": "The demo produces hunt hits, evidence snippets, and a concise story line for each hypothesis.",
  "next_steps": "Replace the synthetic data with SIEM exports and promote the hunt catalog into versioned YAML.",
  "keywords": [
    "atomic",
    "rundll32",
    "whoami",
    "bitsadmin",
    "encoded command"
  ],
  "labels": {
    "atomic": "Atomic Red Team",
    "rundll32": "T1218.011",
    "whoami": "T1033",
    "bitsadmin": "T1197",
    "encoded command": "T1059.001"
  },
  "samples": [
    {
      "host": "lab01",
      "text": "Atomic test used rundll32 to stage payload",
      "hypothesis": "LOLBins in execution chain"
    },
    {
      "host": "lab02",
      "text": "whoami discovery and bitsadmin transfer in same window",
      "hypothesis": "Discovery then transfer"
    },
    {
      "host": "lab03",
      "text": "Encoded command launched from temp directory",
      "hypothesis": "Living off the land"
    }
  ]
}


def stringify(item: Any) -> str:
    if isinstance(item, dict):
        return " ".join(f"{k}: {stringify(v)}" for k, v in item.items())
    if isinstance(item, list):
        return " ".join(stringify(v) for v in item)
    return str(item)


def load_records(path: str | None) -> list[dict[str, Any]]:
    if not path:
        return list(PROJECT["samples"])
    source = Path(path)
    suffix = source.suffix.lower()
    if suffix == ".json":
        data = json.loads(source.read_text(encoding="utf-8"))
        return data if isinstance(data, list) else [data]
    if suffix == ".csv":
        with source.open(newline="", encoding="utf-8") as handle:
            return list(csv.DictReader(handle))
    if suffix in {".yml", ".yaml"} and yaml is not None:
        data = yaml.safe_load(source.read_text(encoding="utf-8"))
        return data if isinstance(data, list) else [data]
    return [{"text": source.read_text(encoding="utf-8", errors="ignore")}] 


def write_json(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2, sort_keys=True), encoding="utf-8")


def entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    total = len(text)
    return -sum((count / total) * math.log2(count / total) for count in counts.values())


def render_html(title: str, summary: dict[str, Any], findings: list[dict[str, Any]]) -> str:
    rows = "\n".join(
        "<tr>" + "".join(f"<td>{escape(str(value))}</td>" for value in finding.values()) + "</tr>"
        for finding in findings
    ) or "<tr><td colspan='8'>No findings in demo run.</td></tr>"
    metrics = "".join(
        f"<div class='metric'><span>{escape(str(key))}</span><strong>{escape(str(value))}</strong></div>"
        for key, value in summary.items()
    )
    table_head = "".join(f"<th>{escape(str(key))}</th>" for key in findings[0].keys()) if findings else "<th>Finding</th>"
    html = """
                    <!doctype html>
                    <html lang='en'>
                    <head>
                        <meta charset='utf-8' />
                        <meta name='viewport' content='width=device-width, initial-scale=1' />
                        <title>{title}</title>
                        <style>
                            :root {{ color-scheme: light; --bg: #f6f5f2; --ink: #111827; --muted: #5b6472; --accent: #0f766e; --panel: #ffffff; --line: #d9e1ea; }}
                            body {{ margin: 0; font-family: Segoe UI, Arial, sans-serif; background: radial-gradient(circle at top left, #ffffff 0, #eef3f7 38%, #e8ecf1 100%); color: var(--ink); }}
                            header, main {{ max-width: 1180px; margin: 0 auto; padding: 24px; }}
                            header h1 {{ margin: 0 0 6px; font-size: 2rem; }}
                            header p {{ margin: 0; color: var(--muted); }}
                            .grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 12px; margin: 20px 0; }}
                            .metric {{ background: var(--panel); border: 1px solid var(--line); border-radius: 16px; padding: 16px; box-shadow: 0 10px 30px rgba(15, 23, 42, 0.06); }}
                            .metric span {{ display: block; font-size: 0.78rem; text-transform: uppercase; letter-spacing: 0.08em; color: var(--muted); }}
                            .metric strong {{ display: block; font-size: 1.45rem; margin-top: 8px; }}
                            table {{ width: 100%; border-collapse: collapse; background: var(--panel); border: 1px solid var(--line); border-radius: 18px; overflow: hidden; box-shadow: 0 10px 30px rgba(15, 23, 42, 0.06); }}
                            th, td {{ padding: 12px 14px; border-bottom: 1px solid var(--line); text-align: left; vertical-align: top; }}
                            th {{ background: #f0f4f8; text-transform: uppercase; font-size: 0.75rem; letter-spacing: 0.08em; }}
                            tbody tr:hover {{ background: #f8fafc; }}
                            .caption {{ margin: 18px 0 10px; color: var(--muted); font-size: 0.95rem; }}
                        </style>
                    </head>
                    <body>
                        <header>
                            <h1>{title}</h1>
                            <p>Generated from the local demo dataset shipped with this repository.</p>
                        </header>
                        <main>
                            <section class='grid'>{metrics}</section>
                            <p class='caption'>Findings</p>
                            <table>
                                <thead><tr>{table_head}</tr></thead>
                                <tbody>{rows}</tbody>
                            </table>
                        </main>
                    </body>
                    </html>
                    """.format(title=escape(title), metrics=metrics, rows=rows, table_head=table_head)
    return textwrap.dedent(html)


def escape(text: str) -> str:
    return (
        text.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
        .replace("'", "&#39;")
    )


def row_text(row: dict[str, Any]) -> str:
    return stringify(row).lower()


def keyword_handler(records: list[dict[str, Any]]) -> dict[str, Any]:
    keywords = PROJECT.get("keywords", [])
    label_map = PROJECT.get("labels", {})
    findings: list[dict[str, Any]] = []
    counts = Counter()
    for record in records:
        text = row_text(record)
        hits = [keyword for keyword in keywords if keyword.lower() in text]
        if hits:
            counts.update(hits)
            findings.append(
                {
                    "asset": record.get("host") or record.get("source") or record.get("name") or "demo",
                    "matched_terms": ", ".join(hits),
                    "label": label_map.get(hits[0], record.get("technique", "n/a")),
                    "evidence": record.get("text", stringify(record))[:120],
                }
            )
    return {
        "summary": {
            "records": len(records),
            "hits": len(findings),
            "top_term": counts.most_common(1)[0][0] if counts else "none",
        },
        "findings": findings,
    }


def pattern_handler(records: list[dict[str, Any]]) -> dict[str, Any]:
    patterns = [re.compile(pattern, re.I) for pattern in PROJECT.get("patterns", [])]
    findings: list[dict[str, Any]] = []
    for record in records:
        text = row_text(record)
        matches = [pattern.pattern for pattern in patterns if pattern.search(text)]
        if matches:
            findings.append(
                {
                    "item": record.get("resource") or record.get("file") or record.get("endpoint") or "demo",
                    "matches": ", ".join(matches),
                    "severity": record.get("severity", PROJECT.get("default_severity", "medium")),
                    "context": record.get("text", stringify(record))[:120],
                }
            )
    return {"summary": {"records": len(records), "findings": len(findings)}, "findings": findings}


def triage_handler(records: list[dict[str, Any]]) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    queues = Counter()
    for record in records:
        vt = float(record.get("vt", record.get("vt_score", 0)))
        abuse = float(record.get("abuse", record.get("abuse_score", 0)))
        severity = float(record.get("severity", record.get("score", 1)))
        risk = round((vt * 0.5) + (abuse * 0.35) + (severity * 1.2), 2)
        verdict = "escalate" if risk >= 8 else "review" if risk >= 4 else "auto-close"
        queues[verdict] += 1
        findings.append(
            {
                "indicator": record.get("indicator") or record.get("subject") or record.get("name") or "demo",
                "risk": risk,
                "verdict": verdict,
                "slack_message": f"{verdict.upper()}: {record.get('indicator', record.get('subject', 'demo'))} (risk={risk})",
            }
        )
    return {"summary": dict(queues), "findings": findings}


def ranking_handler(records: list[dict[str, Any]]) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    for record in records:
        cvss = float(record.get("cvss", 0))
        epss = float(record.get("epss", 0.0))
        criticality = float(record.get("criticality", record.get("asset_criticality", 1)))
        exposure = 1.3 if record.get("internet_exposed", False) else 1.0
        score = round(cvss * (1 + epss) * criticality * exposure, 2)
        findings.append(
            {
                "asset": record.get("asset") or record.get("host") or record.get("cve") or "demo",
                "score": score,
                "cve": record.get("cve", "n/a"),
                "sla": record.get("sla", record.get("sla_days", "n/a")),
            }
        )
    findings.sort(key=lambda item: item["score"], reverse=True)
    return {"summary": {"items": len(findings), "top_score": findings[0]["score"] if findings else 0}, "findings": findings}


def anomaly_handler(records: list[dict[str, Any]]) -> dict[str, Any]:
    metric = PROJECT.get("metric", "value")
    values = [float(record.get(metric, 0)) for record in records]
    mean = statistics.fmean(values) if values else 0.0
    stdev = statistics.pstdev(values) if len(values) > 1 else 0.0
    findings: list[dict[str, Any]] = []
    for record in records:
        value = float(record.get(metric, 0))
        zscore = 0.0 if stdev == 0 else (value - mean) / stdev
        if abs(zscore) >= PROJECT.get("threshold", 2.0):
            findings.append(
                {
                    "entity": record.get("entity") or record.get("user") or record.get("src_ip") or "demo",
                    "value": value,
                    "zscore": round(zscore, 2),
                    "reason": record.get("reason", "outlier behavior"),
                }
            )
    return {"summary": {"records": len(records), "alerts": len(findings), "baseline": round(mean, 2)}, "findings": findings}


def phishing_handler(records: list[dict[str, Any]]) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    for record in records:
        subject = record.get("subject", "")
        sender = record.get("sender_domain", "")
        url = record.get("url", "")
        body = record.get("body", "")
        score = 0.0
        score += 2 if any(term in subject.lower() for term in ["verify", "urgent", "password", "invoice"]) else 0
        score += 2 if sender and sender not in record.get("recipient_domain", sender) else 0
        score += 2 if len(url) > 45 else 0
        score += 2 if entropy(url) > 4.2 else 0
        score += 1 if any(term in body.lower() for term in ["click", "account", "reset", "security"]) else 0
        label = "phish" if score >= 5 else "benign"
        findings.append(
            {
                "subject": subject[:32],
                "label": label,
                "score": round(score, 2),
                "url": url[:48],
            }
        )
    return {"summary": Counter(item["label"] for item in findings), "findings": findings}


def malware_handler(records: list[dict[str, Any]]) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    iocs = Counter()
    for record in records:
        strings = record.get("strings", [])
        network = record.get("network", [])
        suspicious_strings = [s for s in strings if any(term in s.lower() for term in ["powershell", "http", "decrypt", "cmd.exe", "base64"]) ]
        for item in suspicious_strings:
            iocs.update([item])
        for endpoint in network:
            iocs.update([endpoint])
        findings.append(
            {
                "sample": record.get("name", "sample"),
                "entropy": record.get("entropy", 0),
                "suspicious_strings": len(suspicious_strings),
                "network_iocs": len(network),
            }
        )
    return {"summary": {"samples": len(records), "unique_iocs": len(iocs)}, "findings": findings, "artifacts": {"iocs": dict(iocs)}}


def yara_handler(records: list[dict[str, Any]]) -> dict[str, Any]:
    tokens: Counter[str] = Counter()
    for record in records:
        for value in record.get("strings", []):
            for token in re.findall(r"[A-Za-z0-9_./:-]{4,}", value):
                tokens[token.lower()] += 1
    common = [token for token, count in tokens.items() if count >= 2][:8]
    rule_body = "\n".join(f"    $s{i} = \"{token}\" nocase" for i, token in enumerate(common, start=1)) or "    $a = \"demo\""
    yara_rule = textwrap.dedent(
        f"""
        rule auto_generated_demo_rule {{
          meta:
            source = \"{PROJECT['name']}\"
            description = \"Auto-generated from demo sample cluster\"
          strings:
        {rule_body}
          condition:
            any of them
        }}
        """
    ).strip()
    return {
        "summary": {"samples": len(records), "shared_tokens": len(common)},
        "findings": [{"rule_name": "auto_generated_demo_rule", "shared_tokens": ", ".join(common) or "demo"}],
        "artifacts": {"yara_rule": yara_rule},
    }


def api_handler(records: list[dict[str, Any]]) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    for record in records:
        path = record.get("path", "/")
        method = record.get("method", "GET")
        auth = record.get("auth", "optional")
        issues = []
        if auth == "none":
            issues.append("missing auth")
        if any(token in path for token in ["swagger", "openapi", "debug", "admin"]):
            issues.append("sensitive endpoint")
        if record.get("response", "").find("version") >= 0:
            issues.append("version disclosure")
        if record.get("headers", {}).get("x-powered-by"):
            issues.append("framework disclosure")
        findings.append(
            {
                "method": method,
                "path": path,
                "issues": ", ".join(issues) or "none",
                "status": record.get("status", 200),
            }
        )
    return {"summary": {"endpoints": len(records), "issues": sum(1 for item in findings if item["issues"] != "none")}, "findings": findings}


def compliance_handler(records: list[dict[str, Any]]) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    control_counts = Counter()
    for record in records:
        control = record.get("control", "n/a")
        control_counts.update([control])
        findings.append(
            {
                "control": control,
                "status": record.get("status", "open"),
                "evidence": record.get("evidence", record.get("finding", "demo"))[:90],
                "framework": record.get("framework", "NIST CSF / ISO 27001"),
            }
        )
    return {"summary": {"controls": len(control_counts), "open": sum(1 for item in findings if item["status"] == "open")}, "findings": findings}


HANDLERS = {
    "keyword": keyword_handler,
    "pattern": pattern_handler,
    "triage": triage_handler,
    "ranking": ranking_handler,
    "anomaly": anomaly_handler,
    "phishing": phishing_handler,
    "malware": malware_handler,
    "yara": yara_handler,
    "api": api_handler,
    "compliance": compliance_handler,
}


def run() -> None:
    parser = argparse.ArgumentParser(description=PROJECT["title"])
    parser.add_argument("--input", help="Optional JSON, CSV, YAML, or text input")
    parser.add_argument("--output", default="output", help="Output directory")
    parser.add_argument("--html", action="store_true", help="Write an HTML report")
    args = parser.parse_args()

    records = load_records(args.input)
    handler = HANDLERS[PROJECT["category"]]
    result = handler(records)
    output_dir = Path(args.output)
    output_dir.mkdir(parents=True, exist_ok=True)

    result_path = output_dir / f"{PROJECT['name']}-results.json"
    write_json(result_path, result)

    if result.get("artifacts"):
        for artifact_name, artifact_content in result["artifacts"].items():
            artifact_path = output_dir / f"{PROJECT['name']}-{artifact_name}"
            if isinstance(artifact_content, str):
                artifact_path.write_text(artifact_content, encoding="utf-8")
            else:
                write_json(artifact_path.with_suffix(".json"), artifact_content)

    html_path = output_dir / f"{PROJECT['name']}-report.html"
    html_path.write_text(render_html(PROJECT["title"], result["summary"], result["findings"]), encoding="utf-8")

    print(f"{PROJECT['title']} complete")
    print(json.dumps(result["summary"], indent=2))
    print(f"JSON: {result_path}")
    print(f"HTML: {html_path}")


if __name__ == "__main__":
    run()
