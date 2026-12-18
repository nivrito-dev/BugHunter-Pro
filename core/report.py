"""Structured findings + JSON/Markdown report export."""
import json, os, html
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone

SEVERITIES = ("critical", "high", "medium", "low", "info")

@dataclass
class Finding:
    title: str
    severity: str
    target: str
    evidence: str = ""
    recommendation: str = ""
    def __post_init__(self):
        self.severity = self.severity.lower()
        if self.severity not in SEVERITIES:
            raise ValueError("Bad severity: " + self.severity)

@dataclass
class Report:
    target: str
    findings: list = field(default_factory=list)
    created: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    def add(self, title, severity, evidence="", recommendation=""):
        f = Finding(title, severity, self.target, evidence, recommendation)
        self.findings.append(f)
        return f
    def summary(self):
        return {s: sum(1 for f in self.findings if f.severity == s) for s in SEVERITIES}
    def save(self, folder="reports"):
        os.makedirs(folder, exist_ok=True)
        stamp = datetime.now().strftime("%Y%m%d_%H%M%S_%f")
        base = os.path.join(folder, f"{self.target}_{stamp}")
        data = {"target": self.target, "created": self.created,
                "summary": self.summary(),
                "findings": [asdict(f) for f in self.findings]}
        with open(base + ".json", "w") as fh:
            json.dump(data, fh, indent=2)
        lines = [f"# BugHunter-Pro Report: {self.target}", "",
                 f"Created: {self.created}", "",
                 "Summary: " + ", ".join(f"{k}={v}" for k, v in self.summary().items() if v), ""]
        for f in sorted(self.findings, key=lambda x: SEVERITIES.index(x.severity)):
            lines += [f"## [{f.severity.upper()}] {f.title}",
                      f"- Evidence: {f.evidence or 'n/a'}",
                      f"- Fix: {f.recommendation or 'n/a'}", ""]
        with open(base + ".md", "w") as fh:
            fh.write("\n".join(lines))
        colors = {"critical": "#ff1744", "high": "#ff5722", "medium": "#ffc107",
                  "low": "#03a9f4", "info": "#9e9e9e"}
        rows = ""
        for f in sorted(self.findings, key=lambda x: SEVERITIES.index(x.severity)):
            c = colors[f.severity]
            rows += (f'<div class="card" style="border-left:5px solid {c}">'
                     f'<h3 style="color:{c}">[{f.severity.upper()}] {html.escape(f.title)}</h3>'
                     f'<p><b>Evidence:</b> {html.escape(f.evidence or "n/a")}</p>'
                     f'<p><b>Fix:</b> {html.escape(f.recommendation or "n/a")}</p></div>')
        if not rows:
            rows = '<div class="card"><h3>No findings</h3></div>'
        summary = " ".join(f'<span class="badge" style="background:{colors[k]}">{k}: {v}</span>'
                           for k, v in self.summary().items() if v)
        page = f"""<!DOCTYPE html><html><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>BugHunter-Pro Report: {html.escape(self.target)}</title>
<style>body{{background:#0d1117;color:#e6edf3;font-family:sans-serif;margin:20px}}
.card{{background:#161b22;border-radius:8px;padding:12px 16px;margin:12px 0}}
.badge{{color:#000;border-radius:12px;padding:2px 10px;margin-right:6px;font-weight:bold}}</style>
</head><body><h1>BugHunter-Pro Report</h1>
<p><b>Target:</b> {html.escape(self.target)}<br><b>Created:</b> {self.created}</p>
<p>{summary}</p>{rows}</body></html>"""
        with open(base + ".html", "w") as fh:
            fh.write(page)
        return base + ".json", base + ".md"
