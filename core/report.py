"""Structured findings + JSON/Markdown report export."""
import json, os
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
        return base + ".json", base + ".md"
