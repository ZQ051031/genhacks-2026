"""Shared Markdown and JSON views of a review session."""

import json
import re
from pathlib import Path

from .scanner import SEVERITIES

FIELDS = ("id", "path", "line", "snippet", "severity", "category", "why", "patch", "redacted", "status")


def summary(state):
    return {level: sum(item["severity"] == level for item in state["findings"]) for level in SEVERITIES}


def summary_text(state):
    levels = " · ".join(f"{level}: {count}" for level, count in summary(state).items())
    languages = state.get("languages", {"Python": state["scanned"]})
    label = next(iter(languages)) if len(languages) == 1 else "source"
    return f"{state['scanned']} {label} file(s) analyzed · {len(state['findings'])} finding(s) · {levels}"


def result(state):
    return {
        "source": state["source"], "workspace": state["root"], "files_scanned": state["scanned"],
        "summary": summary(state), "warnings": state["warnings"],
        "findings": [{**{key: item[key] for key in FIELDS},
                      **({"draft_note": item["draft_note"]} if "draft_note" in item else {})}
                     for item in state["findings"]],
    }


def fenced(content, language=""):
    length = max((len(run) for run in re.findall(r"`+", content)), default=0) + 1
    delimiter = "`" * max(length, 3)
    content = content.removesuffix("\n")
    return f"{delimiter}{language}\n{content}\n{delimiter}\n"


def render(state, fmt):
    data = result(state)
    if fmt == "json":
        return json.dumps(data, ensure_ascii=False, indent=2) + "\n"
    lines = ["# PatchPilot review", "", summary_text(state), "", "Workspace:", "",
             fenced(data["workspace"])]
    if data["warnings"]:
        lines.extend(["## Scan warnings", "", fenced("\n".join(data["warnings"]))])
    for item in data["findings"]:
        suffix = Path(item["path"]).suffix.lower()
        language = "python" if suffix == ".py" else ("typescript" if suffix in {".ts", ".tsx"} else "javascript")
        lines.extend([
            f"## {item['id']} · {item['severity']} · {item['category']}",
            "",
            f"Status: **{item['status']}**",
            "",
            fenced(f"{item['path']}:{item['line']}"),
            item["why"],
            "",
            fenced(item["snippet"], language),
        ])
        if not item["patch"]:
            lines.append(f"**No patch draft:** {item['draft_note']}\n")
            continue
        if note := item.get("draft_note"):
            lines.extend([note, ""])
        if item["redacted"]:
            lines.extend(["Credential removal lines are redacted; PatchPilot verifies the original file before editing.", ""])
        lines.append(fenced(item["patch"], "diff"))
    return "\n".join(lines) + "\n"
