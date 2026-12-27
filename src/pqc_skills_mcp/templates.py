# Copyright 2026 The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0
"""Fill the output templates that live inside the skills.

Templates are read from the skill files at load time (so editing a skill updates
the template). Field names are matched loosely: "source" matches the column
"Source (alias/IP)". Values that look like secrets are refused.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from pqc_mcp_common.secrets import contains_secret
from pqc_skills_mcp.content import Library

# name -> (skill, locator line, style, description)
SPECS: dict[str, tuple[str, str, str, str]] = {
    "build_card": ("quantum-safe-builder", "Build card template", "table-form", "One component build card"),
    "decision_record": ("zt-network-architect", "Design decision record", "form", "Network design decision record"),
    "flow_register_row": ("zt-network-architect", "Flow register row", "row", "Authorized-flow register row"),
    "npe_register_row": ("zt-network-architect", "Non-person identity register row", "row", "Agent/service identity register row"),
    "change_step": ("zt-network-architect", "Change step", "form", "One approved change step (pre-fill, human clicks)"),
    "house_standard_row": ("pqc-readiness", "House standard row", "row", "House crypto standard row"),
    "cbom_row": ("pqc-readiness", "CBOM row", "row", "CBOM register row (markdown)"),
    "exception_row": ("pqc-readiness", "Exception row", "row", "Numbered exception row"),
    "finding_row": ("pqc-readiness", "Finding", "row", "PQC finding row"),
    "assessment_report": ("zt-network-assessor", "Phase 5: Report (plain .md unless asked otherwise)", "form", "Assessment report skeleton"),
}
FIREWALL_DESC = "{src} -> {dst} {proto_port} | {purpose} | {owner} | {date} | review {review}"
FIREWALL_FIELDS = ["src", "dst", "proto_port", "purpose", "owner", "date", "review"]


class TemplateError(ValueError):
    pass


def _norm(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "", text.lower())


@dataclass
class Template:
    name: str
    skill: str
    style: str
    description: str
    body: str

    def fields(self) -> list[str]:
        if self.style == "inline":
            return list(FIREWALL_FIELDS)
        if self.style == "row":
            return [c.strip() for c in self.body.strip().strip("|").split("|")]
        if self.style == "table-form":
            out = []
            for line in self.body.splitlines()[3:]:
                cells = [c.strip() for c in line.strip().strip("|").split("|")]
                if cells and cells[0]:
                    out.append(cells[0])
            return out
        return [ln.split(":", 1)[0].strip() for ln in self.body.splitlines() if ":" in ln and not ln.startswith("|")]


def load_templates(lib: Library) -> dict[str, Template]:
    out: dict[str, Template] = {}
    for name, (skill, locator, style, desc) in SPECS.items():
        doc = lib.skills.get(skill)
        body = lib.code_block_after(doc, locator) if doc else None
        if body:
            out[name] = Template(name, skill, style, desc, body)
    out["firewall_rule_description"] = Template(
        "firewall_rule_description", "zt-network-architect", "inline",
        "Firewall rule description string", FIREWALL_DESC)
    return out


def _match(fields: list[str], given: dict[str, str]) -> dict[str, str]:
    """Map user keys to template field labels; raise on unknown keys."""
    mapped: dict[str, str] = {}
    unknown = []
    for key, value in given.items():
        k = _norm(key)
        hit = next((f for f in fields if _norm(f) == k), None) or next((f for f in fields if _norm(f).startswith(k)), None)
        if hit is None or not k:
            unknown.append(key)
        else:
            mapped[hit] = str(value)
    if unknown:
        raise TemplateError(f"unknown field(s) {unknown}; fields: {fields}")
    return mapped


def _placeholders(body: str, given: dict[str, str]) -> tuple[str, dict[str, str]]:
    """Fill <placeholder> tokens (e.g. <component>, <environment>, <date>) from matching keys."""
    rest = dict(given)
    for key in list(rest):
        pat = re.compile(r"<\s*" + re.escape(key) + r"\s*>", re.I)
        if pat.search(body):
            value = str(rest.pop(key)).replace("\n", " ")
            def literal_replacement(_match: re.Match[str], replacement: str = value) -> str:
                return replacement

            body = pat.sub(literal_replacement, body)  # literal value: re.sub would read backreferences in a plain string
    if "date" in rest and "(date, owner)" in body:
        body = body.replace("(date, owner)", f"({rest.pop('date')}, {rest.pop('owner', '')})".replace(", )", ")"))
    return body, rest


def render(tpl: Template, given: dict[str, str]) -> str:
    for v in given.values():
        if contains_secret(f"x = {v}") or contains_secret(str(v)):
            raise TemplateError("a value looks like a secret; templates take secret-manager paths, never secret values")
    if tpl.style == "inline":
        missing = [f for f in FIREWALL_FIELDS if f not in given]
        if missing:
            raise TemplateError(f"missing field(s) {missing}; fields: {FIREWALL_FIELDS}")
        extra = [k for k in given if k not in FIREWALL_FIELDS]
        if extra:
            raise TemplateError(f"unknown field(s) {extra}; fields: {FIREWALL_FIELDS}")
        rendered = FIREWALL_DESC.format(**{k: str(v).replace("|", "/") for k, v in given.items()})
        return rendered
    body, given = _placeholders(tpl.body, given)
    tpl = Template(tpl.name, tpl.skill, tpl.style, tpl.description, body)
    fields = tpl.fields()
    vals = _match(fields, given)
    def cell(s: str) -> str:
        return s.replace("|", "\\|").replace("\n", " ")
    if tpl.style == "row":
        header = tpl.body.strip()
        sep = "|" + "|".join("---" for _ in fields) + "|"
        row = "| " + " | ".join(cell(vals.get(f, "")) for f in fields) + " |"
        return "\n".join([header, sep, row])
    if tpl.style == "table-form":
        lines = tpl.body.splitlines()
        table_lines = lines[:3]
        for line in lines[3:]:
            cells = [c.strip() for c in line.strip().strip("|").split("|")]
            label = cells[0] if cells else ""
            table_lines.append(f"| {label} | {cell(vals.get(label, ''))} |" if label else line)
        return "\n".join(table_lines)
    output_lines: list[str] = []
    for line in tpl.body.splitlines():
        if ":" in line and not line.startswith("|"):
            label, _ = line.split(":", 1)
            value = vals.get(label.strip())
            output_lines.append(f"{label}: {value}" if value is not None else line)
        else:
            output_lines.append(line)
    return "\n".join(output_lines)
