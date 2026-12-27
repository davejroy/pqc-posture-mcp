# Copyright 2026 The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0
"""Load, chunk and index the skills and documents.

Content layout (SKILLS_CONTENT_DIR, default: the packaged `content/`):

    skills/<name>/SKILL.md     one folder per skill (frontmatter: name, description)
    docs/*.md                  reference documents (optional YAML frontmatter)

Markdown is split at headings (outside fenced code). Search is BM25 over the
sections. Check tables (first column "ID", ids like A1, PQ-01, PQS-14) and the
exception table (E-01..) are parsed into records. Nothing here executes content.
"""

from __future__ import annotations

import hashlib
import logging
import math
import os
import re
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import TypedDict

import yaml

PACKAGE_CONTENT = Path(__file__).parent / "content"
MANIFEST_NAME = "MANIFEST.sha512"
log = logging.getLogger("pqc_skills_mcp.content")
_HEADING = re.compile(r"^(#{1,4})[ \t]+([^\n]+)$")  # NOSONAR - single-line markdown heading match
_FENCE = re.compile(r"^\s*(```|~~~)")
_TOKEN = re.compile(r"[a-z0-9][a-z0-9_.\-]*[a-z0-9]|[a-z0-9]")
_CHECK_ID = re.compile(r"^(?:[A-K]\d{1,2}|PQS?-\d{2}|E-\d{2})$")
STOP = set("the a an and or of to in for on with is are be by as at it this that from use not no".split())


def content_dir() -> Path:
    env = os.environ.get("SKILLS_CONTENT_DIR")
    return Path(env) if env else PACKAGE_CONTENT


def slugify(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")


def tokens(text: str) -> list[str]:
    out: list[str] = []
    for t in _TOKEN.findall(text.lower()):
        if t in STOP:
            continue
        out.append(t)
        if "-" in t or "." in t:
            parts = [p for p in re.split(r"[-.]", t) if p and p not in STOP]
            out.extend(parts)
            out.append("".join(parts))  # ml-kem-1024 also matches mlkem1024
    return out


def split_frontmatter(text: str) -> tuple[dict, str]:
    if text.startswith("---\n"):
        end = text.find("\n---", 4)
        if end != -1:
            try:
                meta = yaml.safe_load(text[4:end]) or {}
            except yaml.YAMLError:
                meta = {}
            body = text[end + 4:].lstrip("\n")
            return (meta if isinstance(meta, dict) else {}), body
    return {}, text


@dataclass
class Section:
    source_kind: str  # skill | doc
    source: str  # skill name or doc slug
    heading: str
    level: int
    path: list[str]
    start: int  # line index of heading (or 0 for preamble)
    end: int  # exclusive: next heading of any level
    end_tree: int  # exclusive: next heading of same or higher level
    text: str = ""


@dataclass
class Document:
    kind: str
    slug: str
    title: str
    file: Path
    meta: dict
    lines: list[str]
    sections: list[Section] = field(default_factory=list)

    @property
    def body(self) -> str:
        return "\n".join(self.lines)


def _sections(kind: str, slug: str, lines: list[str]) -> list[Section]:
    heads: list[tuple[int, int, str]] = []
    in_fence = False
    for i, line in enumerate(lines):
        if _FENCE.match(line):
            in_fence = not in_fence
            continue
        if in_fence:
            continue
        m = _HEADING.match(line)
        if m:
            heads.append((i, len(m.group(1)), m.group(2).strip()))
    out: list[Section] = []
    if not heads or heads[0][0] > 0:
        first = heads[0][0] if heads else len(lines)
        if "\n".join(lines[:first]).strip():
            out.append(Section(kind, slug, "(preamble)", 0, [], 0, first, first))
    stack: list[tuple[int, str]] = []
    for idx, (i, level, title) in enumerate(heads):
        nxt = heads[idx + 1][0] if idx + 1 < len(heads) else len(lines)
        tree_end = len(lines)
        for j, lv, _ in heads[idx + 1:]:
            if lv <= level:
                tree_end = j
                break
        while stack and stack[-1][0] >= level:
            stack.pop()
        stack.append((level, title))
        out.append(Section(kind, slug, title, level, [t for _, t in stack], i, nxt, tree_end))
    for s in out:
        s.text = "\n".join(lines[s.start:s.end]).strip()
    return out


def parse_tables(doc: Document) -> list[dict]:
    """Rows of any table whose first header cell is 'ID' and whose ids look like checks."""
    rows: list[dict] = []
    lines = doc.lines
    i = 0
    while i < len(lines) - 2:
        line = lines[i].strip()
        if line.startswith("|") and re.match(r"^\|\s*ID\s*\|", line) and re.match(r"^\|\s*:?-{3,}", lines[i + 1].strip()):
            headers = [c.strip() for c in line.strip("|").split("|")]
            section = next((s for s in reversed(doc.sections) if s.start <= i), None)
            j = i + 2
            while j < len(lines) and lines[j].strip().startswith("|"):
                cells = [c.strip() for c in lines[j].strip().strip("|").split("|")]
                if cells and _CHECK_ID.match(cells[0]):
                    rec = {headers[k] if k < len(headers) else f"col{k}": cells[k] for k in range(len(cells))}
                    rows.append({"id": cells[0], "fields": rec, "source_kind": doc.kind, "source": doc.slug,
                                 "section": " > ".join(section.path) if section else ""})
                j += 1
            i = j
        else:
            i += 1
    return rows


_STD_REF = re.compile(
    r"\b(?:SP\s*800-\d+(?:-\d+)?(?:r\d+)?|FIPS\s*\d+(?:-\d+)?|RFC\s*\d+|CNSA\s*2\.0|"
    r"OMB\s*M-\d{2}-\d{2}|EO\s*\d{5}|CSF\s*2\.0|CMMC|FedRAMP|OWASP|LLM\d{2}|AST\d{2}|"
    r"(?:AC|AU|CA|CM|CP|IA|IR|PL|PM|RA|SA|SC|SI|SR)-\d+(?:\(\d+\))?)\b",
    re.I,
)
_TOOL_REF = re.compile(r"\b(?:pqc|skills|zt)_[a-z0-9_]+\b")
_ID_REF = re.compile(r"\b(?:[A-K]\d{1,2}|PQS?-\d{2}|E-\d{2})\b")


class Bm25:
    """Hybrid retriever: BM25 + one-hop entity-graph score spreading + weighted rank fusion.

    The graph step is a single, undamped section -> entity -> section propagation seeded by the top
    BM25 hits (a PageRank-inspired heuristic, not an iterated Personalized PageRank). Final scores are
    a weighted Reciprocal Rank Fusion (BM25 weight 1.0, graph weight 0.45, k = 60) plus a small BM25
    tie-break term, so the ordering is close to, but not exactly, pure RRF.
    """

    def __init__(self, sections: list[Section], k1: float = 1.5, b: float = 0.75) -> None:
        self.sections = sections
        self.k1, self.b = k1, b
        self.tf: list[Counter] = []
        df: Counter = Counter()
        self.sec_entities: list[set[str]] = []
        self.entity_to_secs: dict[str, list[int]] = {}
        self.sec_meta: list[dict[str, list[str]]] = []

        for idx, s in enumerate(sections):
            toks = tokens(s.text) + tokens(" ".join(s.path)) * 2  # headings weigh double
            c = Counter(toks)
            self.tf.append(c)
            df.update(c.keys())
            stds = sorted({re.sub(r"\s+", " ", m.group(0).upper()) for m in _STD_REF.finditer(s.text)})[:12]
            checks = sorted({m.group(0).upper() for m in _ID_REF.finditer(s.text)})[:12]
            tools = sorted({m.group(0).lower() for m in _TOOL_REF.finditer(s.text)})[:10]
            self.sec_meta.append({"standards": stds, "checks": checks, "tools": tools})
            ents = {f"std:{x}" for x in stds} | {f"chk:{x}" for x in checks} | {f"tool:{x}" for x in tools}
            self.sec_entities.append(ents)
            for e in ents:
                self.entity_to_secs.setdefault(e, []).append(idx)

        self.lens = [sum(c.values()) for c in self.tf]
        self.avg = (sum(self.lens) / len(self.lens)) if self.lens else 1.0
        n = len(sections)
        self.idf = {t: math.log(1 + (n - d + 0.5) / (d + 0.5)) for t, d in df.items()}

    def metadata_for(self, sec: Section) -> dict[str, list[str]]:
        try:
            idx = self.sections.index(sec)
            return self.sec_meta[idx]
        except ValueError:
            return {"standards": [], "checks": [], "tools": []}

    def search(self, query: str, limit: int = 8, where=None) -> list[tuple[float, Section]]:
        q = list(dict.fromkeys(tokens(query)))
        bm25_scores: dict[int, float] = {}
        for i, s in enumerate(self.sections):
            if where and not where(s):
                continue
            tf, ln = self.tf[i], self.lens[i]
            score = 0.0
            for t in q:
                f = tf.get(t)
                if f:
                    score += self.idf[t] * f * (self.k1 + 1) / (f + self.k1 * (1 - self.b + self.b * ln / self.avg))
            if score > 0:
                bm25_scores[i] = score
        if not bm25_scores:
            return []

        bm25_ranked = sorted(bm25_scores.items(), key=lambda x: -x[1])
        # One-hop spread over the bipartite Section <-> Entity (Standards/Checks/Tools) graph:
        # top-10 BM25 mass -> shared entities -> neighbouring sections (single undamped step)
        seed_mass = sum(sc for _, sc in bm25_ranked[:10]) or 1.0
        ppr: dict[int, float] = {}
        ent_mass: dict[str, float] = {}
        for idx, sc in bm25_ranked[:10]:
            w = sc / seed_mass
            ents = self.sec_entities[idx]
            if ents:
                share = w / len(ents)
                for e in ents:
                    ent_mass[e] = ent_mass.get(e, 0.0) + share
        for e, m in ent_mass.items():
            nbrs = self.entity_to_secs.get(e, ())
            if nbrs:
                share = m / len(nbrs)
                for idx in nbrs:
                    if where and not where(self.sections[idx]):
                        continue
                    ppr[idx] = ppr.get(idx, 0.0) + share

        # Weighted Reciprocal Rank Fusion (k=60): BM25 rank (weight 1.0) + graph-spread rank (weight 0.45)
        k_rrf = 60.0
        bm25_rank = {idx: r for r, (idx, _) in enumerate(bm25_ranked, 1)}
        ppr_ranked = sorted(ppr.items(), key=lambda x: -x[1])
        ppr_rank = {idx: r for r, (idx, _) in enumerate(ppr_ranked, 1)}
        candidates = set(bm25_rank) | {idx for idx, _ in ppr_ranked[:limit * 2]}

        fused: list[tuple[float, Section]] = []
        for idx in candidates:
            r_b = bm25_rank.get(idx)
            r_p = ppr_rank.get(idx)
            rrf = (1.0 / (k_rrf + r_b) if r_b else 0.0) + (0.45 / (k_rrf + r_p) if r_p else 0.0)
            # Scaled RRF plus a 0.15 * BM25 tie-break term (ordering can differ slightly from pure RRF)
            fused.append((rrf * 100.0 + bm25_scores.get(idx, 0.0) * 0.15, self.sections[idx]))
        fused.sort(key=lambda x: -x[0])
        return fused[:limit]


def snippet(text: str, query: str, width: int = 320) -> str:
    q = [t for t in tokens(query) if len(t) > 2]
    low = text.lower()
    pos = min((low.find(t) for t in q if low.find(t) >= 0), default=0)
    start = max(0, pos - width // 3)
    out = text[start:start + width].replace("\n", " ")
    return ("..." if start else "") + out + ("..." if start + width < len(text) else "")


def sha512_file(path: Path) -> str:
    h = hashlib.sha512()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def build_manifest(root: Path) -> list[tuple[str, str]]:
    """(sha512, relative path) for every content file, sha512sum-compatible order."""
    files = sorted(p for p in root.rglob("*") if p.is_file() and p.name != MANIFEST_NAME and not p.name.endswith(".sig"))
    return [(sha512_file(p), p.relative_to(root).as_posix()) for p in files]


def verify_manifest(root: Path) -> tuple[bool | None, list[str]]:
    """Compare content files with MANIFEST.sha512 (`sha512sum` format). None = no manifest."""
    mf = root / MANIFEST_NAME
    if not mf.exists():
        return None, ["no MANIFEST.sha512"]
    want: dict[str, str] = {}
    for line in mf.read_text(encoding="utf-8").splitlines():
        if line.strip():
            digest, _, rel = line.partition("  ")
            want[rel.strip()] = digest.strip()
    have = dict((rel, d) for d, rel in build_manifest(root))
    problems = [f"changed: {r}" for r in want if r in have and have[r] != want[r]]
    problems += [f"missing: {r}" for r in want if r not in have]
    problems += [f"unlisted: {r}" for r in have if r not in want]
    return (not problems), problems


class ManifestStatus(TypedDict):
    verified: bool | None
    problems: list[str]


class Library:
    """All skills and docs, with sections, checks, exceptions and a search index."""

    manifest_status: ManifestStatus

    def __init__(self, root: Path | None = None) -> None:
        self.root = root or content_dir()
        self._stamp: float | None = None
        self.load()

    def _mtime(self) -> float:
        stamps = [p.stat().st_mtime for p in self.root.rglob("*.md")]
        return max(stamps) if stamps else 0.0

    def refresh_if_changed(self) -> None:
        if os.environ.get("SKILLS_RELOAD") == "1" and self._mtime() != self._stamp:
            self.load()

    def load(self) -> None:
        ok, problems = verify_manifest(self.root)
        self.manifest_status = {"verified": ok, "problems": problems[:20]}
        if ok is False:
            if os.environ.get("SKILLS_REQUIRE_MANIFEST") == "1":
                raise RuntimeError(f"content does not match {MANIFEST_NAME}: {problems[:5]}")
            log.warning("content does not match %s: %s", MANIFEST_NAME, problems[:5])
        self.skills: dict[str, Document] = {}
        self.docs: dict[str, Document] = {}
        for f in sorted((self.root / "skills").glob("*/SKILL.md")):
            meta, body = split_frontmatter(f.read_text(encoding="utf-8"))
            name = str(meta.get("name") or f.parent.name)
            lines = body.splitlines()
            title = next((ln[2:].strip() for ln in lines if ln.startswith("# ")), name)
            d = Document("skill", name, title, f, meta, lines)
            d.sections = _sections("skill", name, lines)
            self.skills[name] = d
        for f in sorted((self.root / "docs").glob("*.md")):
            meta, body = split_frontmatter(f.read_text(encoding="utf-8"))
            slug = slugify(f.stem)
            lines = body.splitlines()
            title = str(meta.get("title") or next((ln[2:].strip() for ln in lines if ln.startswith("# ")), f.stem))
            d = Document("doc", slug, title, f, meta, lines)
            d.sections = _sections("doc", slug, lines)
            self.docs[slug] = d
        everything = list(self.skills.values()) + list(self.docs.values())
        self.sections = [s for d in everything for s in d.sections]
        self.index = Bm25(self.sections)
        rows = [r for d in everything for r in parse_tables(d)]
        self.checks = [r for r in rows if not r["id"].startswith("E-")]
        self.exceptions = [r for r in rows if r["id"].startswith("E-")]
        self._stamp = self._mtime()

    # lookups -------------------------------------------------------------
    def find_doc(self, ref: str) -> Document | None:
        key = slugify(ref)
        if key in self.docs:
            return self.docs[key]
        if ref in self.skills:
            return self.skills[ref]
        hits = [d for s, d in self.docs.items() if key and key in s]
        return hits[0] if len(hits) == 1 else None

    def doc_matches(self, ref: str) -> list[str]:
        key = slugify(ref)
        return [s for s in self.docs if key and key in s]

    @staticmethod
    def find_section(doc: Document, heading: str) -> list[Section]:
        want = slugify(heading)
        exact = [s for s in doc.sections if slugify(s.heading) == want]
        if exact:
            return exact
        starts = [s for s in doc.sections if slugify(s.heading).startswith(want)]
        if starts:
            return starts
        return [s for s in doc.sections if want and want in slugify(s.heading)]

    def section_text(self, doc: Document, sec: Section, include_subsections: bool = True) -> str:
        end = sec.end_tree if include_subsections else sec.end
        return "\n".join(doc.lines[sec.start:end]).strip()

    @staticmethod
    def outline(doc: Document) -> list[str]:
        return [("  " * max(0, s.level - 1)) + s.heading for s in doc.sections if s.level > 0]

    def code_block_after(self, doc: Document, locator: str) -> str | None:
        """First fenced block after a heading or label line matching `locator`."""
        want = locator.strip().lower()
        for i, line in enumerate(doc.lines):
            text = line.strip().lstrip("#").strip().rstrip(":").lower()
            if text == want:
                for j in range(i + 1, min(i + 6, len(doc.lines))):
                    if _FENCE.match(doc.lines[j]):
                        k = j + 1
                        while k < len(doc.lines) and not _FENCE.match(doc.lines[k]):
                            k += 1
                        return "\n".join(doc.lines[j + 1:k])
        return None
