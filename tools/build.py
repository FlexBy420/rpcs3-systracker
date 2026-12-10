#!/usr/bin/env python3
import argparse
import hashlib
import io
import json
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timezone
from html import escape
from pathlib import Path
from string import Template

ROOT = Path(__file__).resolve().parent.parent
REPO_URL = "https://github.com/RPCS3/rpcs3"

IMPLEMENTED = "implemented"
PARTIAL = "partial"
STUB = "stub"
MISSING = "missing"
UNUSED = "unused"

CELL = Path("rpcs3") / "Emu" / "Cell"
NID_SUFFIX = bytes.fromhex("6759659904250490566427499489741A")


def generate_nid(name: str) -> str:
    digest = hashlib.sha1(name.encode() + NID_SUFFIX).digest()
    return f"{int.from_bytes(digest[:4], 'little'):08X}"


@dataclass
class Definition:
    name: str
    path: str
    line: int
    body: str


@dataclass
class Syscall:
    number: int
    name: str
    status: str
    flags: list[str] = field(default_factory=list)
    definition: Definition | None = None


@dataclass
class Registration:
    module: str
    nid: str
    name: str
    symbol: str
    is_variable: bool
    path: str
    line: int
    flags: list[str] = field(default_factory=list)
    status: str = IMPLEMENTED
    definition: Definition | None = None


_TOKEN_RE = re.compile(r'//[^\n]*|/\*.*?\*/|R"(\w*)\(.*?\)\1"|"(?:\\.|[^"\\\n])*"|\'(?:\\.|[^\'\\\n])*\'', re.S)


def strip_code(text: str) -> str:
    def blank(match: re.Match) -> str:
        token = match[0]
        if token.startswith(("/", "R")):
            return re.sub(r"[^\n]", " ", token)
        return token[0] + " " * (len(token) - 2) + token[-1]
    return _TOKEN_RE.sub(blank, text)


def match_bracket(text: str, start: int, open_ch: str, close_ch: str) -> int:
    depth = 0
    for i in range(start, len(text)):
        if text[i] == open_ch:
            depth += 1
        elif text[i] == close_ch:
            depth -= 1
            if depth == 0:
                return i + 1
    return len(text)


_DEF_RE = re.compile(r"^[A-Za-z_][^;{}=()#]*?\b(\w+)\s*\(", re.M)
_TAIL_RE = re.compile(r"\s*(?:const\b|noexcept\b|override\b|->\s*[\w:<>,\s\*&]+?(?=\{))*\s*")
_ALIAS_RE = re.compile(r"\bconstexpr\s+auto\s+(\w+)\s*=\s*(\w+)\s*;")


def index_definitions(root: Path, folders: list[Path]) -> dict[str, list[Definition]]:
    index: dict[str, list[Definition]] = {}
    aliases: dict[str, str] = {}
    for folder in folders:
        for path in sorted((root / folder).rglob("*.[ch]*")):
            code = strip_code(path.read_text(encoding="utf-8", errors="replace"))
            rel = path.relative_to(root).as_posix()
            aliases.update(_ALIAS_RE.findall(code))
            if path.suffix != ".cpp":
                continue
            for match in _DEF_RE.finditer(code):
                params_end = match_bracket(code, match.end() - 1, "(", ")")
                tail = _TAIL_RE.match(code, params_end)
                brace = tail.end() if tail else params_end
                if brace >= len(code) or code[brace] != "{":
                    continue
                body = code[brace:match_bracket(code, brace, "{", "}")]
                line = code.count("\n", 0, match.start()) + 1
                index.setdefault(match[1], []).append(Definition(match[1], rel, line, body))
    for alias, target in aliases.items():
        if alias not in index and target in index:
            index[alias] = index[target]
    return index


def pick_definition(index, name: str, prefer: str) -> Definition | None:
    candidates = index.get(name, [])
    for definition in candidates:
        if definition.path == prefer:
            return definition
    for definition in candidates:
        if definition.path.startswith(prefer.rsplit("/", 1)[0]):
            return definition
    return candidates[0] if candidates else None


_LOG_RE = re.compile(r"\b\w+\.(?:todo|fixme|warning|notice|trace|error|fatal|success|always)\s*\(|\bUNIMPLEMENTED_FUNC\s*\(")
_TODO_RE = re.compile(r"\.(?:todo|fixme)\s*\(|\bUNIMPLEMENTED_FUNC\s*\(")
_TRIVIAL_RETURN_RE = re.compile(r"\breturn\s*(?:[\w:]+|\{\s*\}|not_an_error\s*\(\s*[\w:]+\s*\))?\s*;")


def classify(body: str) -> str:
    if not _TODO_RE.search(body):
        return IMPLEMENTED
    rest = body[1:-1]
    while match := _LOG_RE.search(rest):
        end = match_bracket(rest, match.end() - 1, "(", ")")
        rest = rest[:match.start()] + rest[end:]
    rest = _TRIVIAL_RETURN_RE.sub("", rest)
    rest = re.sub(r"[\s;]+", "", rest)
    return STUB if not rest else PARTIAL


_SYSC_ENTRY_RE = re.compile(r"\b(BIND_SYSC|NULL_FUNC)\s*\(\s*(\w+)\s*\)|\b(null_func|uns_func)\b")
_SYSC_FLAGS_RE = re.compile(r"\(0x[0-9A-Fa-f]+\)\s*(.*)$")


def scan_syscalls(root: Path, index) -> list[Syscall]:
    lv2 = root / CELL / "lv2" / "lv2.cpp"
    text = lv2.read_text(encoding="utf-8", errors="replace")
    start = text.index("{", text.index("g_ppu_syscall_table"))
    end = match_bracket(text, start, "{", "}")
    prefer = (CELL / "lv2" / "lv2.cpp").as_posix()

    syscalls = []
    for raw_line in text[start + 1:end - 1].splitlines():
        code, _, comment = raw_line.partition("//")
        entries = list(_SYSC_ENTRY_RE.finditer(code))
        flags = []
        if len(entries) == 1 and (m := _SYSC_FLAGS_RE.search(comment)):
            flags = [f for f in m[1].split() if f.isupper() and f.isalpha()]
        for entry in entries:
            number = len(syscalls)
            if entry[1] == "BIND_SYSC":
                definition = pick_definition(index, entry[2], prefer)
                status = classify(definition.body) if definition else IMPLEMENTED
                syscalls.append(Syscall(number, entry[2], status, flags, definition))
            elif entry[1] == "NULL_FUNC":
                syscalls.append(Syscall(number, entry[2], MISSING, flags))
            else:
                status = UNUSED if entry[3] == "uns_func" else MISSING
                syscalls.append(Syscall(number, "", status, flags))
    if len(syscalls) != 1024:
        raise RuntimeError(f"expected 1024 syscall entries, parsed {len(syscalls)}")
    return syscalls


_REG_RE = re.compile(r"\bREG_(FUNC|FNID|VAR|VNID)\s*\(\s*(\w+)\s*,\s*([^,()]+?)\s*(?:,\s*(\w+)\s*)?\)((?:\s*\.\s*flag\s*\([^)]*\))*)")


def scan_registrations(root: Path, index) -> list[Registration]:
    registrations = []
    for path in sorted((root / CELL / "Modules").glob("*.cpp")):
        raw = path.read_text(encoding="utf-8", errors="replace")
        code = strip_code(raw)
        rel = path.relative_to(root).as_posix()
        for match in _REG_RE.finditer(code):
            kind, module, arg, symbol, flag_text = match.groups()
            arg = raw[match.start(3):match.end(3)].strip()
            if kind in ("FUNC", "VAR"):
                symbol, name, nid = arg, arg, generate_nid(arg)
            elif arg.startswith('"'):
                name = arg.strip('"')
                nid = generate_nid(name)
            else:
                name, nid = symbol, f"{int(arg, 0):08X}"
            flags = re.findall(r"MFF_(\w+)", raw[match.start(5):match.end(5)])
            is_variable = kind in ("VAR", "VNID")
            registration = Registration(module, nid, name, symbol, is_variable, rel,
                                        code.count("\n", 0, match.start()) + 1, flags)
            if not is_variable:
                registration.definition = pick_definition(index, symbol, rel)
                if registration.definition:
                    registration.status = classify(registration.definition.body)
            registrations.append(registration)
    return registrations


def scan_prx_list(root: Path) -> dict[str, bool]:
    text = (root / CELL / "lv2" / "sys_prx.cpp").read_text(encoding="utf-8", errors="replace")
    start = text.index("{", text.index("g_prx_list"))
    body = text[start:match_bracket(text, start, "{", "}")]
    return {name.rsplit("/", 1)[-1]: value == "1"
            for name, value in re.findall(r'\{\s*"([^"]+)"\s*,\s*([01])\s*\}', body)}


def scan_known_nids(root: Path) -> dict[str, str]:
    text = (root / CELL / "PPUFunction.cpp").read_text(encoding="utf-8", errors="replace")
    return {nid.upper().rjust(8, "0"): name
            for nid, name in re.findall(r'case 0x([0-9A-Fa-f]+):\s*return\s*"([^"]+)"', text)}


def git_revision(root: Path, ref: str = "HEAD") -> tuple[str, str]:
    try:
        out = subprocess.run(["git", "-C", str(root), "log", "-1", "--format=%H %cs", ref, "--"],
                             capture_output=True, text=True, check=True).stdout.split()
        return out[0], out[1]
    except (OSError, subprocess.CalledProcessError, IndexError):
        return "", ""


@dataclass
class Rpcs3Source:
    commit: str
    date: str
    syscalls: list[Syscall]
    registrations: list[Registration]
    prx_hle: dict[str, bool]
    known_nids: dict[str, str]


def export_ref(root: Path, ref: str, target: Path) -> None:
    archive = subprocess.run(["git", "-C", str(root), "archive", "--format=tar", ref, CELL.as_posix()],
                             capture_output=True, check=True).stdout
    with tarfile.open(fileobj=io.BytesIO(archive)) as tar:
        tar.extractall(target, filter="data")


def scan(root: Path, ref: str | None = None) -> Rpcs3Source:
    commit, date = git_revision(root, ref or "HEAD")
    if ref:
        with tempfile.TemporaryDirectory() as tmp:
            export_ref(root, ref, Path(tmp))
            return scan_tree(Path(tmp), commit, date)
    return scan_tree(root, commit, date)


def scan_tree(root: Path, commit: str, date: str) -> Rpcs3Source:
    index = index_definitions(root, [CELL / "Modules", CELL / "lv2"])
    return Rpcs3Source(
        commit=commit,
        date=date,
        syscalls=scan_syscalls(root, index),
        registrations=scan_registrations(root, index),
        prx_hle=scan_prx_list(root),
        known_nids=scan_known_nids(root),
    )

STATUS_LABELS = {
    IMPLEMENTED: "Implemented",
    PARTIAL: "Partial",
    STUB: "Stub",
    MISSING: "Missing",
    UNUSED: "Unused",
}
TRACKED = (IMPLEMENTED, PARTIAL, STUB, MISSING)

MODE_HLE = "HLE"
MODE_LLE = "LLE"
MODE_LLE_ONLY = "LLE only"
MODE_HLE_ONLY = "HLE only"
MODE_NOTES = {
    MODE_HLE: "RPCS3 uses its own implementation by default",
    MODE_LLE: "the firmware module is loaded by default (HLE code exists)",
    MODE_LLE_ONLY: "no HLE implementation, the firmware module is always loaded",
    MODE_HLE_ONLY: "implemented in RPCS3 only, not exported by a firmware PRX",
}

TABS = [
    ("index.html", "Overview"),
    ("syscalls.html", "LV2 Syscalls"),
    ("libraries.html", "Libraries"),
    ("prx.html", "Firmware PRX"),
    ("nids.html", "NIDs"),
    ("firmware.html", "Firmware"),
]

FW_TYPE_NOTES = {
    "CEX": "retail consoles",
    "DEX": "debug consoles (development and test kits)",
    "DECR": "reference tool (DECR-1000)",
    "SEX": "shop demo units (target shop, \"Promotion\" builds)",
    "GEX": "arcade boards (target arcade)",
    "AVTOOL": "AV test tool (target qabdp)",
}
FW_TYPE_ORDER = ["CEX", "DEX", "DECR", "SEX", "GEX", "AVTOOL"]


def version_key(text: str) -> tuple:
    return tuple(int(x) for x in re.findall(r"\d+", text))


class Firmware:
    def __init__(self, data: dict):
        self.data = data
        self.id = data["id"]
        self.type = data["type"]
        self.label = data["label"]
        self.version_txt = data.get("version") or self.label
        self.version = (re.match(r"\d+\.\d+", self.version_txt) or [self.label])[0]
        self.slug = re.sub(r"[^\w.-]", "_", self.id)
        self.prev: Firmware | None = None
        self.next: Firmware | None = None
        upl = data.get("upl", {})
        version_txt = data.get("dev_flash", {}).get("version_txt", {})
        match = re.match(r"(\d+)(?:,(\d{8}))?", version_txt.get("build", ""))
        self.build = match[1] if match else str(upl.get("build", ""))
        if match and match[2]:
            self.build_date = f"{match[2][:4]}-{match[2][4:6]}-{match[2][6:]}"
        else:
            upl_pkg = next((p for p in data.get("packages", []) if p["name"].startswith("UPL")), {})
            self.build_date = upl.get("build_date") or upl_pkg.get("timestamp", "")[:10]
        self.product = version_txt.get("target", "").partition(":")[2] or upl.get("product", "")

    @property
    def key(self) -> tuple:
        return version_key(self.label), self.label

    def exports(self) -> dict[str, tuple[set[str], set[str]]]:
        result: dict[str, tuple[set[str], set[str]]] = {}
        for prx in self.data.get("prx", {}).values():
            for lib, nids in prx["libraries"].items():
                funcs, variables = result.setdefault(lib, (set(), set()))
                funcs.update(nids["functions"])
                variables.update(nids["variables"])
        return result

    @property
    def function_count(self) -> int:
        return sum(len(f) for f, _ in self.exports().values())


def load_catalog(folder: Path) -> dict[str, list[Firmware]]:
    catalog: dict[str, list[Firmware]] = {}
    for path in sorted(folder.glob("*/*.json")) if folder.is_dir() else []:
        fw = Firmware(json.loads(path.read_text(encoding="utf-8")))
        catalog.setdefault(fw.type, []).append(fw)
    for firmwares in catalog.values():
        firmwares.sort(key=lambda f: f.key)
        for prev, cur in zip(firmwares, firmwares[1:]):
            cur.prev, prev.next = prev, cur
    order = {t: i for i, t in enumerate(FW_TYPE_ORDER)}
    return dict(sorted(catalog.items(), key=lambda item: (order.get(item[0], len(order)), item[0])))


def slugify(name: str) -> str:
    return re.sub(r"[^\w.-]", "_", name)


def index_runs(indices: list[int]) -> list[tuple[int, int]]:
    runs = []
    for i in indices:
        if runs and runs[-1][1] == i - 1:
            runs[-1] = (runs[-1][0], i)
        else:
            runs.append((i, i))
    return runs


class ExportHistory:
    def __init__(self, fw_type: str, firmwares: list[Firmware]):
        self.type = fw_type
        self.firmwares = firmwares
        self.nids: dict[str, dict[str, list[int]]] = {}
        self.prx: dict[str, dict[int, str]] = {}
        for index, fw in enumerate(firmwares):
            for prx_name, prx in fw.data.get("prx", {}).items():
                for lib, exports in prx["libraries"].items():
                    per_lib = self.nids.setdefault(lib, {})
                    for nid in exports["functions"] + exports["variables"]:
                        if not per_lib.get(nid) or per_lib[nid][-1] != index:
                            per_lib.setdefault(nid, []).append(index)
                    self.prx.setdefault(lib, {})[index] = f"{prx_name} v{prx['version']}"

    def indices(self, lib: str, nid: str | None = None) -> list[int]:
        if nid is None:
            return sorted(self.prx.get(lib, {}))
        return self.nids.get(lib, {}).get(nid, [])

    def ranges(self, lib: str, nid: str | None = None) -> str:
        last = len(self.firmwares) - 1
        parts = []
        for a, b in index_runs(self.indices(lib, nid)):
            if a == 0 and b == last:
                parts.append("all")
            elif b == last:
                parts.append(f"{self.firmwares[a].label}+")
            elif a == b:
                parts.append(self.firmwares[a].label)
            else:
                parts.append(f"{self.firmwares[a].label} - {self.firmwares[b].label}")
        return ", ".join(parts)

    def events(self, lib: str, nid: str | None = None) -> list[tuple[str, int]]:
        result = []
        for a, b in index_runs(self.indices(lib, nid)):
            result.append(("first" if a == 0 else "added", a))
            if b != len(self.firmwares) - 1:
                result.append(("removed", b + 1))
        return result

    def timeline(self, lib: str) -> list[tuple[int, set[str], set[str], str, str]]:
        present: dict[int, set[str]] = {}
        for nid, indices in self.nids.get(lib, {}).items():
            for i in indices:
                present.setdefault(i, set()).add(nid)
        prx = self.prx.get(lib, {})
        rows = []
        for i in range(len(self.firmwares)):
            before, now = present.get(i - 1, set()), present.get(i, set())
            prx_before, prx_now = prx.get(i - 1, ""), prx.get(i, "")
            if now - before or before - now or (i and prx_before and prx_now and prx_before != prx_now):
                rows.append((i, now - before, before - now, prx_before, prx_now))
        return rows


@dataclass
class Function:
    nid: str
    name: str
    status: str
    is_variable: bool
    in_firmware: bool
    registration: Registration | None = None


@dataclass
class Library:
    name: str
    prx: list[str] = field(default_factory=list)
    hle_default: bool = False
    functions: dict[str, Function] = field(default_factory=dict)

    @property
    def has_hle(self) -> bool:
        return any(f.registration for f in self.functions.values())

    @property
    def mode(self) -> str:
        if not self.prx:
            return MODE_HLE_ONLY
        if not self.has_hle:
            return MODE_LLE_ONLY
        return MODE_HLE if self.hle_default else MODE_LLE

    @property
    def counts(self) -> Counter:
        return Counter(f.status for f in self.functions.values() if not f.is_variable)

    @property
    def variable_count(self) -> int:
        return sum(1 for f in self.functions.values() if f.is_variable)

    @property
    def slug(self) -> str:
        return slugify(self.name)


def load_ghidra(path: Path | None) -> tuple[dict[str, str], dict[int, str]]:
    nids, syscalls = {}, {}
    if not path:
        return nids, syscalls
    for line in (path / "data" / "nids.txt").read_text(encoding="utf-8", errors="replace").splitlines():
        parts = line.split()
        if len(parts) == 2 and parts[0].lower().startswith("0x"):
            nids[f"{int(parts[0], 16):08X}"] = parts[1]
    for line in (path / "data" / "syscall.txt").read_text(encoding="utf-8", errors="replace").splitlines():
        parts = line.split()
        if len(parts) == 2 and parts[0].isdigit():
            syscalls[int(parts[0])] = parts[1]
    return nids, syscalls


def build_libraries(source, firmware: dict, nid_names: dict[str, str]) -> dict[str, Library]:
    libraries: dict[str, Library] = {}
    for prx_name, prx in sorted(firmware["prx"].items()):
        for lib_name, exports in prx["libraries"].items():
            library = libraries.setdefault(lib_name, Library(lib_name))
            library.prx.append(prx_name)
            library.hle_default |= source.prx_hle.get(prx_name, False)
            for key, is_variable in (("functions", False), ("variables", True)):
                for nid in exports[key]:
                    library.functions.setdefault(nid, Function(
                        nid, nid_names.get(nid, ""), MISSING, is_variable, True))

    for reg in source.registrations:
        library = libraries.setdefault(reg.module, Library(reg.module))
        existing = library.functions.get(reg.nid)
        if existing and existing.registration:
            continue
        library.functions[reg.nid] = Function(
            reg.nid, reg.name, reg.status if not reg.is_variable else IMPLEMENTED,
            reg.is_variable, bool(existing), reg)
    return libraries


class Site:
    def __init__(self, output: Path, source, firmware_version: str):
        self.output = output
        self.source = source
        self.firmware = firmware_version
        self.layout = Template((ROOT / "templates" / "layout.html").read_text(encoding="utf-8"))
        self.generated = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    def source_link(self, path: str, line: int) -> str:
        ref = self.source.commit or "master"
        short = path.removeprefix("rpcs3/Emu/Cell/")
        return f'<a class="src" href="{REPO_URL}/blob/{ref}/{escape(path)}#L{line}">{escape(short)}:{line}</a>'

    def write(self, name: str, title: str, heading: str, subheading: str, content: str, active: str) -> None:
        depth = name.count("/")
        root = "../" * depth
        tabs = "\n".join(
            f'    <a class="tab{" on" if href == active else ""}" href="{root}{href}">{label}</a>'
            for href, label in TABS)
        commit = self.source.commit
        page = self.layout.substitute(
            title=escape(title), heading=heading, subheading=subheading, content=content.rstrip(),
            root=root, tabs=tabs, firmware=escape(self.firmware), generated=self.generated,
            commit_url=f"{REPO_URL}/commit/{commit}" if commit else REPO_URL,
            commit_short=commit[:8] or "unknown", commit_date=self.source.date or "unknown date")
        target = self.output / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(page, encoding="utf-8")


def pct(part: int, whole: int) -> str:
    return f"{100 * part / whole:.1f}" if whole else "0.0"


def coverage_text(lib: Library) -> str:
    counts = lib.counts
    total = sum(counts[s] for s in TRACKED)
    if not total:
        return f"{lib.variable_count} var"
    return f"{pct(counts[IMPLEMENTED], total)}% | {total} fn"


def badge(status: str) -> str:
    return f'<span class="st st-{status}">{STATUS_LABELS[status]}</span>'


def mode_badge(mode: str) -> str:
    css = mode.lower().replace(" ", "-")
    return f'<span class="mode mode-{css}" title="{MODE_NOTES[mode]}">{mode}</span>'


def stacked_bar(counts: Counter, total: int) -> str:
    parts = "".join(
        f'<i class="b-{status}" style="width:{pct(counts[status], total)}%"></i>'
        for status in (IMPLEMENTED, PARTIAL, STUB) if counts[status])
    return f'<div class="bar">{parts}</div>'


def filters(counts: Counter, statuses, hidden=()) -> str:
    items = []
    for status in statuses:
        checked = "" if status in hidden else " checked"
        items.append(
            f'<input class="toggle" type="checkbox" id="show-{status}"{checked}>'
            f'<label class="pill" for="show-{status}">{STATUS_LABELS[status]} <b>{counts[status]}</b></label>')
    return '<div class="pills"><span class="pills-label">Show:</span>' + "".join(items) + "</div>"


def tally(counts: Counter, statuses) -> str:
    return "".join(
        f'<div class="kv"><span><i class="dot d-{s}"></i>{STATUS_LABELS[s]}</span><b>{counts[s]}</b></div>'
        for s in statuses)


def summary_box(title: str, counts: Counter, note: str) -> str:
    total = sum(counts[s] for s in TRACKED)
    return f"""<div class="box">
  <h3>{title}</h3>
  <div class="well">
    <div class="big">{pct(counts[IMPLEMENTED], total)}<small>%</small></div>
    {stacked_bar(counts, total)}
    <p class="sub">{counts[IMPLEMENTED]} of {total} fully implemented | {pct(total - counts[MISSING], total)}% present</p>
    {tally(counts, TRACKED)}
    <p class="foot">{note}</p>
  </div>
</div>"""


def library_rows(libraries) -> str:
    rows = []
    for lib in libraries:
        counts = lib.counts
        total = sum(counts[s] for s in TRACKED)
        prx = ", ".join(lib.prx) or "not in firmware"
        if total:
            progress = f'<div class="progress">{stacked_bar(counts, total)}<span>{pct(counts[IMPLEMENTED], total)}%</span></div>'
        else:
            progress = f'<div class="faint">variables only ({lib.variable_count})</div>'
        rows.append(f"""<a class="row cols-lib" href="lib/{lib.slug}.html">
  <div><b>{escape(lib.name)}</b><small>{escape(prx)}</small></div>
  <div>{mode_badge(lib.mode)}</div>
  <div class="num c-{IMPLEMENTED}">{counts[IMPLEMENTED]}</div>
  <div class="num c-{PARTIAL}">{counts[PARTIAL]}</div>
  <div class="num c-{STUB}">{counts[STUB]}</div>
  <div class="num c-{MISSING}">{counts[MISSING]}</div>
  <div class="num">{total}</div>
  {progress}
</a>""")
    return "\n".join(rows)


LIBRARY_HEAD = """<div class="head cols-lib">
  <div>Library</div><div>Default</div>
  <div class="num" title="Implemented">Impl.</div><div class="num" title="Partial">Part.</div>
  <div class="num">Stub</div><div class="num" title="Missing">Miss.</div><div class="num">Total</div>
  <div>Implemented</div>
</div>"""


def page_overview(site: Site, syscalls, libraries) -> None:
    sys_counts = Counter(s.status for s in syscalls)
    hle_libs = [lib for lib in libraries.values() if lib.has_hle]
    hle_counts = sum((lib.counts for lib in hle_libs), Counter())

    fw_libs = [lib for lib in libraries.values() if lib.prx]
    modes = Counter(lib.mode for lib in fw_libs)
    fw_funcs = Counter()
    for lib in fw_libs:
        fw_funcs[lib.mode] += sum(1 for f in lib.functions.values() if f.in_firmware and not f.is_variable)
    fw_total = sum(fw_funcs.values())
    prx_total = len({p for lib in fw_libs for p in lib.prx})
    prx_hle = sum(1 for p in {p for lib in fw_libs for p in lib.prx} if site.source.prx_hle.get(p))

    mode_lines = "".join(
        f'<div class="kv"><span>{mode_badge(m)} libraries</span><b>{modes[m]}</b></div>'
        for m in (MODE_HLE, MODE_LLE, MODE_LLE_ONLY))
    func_lines = "".join(
        f'<div class="kv"><span>Exports in {m} libraries</span><b>{fw_funcs[m]} | {pct(fw_funcs[m], fw_total)}%</b></div>'
        for m in (MODE_HLE, MODE_LLE, MODE_LLE_ONLY))

    firmware_box = f"""<div class="box">
  <h3>Firmware {escape(site.firmware)} | HLE / LLE</h3>
  <div class="well">
    <div class="big">{pct(fw_funcs[MODE_HLE], fw_total)}<small>% HLE</small></div>
    <div class="bar"><i class="b-hle" style="width:{pct(fw_funcs[MODE_HLE], fw_total)}%"></i><i class="b-lle" style="width:{pct(fw_funcs[MODE_LLE], fw_total)}%"></i></div>
    <p class="sub">{fw_total} exported functions in {len(fw_libs)} libraries of {prx_total} PRX ({prx_hle} HLE by default)</p>
    {mode_lines}{func_lines}
    <p class="foot"><a class="blue" href="prx.html">Firmware PRX list</a></p>
  </div>
</div>"""

    default_hle = sorted((lib for lib in hle_libs if lib.mode in (MODE_HLE, MODE_HLE_ONLY)), key=lambda l: l.name.lower())
    content = f"""<div class="boxes">
{summary_box("LV2 Syscalls", sys_counts, f'{sys_counts[UNUSED]} unused slots not counted | <a class="blue" href="syscalls.html">All syscalls</a>')}
{summary_box("HLE Functions", hle_counts, f'{len(hle_libs)} libraries with HLE code | <a class="blue" href="libraries.html">All libraries</a>')}
{firmware_box}
</div>
<section class="panel">
  <h2>Libraries handled by HLE <small>{len(default_hle)} libraries RPCS3 emulates itself by default</small></h2>
  <div class="well">
{LIBRARY_HEAD}
{library_rows(default_hle)}
  </div>
</section>"""
    site.write("index.html", "Overview", "PlayStation®3 System Tracker",
               "LV2 syscall and firmware library coverage of the RPCS3 emulator, generated from its source code.",
               content, "index.html")


def page_syscalls(site: Site, syscalls, ghidra_syscalls) -> None:
    counts = Counter(s.status for s in syscalls)
    rows = []
    for sc in syscalls:
        name = sc.name or ghidra_syscalls.get(sc.number, "")
        alt = ghidra_syscalls.get(sc.number, "")
        sub = f"<small>{escape(alt)}</small>" if alt and alt != name else ""
        name_html = f"<b>{escape(name)}</b>{sub}" if name else '<b class="faint">unknown</b>'
        flags = " ".join(f'<span class="flag">{escape(f)}</span>' for f in sc.flags)
        src = site.source_link(sc.definition.path, sc.definition.line) if sc.definition else ""
        rows.append(f"""<div class="row cols-sys s-{sc.status}" id="sc-{sc.number}">
  <div class="num">{sc.number}</div><div class="mono">0x{sc.number:03X}</div>
  <div>{name_html}</div><div>{badge(sc.status)}</div><div>{flags}</div><div>{src}</div>
</div>""")
    tracked = sum(counts[s] for s in TRACKED)
    content = f"""<section class="panel">
  <h2>LV2 syscall table <small>{tracked} syscalls, {counts[UNUSED]} unused slots</small></h2>
  {filters(counts, TRACKED + (UNUSED,), hidden=(UNUSED,))}
  <div class="well">
<div class="head cols-sys"><div class="num">#</div><div>Hex</div><div>Name</div><div>Status</div><div>Flags</div><div>Source</div></div>
{chr(10).join(rows)}
  </div>
  <p class="hint">Flags come from the comments in <code>lv2.cpp</code>: ROOT and DBG syscalls are only available to privileged or debug processes. Names in grey are from Ps3GhidraScripts.</p>
</section>"""
    site.write("syscalls.html", "LV2 Syscalls", "LV2 Syscalls",
               f"{counts[IMPLEMENTED]} implemented, {counts[PARTIAL]} partial, {counts[STUB]} stubbed and {counts[MISSING]} missing out of {tracked}.",
               content, "syscalls.html")


def page_libraries(site: Site, libraries) -> None:
    sections = []
    for mode in (MODE_HLE, MODE_LLE, MODE_HLE_ONLY, MODE_LLE_ONLY):
        libs = sorted((lib for lib in libraries.values() if lib.mode == mode), key=lambda l: l.name.lower())
        if not libs:
            continue
        sections.append(f"""<section class="panel">
  <h2>{mode_badge(mode)} {len(libs)} libraries <small>{MODE_NOTES[mode]}</small></h2>
  <div class="well">
{LIBRARY_HEAD}
{library_rows(libs)}
  </div>
</section>""")
    site.write("libraries.html", "Libraries", "Firmware Libraries",
               "Every library exported by the firmware or registered by RPCS3, with its HLE function coverage.",
               "\n".join(sections), "libraries.html")


def page_library(site: Site, lib: Library, history: ExportHistory, names: dict[str, str]) -> None:
    counts = lib.counts
    total = sum(counts[s] for s in TRACKED)
    funcs = sorted((f for f in lib.functions.values() if not f.is_variable), key=lambda f: (f.name or "~" + f.nid).lower())
    variables = sorted((f for f in lib.functions.values() if f.is_variable), key=lambda f: (f.name or "~" + f.nid).lower())

    def rows(items) -> str:
        out = []
        for f in items:
            reg = f.registration
            notes = [f'<span class="flag">{escape(flag)}</span>' for flag in (reg.flags if reg else [])]
            if reg and not f.in_firmware and lib.prx:
                notes.append(f'<span class="flag" title="Not exported by firmware {escape(site.firmware)}">not in FW</span>')
            if reg and reg.symbol != reg.name:
                notes.append(f'<small>{escape(reg.symbol)}</small>')
            if reg and reg.definition:
                src = site.source_link(reg.definition.path, reg.definition.line)
            elif reg:
                src = site.source_link(reg.path, reg.line)
            else:
                src = ""
            name = f"<b>{escape(f.name)}</b>" if f.name else '<b class="faint">unknown name</b>'
            seen = history_cell(history, lib.name, f.nid, "../") if lib.name in history.nids else ""
            out.append(f"""<div class="row cols-func s-{f.status}" id="fn-{f.nid}">
  <div class="mono">0x{f.nid}</div><div>{name}</div><div>{badge(f.status)}</div><div class="mono hist-cell">{seen}</div><div>{" ".join(notes)}</div><div>{src}</div>
</div>""")
        return "\n".join(out)

    if total:
        coverage = (f'<div class="big">{pct(counts[IMPLEMENTED], total)}<small>%</small></div>'
                    f"{stacked_bar(counts, total)}{tally(counts, TRACKED)}")
    else:
        coverage = f'<p class="sub">This library exports only variables ({len(variables)}), see below.</p>'
    head = ('<div class="head cols-func"><div>NID</div><div>Name</div><div>Status</div>'
            f'<div title="{history.type} firmware versions that export this NID">{history.type} FW</div><div>Notes</div><div>Source</div></div>')
    prx_list = ", ".join(escape(p) for p in lib.prx) or "none"
    info = f"""<div class="boxes two">
<div class="box">
  <h3>{escape(lib.name)}</h3>
  <div class="well">
    <div class="kv"><span>Firmware PRX</span><b>{prx_list}</b></div>
    <div class="kv"><span>Default mode</span><b>{mode_badge(lib.mode)}</b></div>
    <div class="kv"><span>Functions</span><b>{total}</b></div>
    <div class="kv"><span>Variables</span><b>{len(variables)}</b></div>
    <div class="kv"><span>In {history.type} firmware</span><b>{f'<a class="blue" href="#history">{escape(history.ranges(lib.name))}</a>' if lib.name in history.prx else "never"}</b></div>
    <p class="foot">{MODE_NOTES[lib.mode]}</p>
  </div>
</div>
<div class="box">
  <h3>HLE coverage</h3>
  <div class="well">
    {coverage}
  </div>
</div>
</div>"""
    var_section = ""
    if variables:
        var_section = f"""<section class="panel">
  <h2>Variables <small>{len(variables)}</small></h2>
  <div class="well">
{head}
{rows(variables)}
  </div>
</section>"""
    content = f"""{info}
<section class="panel">
  <h2>Functions <small>{total}</small></h2>
  {filters(counts, TRACKED)}
  <div class="well">
{head}
{rows(funcs)}
  </div>
</section>
{var_section}
{history_panel(history, lib, names)}"""
    site.write(f"lib/{lib.slug}.html", lib.name, escape(lib.name),
               f"HLE coverage: {escape(coverage_text(lib))} | default mode {mode_badge(lib.mode)}",
               content, "libraries.html")


def page_prx(site: Site, firmware: dict, libraries) -> None:
    rows = []
    for prx_name, prx in sorted(firmware["prx"].items()):
        lib_links = []
        for lib_name in prx["libraries"]:
            lib = libraries[lib_name]
            lib_links.append(f'<a class="blue" href="lib/{lib.slug}.html">{escape(lib_name)}</a> '
                             f'<small class="inline">{coverage_text(lib)}</small>')
        if site.source.prx_hle.get(prx_name):
            mode = MODE_HLE
        elif any(libraries[n].has_hle for n in prx["libraries"]):
            mode = MODE_LLE
        else:
            mode = MODE_LLE_ONLY
        rows.append(f"""<div class="row cols-prx">
  <div><b>{escape(prx_name)}</b><small>{escape(prx["module"])} v{escape(prx["version"])} | {escape(prx["path"])}</small></div>
  <div>{mode_badge(mode)}</div>
  <div class="libs">{"<br>".join(lib_links) or '<span class="faint">no exports</span>'}</div>
</div>""")
    content = f"""<section class="panel">
  <h2>Firmware {escape(site.firmware)} PRX modules <small>{len(rows)} files | default load mode taken from <code>g_prx_list</code> in sys_prx.cpp</small></h2>
  <div class="well">
<div class="head cols-prx"><div>File</div><div>Default</div><div>Exported libraries</div></div>
{chr(10).join(rows)}
  </div>
</section>"""
    site.write("prx.html", "Firmware PRX", "Firmware PRX Modules",
               "Which firmware modules RPCS3 loads (LLE) and which it replaces with its own code (HLE).",
               content, "prx.html")


def size_text(size: int) -> str:
    if size >= 1 << 20:
        return f"{size / (1 << 20):.1f} MB"
    if size >= 1 << 10:
        return f"{size / (1 << 10):.1f} KB"
    return f"{size} B"


def kv(label: str, value: str) -> str:
    return f'<div class="kv"><span>{label}</span><b>{value}</b></div>'


def hash_html(value: str) -> str:
    return f'<span class="hash" title="{escape(value)}">{escape(value)}</span>'


def short_svn(value: str) -> tuple[str, str]:
    revision, _, path = value.partition("@")
    return revision, re.sub(r"^svn\+ssh://[^/]+/ps3/svn/", "", path)


def change_flag(kind: str) -> str:
    return f'<span class="flag chg-{kind}">{kind}</span>'


def nid_list(nids, lib: "Library | None", names: dict[str, str], href: str) -> str:
    out = []
    for nid in sorted(nids):
        func = lib.functions.get(nid) if lib else None
        name = (func.name if func else "") or names.get(nid, "")
        dot = f'<i class="dot d-{func.status}" title="RPCS3: {STATUS_LABELS[func.status]}"></i>' if func else '<i class="dot"></i>'
        nid_html = f'<a class="mono" href="{href}#fn-{nid}">0x{nid}</a>' if func else f'<span class="mono">0x{nid}</span>'
        out.append(f"<small>{nid_html} {dot}{escape(name)}</small>")
    return "".join(out)


def history_cell(history: "ExportHistory", lib: str, nid: str, root: str) -> str:
    text = history.ranges(lib, nid)
    if not text:
        return f'<span class="faint">not in {history.type}</span>'
    if text == "all":
        return "all"
    items = []
    for kind, i in history.events(lib, nid):
        fw = history.firmwares[i]
        if kind == "first":
            items.append(f'<a href="{root}fw/{fw.slug}.html"><b class="ev-added">+ {escape(fw.label)}</b> first scanned</a>')
            continue
        prev = history.firmwares[i - 1]
        sign, note = ("+", "after") if kind == "added" else ("-", "last")
        items.append(f'<a href="{root}fw/{fw.slug}.html#lib-{slugify(lib)}" title="{history.type} {fw.label}: {kind}">'
                     f'<b class="ev-{kind}">{sign} {escape(fw.label)}</b> {note} {escape(prev.label)}</a>')
    return f'<details class="hist"><summary>{escape(text)}</summary>{"".join(items)}</details>'


def history_panel(history: "ExportHistory", lib: "Library", names: dict[str, str]) -> str:
    rows = []
    for i, added, removed, prx_before, prx_now in reversed(history.timeline(lib.name)):
        fw = history.firmwares[i]
        if prx_before and prx_now and prx_before != prx_now:
            prx = f"{escape(prx_before)} -> {escape(prx_now)}"
        else:
            prx = escape(prx_now or prx_before)
        anchor = f"#lib-{lib.slug}" if i else ""
        if i == 0:
            added_html = f'<small>{len(added)} exports in the first scanned firmware</small>'
        else:
            added_html = (f'<span class="c-add">+{len(added)}</span>' if added else "") + nid_list(added, lib, names, "")
        removed_html = (f'<span class="c-del">-{len(removed)}</span>' if removed else "") + nid_list(removed, lib, names, "")
        rows.append(f"""<div class="row cols-hist">
  <div><a class="blue" href="../fw/{fw.slug}.html{anchor}">{escape(fw.label)}</a><small>{escape(fw.build_date)}</small></div>
  <div class="mono">{prx}</div>
  <div>{added_html}</div>
  <div>{removed_html}</div>
</div>""")
    if not rows:
        return ""
    return f"""<section class="panel" id="history">
  <h2>{escape(history.type)} firmware history <small>{len(rows)} firmwares changed this library | {escape(history.ranges(lib.name))}</small></h2>
  <div class="well">
<div class="head cols-hist"><div>Firmware</div><div>PRX</div><div>Added</div><div>Removed</div></div>
{chr(10).join(rows)}
  </div>
</section>"""


def fw_link(fw: "Firmware", root: str = "") -> str:
    return f'<a class="blue" href="{root}fw/{fw.slug}.html">{escape(fw.type)} {escape(fw.label)}</a>'


def export_delta(fw: Firmware) -> str:
    if not fw.prev:
        return ""
    old, new = fw.prev.exports(), fw.exports()
    added = removed = 0
    for lib in old.keys() | new.keys():
        o = set().union(*old.get(lib, (set(), set())))
        n = set().union(*new.get(lib, (set(), set())))
        added += len(n - o)
        removed += len(o - n)
    if not added and not removed:
        return '<span class="faint">none</span>'
    return f'<span class="c-add">+{added}</span> <span class="c-del">-{removed}</span>'


def page_firmware_list(site: Site, catalog: dict[str, list[Firmware]], current: Firmware | None) -> None:
    sections = []
    for fw_type, firmwares in catalog.items():
        rows = []
        for fw in reversed(firmwares):
            on = ' <span class="flag">site</span>' if fw is current else ""
            rows.append(f"""<a class="row cols-fw" href="fw/{fw.slug}.html">
  <div><b>{escape(fw.label)}{on}</b></div>
  <div class="num">{escape(fw.build)}</div>
  <div class="mono">{escape(fw.build_date)}</div>
  <div>{escape(fw.product)}</div>
  <div class="num">{len(fw.data.get("prx", {}))}</div>
  <div class="num">{fw.function_count}</div>
  <div class="mono">{export_delta(fw)}</div>
  <div class="mono">{size_text(fw.data["pup"]["size"])}{'<small title="the file is padded past the end of the PUP">padded</small>' if fw.data["pup"].get("file") else ""}</div>
  <div>{hash_html(fw.data["pup"]["sha1"])}</div>
</a>""")
        note = FW_TYPE_NOTES.get(fw_type, "")
        sections.append(f"""<section class="panel" id="{escape(fw_type)}">
  <h2>{escape(fw_type)} <small>{len(firmwares)} firmwares{" | " + escape(note) if note else ""}</small></h2>
  <div class="well">
<div class="head cols-fw"><div>Version</div><div class="num">Build</div><div>Build date</div><div>Target</div>
<div class="num" title="PRX modules games can import from">PRX</div><div class="num" title="Exported functions">Exports</div><div title="Exported NIDs added and removed since the previous firmware">Changes</div><div>PUP size</div><div>PUP SHA-1</div></div>
{chr(10).join(rows)}
  </div>
</section>""")
    total = sum(len(f) for f in catalog.values())
    jump = " | ".join(f'<a class="blue" href="#{escape(t)}">{escape(t)}</a>' for t in catalog)
    content = f"""<p class="hint" style="padding:0 4px 12px">Jump to: {jump}</p>
{chr(10).join(sections)}"""
    site.write("firmware.html", "Firmware", "Firmware Catalogue",
               f"{total} firmwares",
               content, "firmware.html")


def firmware_changes(fw: Firmware) -> dict:
    prev = fw.prev
    if not prev:
        return {}
    old_prx, new_prx = prev.data.get("prx", {}), fw.data.get("prx", {})
    old_exp, new_exp = prev.exports(), fw.exports()
    libs = {}
    for lib in sorted(old_exp.keys() | new_exp.keys(), key=str.lower):
        old_f, old_v = old_exp.get(lib, (set(), set()))
        new_f, new_v = new_exp.get(lib, (set(), set()))
        added, removed = (new_f | new_v) - (old_f | old_v), (old_f | old_v) - (new_f | new_v)
        if added or removed:
            state = "new" if lib not in old_exp else "removed" if lib not in new_exp else "changed"
            libs[lib] = (state, added, removed)
    prx = {}
    for name in sorted(old_prx.keys() | new_prx.keys()):
        if name not in old_prx:
            prx[name] = "new"
        elif name not in new_prx:
            prx[name] = "removed"
        elif old_prx[name]["libraries"] != new_prx[name]["libraries"] or old_prx[name]["version"] != new_prx[name]["version"]:
            prx[name] = "changed"
    old_mod = {m["path"] for m in prev.data.get("modules", [])}
    new_mod = {m["path"] for m in fw.data.get("modules", [])}
    return {"libs": libs, "prx": prx, "modules_added": sorted(new_mod - old_mod), "modules_removed": sorted(old_mod - new_mod)}


def page_firmware(site: Site, fw: Firmware, names: dict[str, str], libraries: dict[str, Library]) -> None:
    data, pup = fw.data, fw.data["pup"]
    upl, core_os, dev_flash = data.get("upl", {}), data.get("core_os", {}), data.get("dev_flash", {})
    version_txt = dev_flash.get("version_txt", {})
    changes = firmware_changes(fw)
    hmac_ok = pup["header_hmac_ok"] and all(e["hmac_ok"] for e in pup["entries"])

    file_box = f"""<div class="box">
  <h3>Update file</h3>
  <div class="well">
    {kv("File", escape(data["source"]))}
    {kv("Size", f'{size_text(pup["size"])} ({pup["size"]:,} B)')}
    {kv("File size", f'<span class="c-stub">{pup["file"]["size"]:,} B, padded with {escape(pup["file"]["padding"])}</span>') if pup.get("file") else ""}
    {kv("MD5", hash_html(pup["md5"]))}
    {kv("SHA-1", hash_html(pup["sha1"]))}
    {kv("SHA-256", hash_html(pup["sha256"]))}
    {kv("Image version", str(pup["image_version"]))}
    {kv("HMAC", "valid" if hmac_ok else '<span class="c-missing">mismatch</span>')}
  </div>
</div>"""

    build_lines = [kv("version.txt", escape(fw.version_txt.replace(chr(10), " "))),
                   kv("Release", escape(version_txt.get("release", upl.get("version", "")))),
                   kv("Build", escape(fw.build)),
                   kv("Build date", escape(fw.build_date)),
                   kv("Target", escape(fw.product))]
    if upl:
        build_lines.append(kv("UPL product | region", f'{escape(upl.get("product", ""))} | {escape(upl.get("region", ""))}'))
    if core_os.get("sdk_version"):
        build_lines.append(kv("CORE_OS sdk_version", escape(core_os["sdk_version"])))
    if dev_flash.get("files"):
        build_lines.append(kv("dev_flash", f'{dev_flash["files"]} files | {size_text(dev_flash["bytes"])}'))
        build_lines.append(kv("Newest dev_flash file", escape(dev_flash.get("newest_file", ""))))
    build_box = f"""<div class="box">
  <h3>Build</h3>
  <div class="well">
    {"".join(build_lines)}
  </div>
</div>"""

    nav = []
    if fw.prev:
        nav.append(f"Previous: {fw_link(fw.prev, '../')}")
    if fw.next:
        nav.append(f"Next: {fw_link(fw.next, '../')}")
    if changes:
        libs = changes["libs"].values()
        added_fn = sum(len(a) for _, a, _ in libs)
        removed_fn = sum(len(r) for _, _, r in libs)
        prx_states = Counter(changes["prx"].values())
        change_lines = (
            kv("PRX added | removed | changed", f'{prx_states["new"]} | {prx_states["removed"]} | {prx_states["changed"]}')
            + kv("Libraries added | removed", f'{sum(1 for s, _, _ in libs if s == "new")} | {sum(1 for s, _, _ in libs if s == "removed")}')
            + kv("Exports added | removed", f'{added_fn} | {removed_fn}')
            + kv("dev_flash modules added | removed", f'{len(changes["modules_added"])} | {len(changes["modules_removed"])}'))
        changes_title = f"Changes since {escape(fw.prev.label)}"
    else:
        change_lines = f'<p class="sub">First {escape(fw.type)} firmware in the catalogue.</p>'
        changes_title = "Changes"
    changes_box = f"""<div class="box">
  <h3>{changes_title}</h3>
  <div class="well">
    {change_lines}
    <p class="foot">{" | ".join(nav) or "&nbsp;"}</p>
  </div>
</div>"""

    sections = [f'<div class="boxes">\n{file_box}\n{build_box}\n{changes_box}\n</div>']

    components = [(key, *short_svn(value)) for key, value in version_txt.items()
                  if key not in ("release", "build", "target", "auth", "patch") and value]
    if components:
        rows = "\n".join(
            f'<div class="row cols-rev"><div><b>{escape(k)}</b></div><div class="mono">{escape(r)}</div><div class="mono">{escape(p)}</div></div>'
            for k, r, p in components)
        sections.append(f"""<section class="panel">
  <h2>Component revisions</h2>
  <div class="well">
<div class="head cols-rev"><div>Component</div><div>Revision</div><div>Branch</div></div>
{rows}
  </div>
</section>""")

    if changes and changes["libs"]:
        rows = []
        for lib, (state, added, removed) in changes["libs"].items():
            target = libraries.get(lib)
            name = f'<a class="blue" href="../lib/{target.slug}.html">{escape(lib)}</a>' if target else escape(lib)
            href = f"../lib/{target.slug}.html" if target else ""
            rows.append(f"""<div class="row cols-diff" id="lib-{slugify(lib)}">
  <div><b>{name}</b> {change_flag(state)}</div>
  <div>{f'<span class="c-add">+{len(added)}</span>' if added else ""}{nid_list(added, target, names, href)}</div>
  <div>{f'<span class="c-del">-{len(removed)}</span>' if removed else ""}{nid_list(removed, target, names, href)}</div>
</div>""")
        sections.append(f"""<section class="panel">
  <h2>Export changes since {fw_link(fw.prev, "../")} <small>{len(rows)} libraries with added or removed NIDs</small></h2>
  <div class="well">
<div class="head cols-diff"><div>Library</div><div>Added</div><div>Removed</div></div>
{chr(10).join(rows)}
  </div>
</section>""")

    prx_rows = []
    prx_changes = changes.get("prx", {}) if changes else {}
    modules = {m["path"]: m for m in data.get("modules", [])}
    for name, prx in data.get("prx", {}).items():
        functions = sum(len(lib["functions"]) for lib in prx["libraries"].values())
        built = modules.get(prx["path"], {}).get("built", "")
        state = change_flag(prx_changes[name]) if name in prx_changes else ""
        lib_names = ", ".join(escape(lib) for lib in prx["libraries"]) or "no exports"
        prx_rows.append(f"""<div class="row cols-fwprx">
  <div><b>{escape(name)} {state}</b><small>{lib_names}</small></div>
  <div>{escape(prx["module"])}<small>v{escape(prx["version"])}</small></div>
  <div class="mono">{escape(built)}</div>
  <div class="num">{len(prx["libraries"])}</div>
  <div class="num">{functions}</div>
</div>""")
    for name, state in prx_changes.items():
        if state == "removed":
            prx_rows.append(f'<div class="row cols-fwprx"><div><b class="faint">{escape(name)} {change_flag(state)}</b></div><div></div><div></div><div></div><div></div></div>')
    if prx_rows:
        sections.append(f"""<section class="panel">
  <h2>Importable PRX modules <small>{len(data["prx"])} files in dev_flash/sys/external</small></h2>
  <div class="well">
<div class="head cols-fwprx"><div>File</div><div>Module</div><div>Built</div><div class="num">Libs</div><div class="num">Funcs</div></div>
{chr(10).join(prx_rows)}
  </div>
</section>""")

    def table(title: str, note: str, cls: str, head: list[str], rows: list[list[str]], open_: bool = False) -> str:
        head_html = "".join(f"<div>{h}</div>" for h in head)
        body = "\n".join(f'<div class="row {cls}">' + "".join(f"<div>{c}</div>" for c in row) + "</div>" for row in rows)
        return f"""<section class="panel">
  <details{" open" if open_ else ""}>
  <summary>{title} <small>{note}</small></summary>
  <div class="well">
<div class="head {cls}">{head_html}</div>
{body}
  </div>
  </details>
</section>"""

    sections.append(table(
        "PUP entries", f"{len(pup['entries'])} entries", "cols-file", ["ID | name", "Size", "HMAC", "SHA-1"],
        [[f'<span class="mono">{e["id"]}</span> {escape(e["name"])}', size_text(e["size"]),
          "ok" if e["hmac_ok"] else '<span class="c-missing">bad</span>', hash_html(e["sha1"])] for e in pup["entries"]],
        open_=True))
    sections.append(table(
        "Update packages", f"{len(data.get('packages', []))} files in update_files.tar", "cols-pkg",
        ["File", "UPL type", "Size", "Timestamp", "SHA-1"],
        [[escape(p["name"]), escape(p.get("upl_type", "")), size_text(p["size"]),
          f'<span class="mono">{escape(p.get("timestamp") or p["packed"])}</span>', hash_html(p["sha1"])]
         for p in data.get("packages", [])]))
    if core_os.get("files"):
        sections.append(table(
            "CORE_OS_PACKAGE", f"{len(core_os['files'])} files", "cols-mod",
            ["File", "Size", "Auth ID", "SCE version", "SHA-1"],
            [[escape(f["name"]), size_text(f["size"]), f'<span class="mono">{escape(f.get("auth_id", ""))}</span>',
              f'<span class="mono">{escape(f.get("sce_version", ""))}</span>', hash_html(f["sha1"])] for f in core_os["files"]]))
    if modules:
        added = set(changes.get("modules_added", [])) if changes else set()
        sections.append(table(
            "dev_flash modules", f"{len(modules)} SELF and SPRX files", "cols-mod",
            ["Path", "Size", "Built", "SCE version", "SHA-1"],
            [[escape(m["path"]) + (" " + change_flag("new") if m["path"] in added else ""), size_text(m["size"]),
              f'<span class="mono">{escape(m["built"])}</span>', f'<span class="mono">{escape(m.get("sce_version", ""))}</span>',
              hash_html(m["sha1"])] for m in modules.values()]))

    site.write(f"fw/{fw.slug}.html", f"{fw.type} {fw.label}", f"{escape(fw.type)} {escape(fw.label)}",
               f"Build {escape(fw.build)} | {escape(fw.build_date)} | {escape(FW_TYPE_NOTES.get(fw.type, fw.product))}",
               "\n".join(sections), "firmware.html")


def toggle(key: str, label: str, count: int) -> str:
    return (f'<input class="toggle" type="checkbox" id="show-{key}" checked>'
            f'<label class="pill" for="show-{key}">{label} <b>{count}</b></label>')


def page_nids(site: Site, histories: dict[str, ExportHistory], libraries: dict[str, Library], names: dict[str, str]) -> None:
    main_history = next(iter(histories.values()), ExportHistory("CEX", []))
    keys: set[tuple[str, str]] = set()
    for history in histories.values():
        keys.update((lib, nid) for lib, nids in history.nids.items() for nid in nids)
    for lib in libraries.values():
        keys.update((lib.name, nid) for nid in lib.functions)

    latest = len(main_history.firmwares) - 1
    rows, counts, entries = [], Counter(), {}
    stable = removed = 0
    for lib_name, nid in sorted(keys, key=lambda k: (k[0].lower(), names.get(k[1], "~" + k[1]).lower())):
        lib = libraries.get(lib_name)
        func = lib.functions.get(nid) if lib else None
        name = (func.name if func else "") or names.get(nid, "")
        indices = main_history.indices(lib_name, nid)
        classes = []
        if func:
            classes.append(f"s-{func.status}")
            counts[func.status] += 1
        else:
            classes.append("s-removed")
            removed += 1
        ranges = main_history.ranges(lib_name, nid)
        if ranges == "all":
            classes.append("h-stable")
            stable += 1
        other = []
        firmware = {}
        for fw_type, history in histories.items():
            text = history.ranges(lib_name, nid)
            if text:
                firmware[fw_type] = text
                if history is not main_history:
                    other.append(f'<span class="flag" title="{escape(fw_type)} {escape(text)}">{escape(fw_type)}</span>')
        entries.setdefault(lib_name, {})[nid] = {
            "name": name,
            "status": func.status if func else None,
            "variable": func.is_variable if func else None,
            "firmware": firmware,
        }
        lib_html = f'<a class="blue" href="lib/{lib.slug}.html">{escape(lib_name)}</a>' if lib else escape(lib_name)
        nid_html = f'<a href="lib/{lib.slug}.html#fn-{nid}">0x{nid}</a>' if func else f"0x{nid}"
        status = badge(func.status) if func else '<span class="faint">not in RPCS3 or FW</span>'
        rows.append(f"""<div class="row cols-nid {" ".join(classes)}" id="nid-{nid}-{slugify(lib_name)}">
  <div class="mono">{nid_html}</div><div>{lib_html}</div><div><b>{escape(name) or '<span class="faint">unknown name</span>'}</b></div>
  <div>{status}</div><div class="mono hist-cell">{history_cell(main_history, lib_name, nid, "") if indices or lib_name in main_history.nids else ""}</div><div>{" ".join(other)}</div>
</div>""")

    data = {
        "firmwares": {t: [fw.label for fw in h.firmwares] for t, h in histories.items()},
        "libraries": entries,
    }
    (site.output / "nids.json").write_text(json.dumps(data, separators=(",", ":"), sort_keys=True), encoding="utf-8")

    pills = (filters(counts, TRACKED) .replace("</div>", "") + toggle("removed", "Gone", removed)
             + toggle("stable", f"In every {escape(main_history.type)}", stable) + "</div>")
    content = f"""<section class="panel">
  <h2>All NIDs <small>{len(rows)} | <a class="blue" href="nids.json">nids.json</a></small></h2>
  {pills}
  <div class="well">
<div class="head cols-nid"><div>NID</div><div>Library</div><div>Name</div><div>RPCS3</div><div>{escape(main_history.type)} FW</div><div>Other FW</div></div>
{chr(10).join(rows)}
  </div>
</section>"""
    site.write("nids.html", "NIDs", "All NIDs",
               f"Every NID exported by a scanned firmware or registered by RPCS3 ({len(rows)})",
               content, "nids.html")


def write_search_index(site: Site, syscalls, ghidra_syscalls, libraries) -> None:
    libs = sorted(libraries.values(), key=lambda l: l.name.lower())
    statuses = list(STATUS_LABELS)
    items = []
    for sc in syscalls:
        if sc.status != UNUSED:
            name = sc.name or ghidra_syscalls.get(sc.number, f"syscall_{sc.number}")
            items.append([name, statuses.index(sc.status), -1, sc.number])
    for index, lib in enumerate(libs):
        for f in lib.functions.values():
            items.append([f.name or "unknown", statuses.index(f.status), index, f.nid])
    data = {
        "statuses": [[s, STATUS_LABELS[s]] for s in statuses],
        "libs": [[lib.name, lib.slug] for lib in libs],
        "items": items,
    }
    payload = json.dumps(data, separators=(",", ":"))
    (site.output / "search-index.js").write_text(f"window.SEARCH_INDEX = {payload};\n", encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--rpcs3", type=Path, required=True, help="root of an RPCS3 source checkout")
    parser.add_argument("--ref", help="git ref of the RPCS3 checkout to scan instead of the working tree, e.g. upstream/master")
    parser.add_argument("--ghidra", type=Path, help="root of a Ps3GhidraScripts checkout (extra NID and syscall names)")
    parser.add_argument("--fw-data", type=Path, default=ROOT / "data" / "fw", help="firmware catalogue written by fw_scan.py")
    parser.add_argument("--firmware", type=Path,
                        help="firmware to compare against: a fw_scan.py or fw_extract.py JSON file (default: latest CEX in --fw-data)")
    parser.add_argument("--output", type=Path, default=ROOT / "site")
    args = parser.parse_args()

    source = scan(args.rpcs3, args.ref)
    catalog = load_catalog(args.fw_data)
    current = None
    if args.firmware:
        firmware = json.loads(args.firmware.read_text(encoding="utf-8"))
    elif catalog.get("CEX"):
        current = catalog["CEX"][-1]
        firmware = current.data
    else:
        parser.error(f"no CEX firmware in {args.fw_data}, run tools/fw_scan.py or pass --firmware")
    firmware_version = firmware.get("firmware") or Firmware(firmware).version
    ghidra_nids, ghidra_syscalls = load_ghidra(args.ghidra)
    libraries = build_libraries(source, firmware, {**ghidra_nids, **source.known_nids})

    if args.output.exists():
        shutil.rmtree(args.output)
    args.output.mkdir(parents=True)
    for asset in ("style.css", "search.js"):
        shutil.copy(ROOT / "static" / asset, args.output / asset)
    (args.output / ".nojekyll").touch()

    site = Site(args.output, source, firmware_version)
    page_overview(site, source.syscalls, libraries)
    page_syscalls(site, source.syscalls, ghidra_syscalls)
    page_libraries(site, libraries)
    page_prx(site, firmware, libraries)
    names = {**ghidra_nids, **source.known_nids}
    names.update({nid: f.name for lib in libraries.values() for nid, f in lib.functions.items() if f.name})
    histories = {fw_type: ExportHistory(fw_type, fws) for fw_type, fws in catalog.items()}
    history = histories.get("CEX") or next(iter(histories.values()), ExportHistory("CEX", []))
    for lib in libraries.values():
        page_library(site, lib, history, names)
    page_nids(site, histories, libraries, names)

    page_firmware_list(site, catalog, current)
    firmwares = [fw for group in catalog.values() for fw in group]
    for fw in firmwares:
        page_firmware(site, fw, names, libraries)
    write_search_index(site, source.syscalls, ghidra_syscalls, libraries)

    print(f"{len(libraries) + len(firmwares) + 6} pages written to {args.output}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
