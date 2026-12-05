import json
import re
from typing import Any, List, NamedTuple, Optional, Tuple

from .rules import HEX, LEVELS, MAX_JSON_DEPTH, NAME_CHARS, VERSION_CHARS

_JSON_STRUCT_RE = re.compile(r'["\[\]{}]')


class Pattern(NamedTuple):
    text: str
    kind: str
    owner: str
    path: str
    version: str


class Use(NamedTuple):
    ref: str
    level: str
    path: str
    version: str
    locked: Optional[str]
    callee: Optional[bool]


class Workflow(NamedTuple):
    path: str
    onboarded: bool
    uses: List[Use]


class Scenario(NamedTuple):
    sha: bool
    lock: bool
    allow: List[Pattern]
    block: List[Pattern]
    workflows: List[Workflow]


def show(text: str) -> str:
    out = "".join(c if " " <= c <= "~" else "?" for c in text)
    return out if len(out) <= 60 else out[:60] + "..."


def is_sha(text: str) -> bool:
    return len(text) == 40 and all(c in HEX for c in text)


def valid_name(text: str) -> bool:
    return text not in ("", ".", "..") and all(c in NAME_CHARS for c in text)


def valid_version(text: str) -> bool:
    return text != "" and all(c in VERSION_CHARS for c in text)


def split_path(head: str) -> Optional[List[str]]:
    parts = head.split("/")
    return parts if all(valid_name(p) for p in parts) else None


def parse_pattern(text: str) -> Tuple[Optional[Pattern], str]:
    if text == "":
        return None, "empty pattern"
    if text.startswith("!"):
        return None, "write block entries without the leading !"
    if text == "*":
        return Pattern(text, "any", "", "", "*"), ""
    if text.endswith("/*") and text.count("*") == 1:
        owner = text[:-2]
        return (Pattern(text, "owner", owner, "", "*"), "") if valid_name(owner) else (None, "unsupported pattern form")
    if "*" in text and not (text.endswith("@*") and text.count("*") == 1):
        return None, "only whole-segment wildcards are supported (bare *, OWNER/*, OWNER/REPOSITORY@*)"
    if text.count("@") != 1:
        return None, "expected OWNER/REPOSITORY@TAG-OR-SHA"
    head, version = text.split("@")
    parts = split_path(head)
    if parts is None or len(parts) < 2:
        return None, "expected OWNER/REPOSITORY@TAG-OR-SHA"
    if version != "*" and not valid_version(version):
        return None, "unsupported version part"
    return Pattern(text, "path", parts[0], head, version), ""


def parse_use(ref: str, level: str) -> Tuple[Optional[Tuple[str, str]], str]:
    if ref.startswith("./") or ref.startswith("../") or ref.startswith("docker://"):
        return None, "local and docker references are not modeled"
    if ref.count("@") != 1:
        return None, "expected OWNER/REPOSITORY@TAG-OR-SHA"
    head, version = ref.split("@")
    parts = split_path(head)
    if parts is None or len(parts) < (3 if level == "job" else 2):
        return None, "expected OWNER/REPOSITORY/PATH/FILENAME@TAG-OR-SHA" if level == "job" else "expected OWNER/REPOSITORY@TAG-OR-SHA"
    if not valid_version(version):
        return None, "unsupported version part"
    return (head, version), ""


def _exceeds_json_depth(text: str, limit: int = MAX_JSON_DEPTH) -> bool:
    depth = 0
    pos = 0
    n = len(text)
    while pos < n:
        match = _JSON_STRUCT_RE.search(text, pos)
        if match is None:
            return False
        ch = match.group()
        pos = match.end()
        if ch == '"':
            while pos < n:
                end = text.find('"', pos)
                if end == -1:
                    return False
                bs = end - 1
                while bs >= pos and text[bs] == "\\":
                    bs -= 1
                pos = end + 1
                if (end - 1 - bs) % 2 == 0:
                    break
        elif ch in "[{":
            depth += 1
            if depth > limit:
                return True
        elif depth > 0:
            depth -= 1
    return False


def load_json(blob: bytes) -> Tuple[Any, str]:
    try:
        text = blob.decode("utf-8")
    except UnicodeDecodeError:
        return None, "not UTF-8"
    if _exceeds_json_depth(text):
        return None, "JSON nested too deeply"
    try:
        return json.loads(text), ""
    except ValueError:
        return None, "not valid JSON"
    except RecursionError:
        return None, "JSON nested too deeply"


def parse_patterns(value: Any, field: str, errors: List[str]) -> List[Pattern]:
    out: List[Pattern] = []
    if not isinstance(value, list):
        errors.append("%s: expected a list of patterns" % field)
        return out
    for i, item in enumerate(value):
        if not isinstance(item, str):
            errors.append("%s[%d]: expected a string" % (field, i))
            continue
        pattern, why = parse_pattern(item)
        if pattern is None:
            errors.append("%s[%d]: %s: %s" % (field, i, show(item), why))
        else:
            out.append(pattern)
    return out


def parse_use_entry(item: Any, field: str, sc_lock: bool, errors: List[str]) -> Optional[Use]:
    if not isinstance(item, dict):
        errors.append("%s: expected an object" % field)
        return None
    before = len(errors)
    ref = item.get("ref")
    level = item.get("level")
    if not isinstance(ref, str):
        errors.append("%s.ref: missing or not a string" % field)
    if level not in LEVELS:
        errors.append("%s.level: missing or not one of step, job" % field)
    locked = item.get("locked_commit")
    if locked is not None and not (isinstance(locked, str) and is_sha(locked)):
        errors.append("%s.locked_commit: expected 40 hex characters" % field)
    callee = item.get("callee_onboarded")
    if callee is not None and not isinstance(callee, bool):
        errors.append("%s.callee_onboarded: expected true or false" % field)
    if level == "step" and callee is not None:
        errors.append("%s.callee_onboarded: only allowed on a job-level reference" % field)
    if level == "job" and locked is not None:
        errors.append("%s.locked_commit: not allowed on a job-level reference" % field)
    if level == "job" and callee is None and sc_lock:
        errors.append("%s.callee_onboarded: required for a job-level reference when require_lockfile is on" % field)
    if isinstance(ref, str) and level in LEVELS:
        parsed, why = parse_use(ref, level)
        if parsed is None:
            errors.append("%s.ref: %s: %s" % (field, show(ref), why))
        elif len(errors) == before:
            return Use(ref, level, parsed[0], parsed[1], locked, callee)
    return None


def parse_scenario(blob: bytes) -> Tuple[Optional[Scenario], List[str]]:
    data, why = load_json(blob)
    if why:
        return None, [why]
    errors: List[str] = []
    if not isinstance(data, dict):
        return None, ["top level: expected an object"]
    policy = data.get("policy")
    flags = {}
    allow: List[Pattern] = []
    block: List[Pattern] = []
    if not isinstance(policy, dict):
        errors.append("policy: missing or not an object")
        policy = {}
    for key in ("sha_pinning_required", "require_lockfile"):
        if not isinstance(policy.get(key), bool):
            errors.append("policy.%s: missing or not true or false" % key)
        else:
            flags[key] = policy[key]
    if "allow" not in policy:
        errors.append("policy.allow: missing")
    else:
        allow = parse_patterns(policy["allow"], "policy.allow", errors)
    if "block" not in policy:
        errors.append("policy.block: missing")
    else:
        block = parse_patterns(policy["block"], "policy.block", errors)
    sc_lock = flags.get("require_lockfile", False)
    workflows: List[Workflow] = []
    raw = data.get("workflows")
    if not isinstance(raw, list):
        errors.append("workflows: missing or not a list")
        raw = []
    for i, wf in enumerate(raw):
        field = "workflows[%d]" % i
        if not isinstance(wf, dict):
            errors.append("%s: expected an object" % field)
            continue
        path = wf.get("path")
        if not isinstance(path, str) or path == "":
            errors.append("%s.path: missing or not a non-empty string" % field)
        if not isinstance(wf.get("onboarded"), bool):
            errors.append("%s.onboarded: missing or not true or false" % field)
        entries = wf.get("uses")
        uses: List[Use] = []
        if not isinstance(entries, list):
            errors.append("%s.uses: missing or not a list" % field)
            entries = []
        for j, item in enumerate(entries):
            use = parse_use_entry(item, "%s.uses[%d]" % (field, j), sc_lock, errors)
            if use is not None:
                uses.append(use)
        if isinstance(path, str) and isinstance(wf.get("onboarded"), bool):
            workflows.append(Workflow(path, wf["onboarded"], uses))
    if errors:
        return None, errors
    return Scenario(flags["sha_pinning_required"], flags["require_lockfile"], allow, block, workflows), []
