from typing import List, Tuple

from .model import Pattern, Scenario, Use, Workflow, is_sha, show
from .rules import NOTE, REASON_JOB_LOCK, REASON_LOCKED_TAG


def matches(pattern: Pattern, path: str, version: str) -> bool:
    if pattern.kind == "any":
        return True
    if pattern.kind == "owner":
        return path.split("/")[0] == pattern.owner
    return path == pattern.path and (pattern.version == "*" or pattern.version == version)


def evaluate(sc: Scenario, wf: Workflow, use: Use) -> Tuple[List[str], List[str]]:
    reasons: List[str] = []
    warnings: List[str] = []
    if use.level == "step":
        if sc.sha and not wf.onboarded and not is_sha(use.version):
            reasons.append("sha-pinning")
        if sc.lock and not wf.onboarded:
            reasons.append("require-lockfile")
    elif sc.lock and not use.callee:
        reasons.append(REASON_JOB_LOCK)
    locked_used = use.level == "step" and wf.onboarded and use.locked is not None
    version = use.locked if (locked_used and use.locked is not None) else use.version
    if sc.allow and not any(matches(p, use.path, version) for p in sc.allow):
        tag_would_match = locked_used and any(matches(p, use.path, use.version) for p in sc.allow)
        reasons.append("not-in-allow-list" + (REASON_LOCKED_TAG if tag_would_match else ""))
    if any(matches(p, use.path, version) for p in sc.block):
        reasons.append("block-list")
    if locked_used:
        for p in sc.block:
            if matches(p, use.path, use.version) and not matches(p, use.path, version):
                warnings.append("block entry %s is written as a tag and does not match the locked commit" % p.text)
    return reasons, warnings


def render(sc: Scenario) -> Tuple[str, int]:
    lines = ["policy: sha_pinning_required=%s require_lockfile=%s allow=%d block=%d" % (
        str(sc.sha).lower(), str(sc.lock).lower(), len(sc.allow), len(sc.block))]
    total = 0
    blocked = 0
    for wf in sc.workflows:
        lines.append("workflow: %s onboarded=%s" % (show(wf.path), str(wf.onboarded).lower()))
        for use in wf.uses:
            reasons, warnings = evaluate(sc, wf, use)
            total += 1
            if reasons:
                blocked += 1
                lines.append("  %s %s: blocked: %s" % (use.level, use.ref, ", ".join(reasons)))
            else:
                lines.append("  %s %s: allowed" % (use.level, use.ref))
            for w in warnings:
                lines.append("  warning: %s (%s)" % (w, use.ref))
    lines.append("references: %d, allowed: %d, blocked: %d" % (total, total - blocked, blocked))
    lines.append(NOTE)
    return "".join(x + chr(10) for x in lines), blocked
