import contextlib
import io
import json
import os
import sys
import unittest
from typing import Any, Dict, List, Optional, Union

from actions_policy_check.checks import evaluate, matches
from actions_policy_check.cli import main
from actions_policy_check.model import parse_pattern, parse_scenario
from actions_policy_check.rules import NOTE, REASON_JOB_LOCK

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SHA = "1a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d"
SHA2 = "2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e"


def policy(sha: bool, lock: bool, allow: Optional[List[str]] = None, block: Optional[List[str]] = None) -> Dict[str, Any]:
    return {"sha_pinning_required": sha, "require_lockfile": lock, "allow": allow or [], "block": block or []}


def use(ref: str, level: str = "step", **extra: Any) -> Dict[str, Any]:
    item: Dict[str, Any] = {"ref": ref, "level": level}
    item.update(extra)
    return item


def wf(onboarded: bool, *uses: Dict[str, Any]) -> Dict[str, Any]:
    return {"path": "wf.yml", "onboarded": onboarded, "uses": list(uses)}


def scenario(pol: Dict[str, Any], *workflows: Dict[str, Any]) -> bytes:
    return json.dumps({"policy": pol, "workflows": list(workflows)}).encode("utf-8")


def verdicts(blob: bytes) -> List[List[str]]:
    sc, errors = parse_scenario(blob)
    assert sc is not None, errors
    return [evaluate(sc, w, u)[0] for w in sc.workflows for u in w.uses]


def run(args: List[str], stdin: Optional[Union[str, bytes]] = None) -> List[object]:
    out, err = io.StringIO(), io.StringIO()
    saved = sys.stdin
    if stdin is not None:
        raw = stdin if isinstance(stdin, bytes) else stdin.encode("utf-8")
        sys.stdin = io.TextIOWrapper(io.BytesIO(raw), encoding="utf-8")
    try:
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main(args)
    finally:
        sys.stdin = saved
    return [code, out.getvalue(), err.getvalue()]


def sample(name: str) -> str:
    return os.path.join(ROOT, "samples", name)


def errors_of(blob: bytes) -> List[str]:
    sc, errors = parse_scenario(blob)
    assert sc is None
    return errors


class PolicyTests(unittest.TestCase):
    def test_policy_interaction_three_cases(self) -> None:
        both = policy(True, True)
        self.assertEqual(verdicts(scenario(both, wf(True, use("a/b@v1")))), [[]])
        self.assertEqual(verdicts(scenario(both, wf(False, use("a/b@" + SHA)))), [["require-lockfile"]])
        self.assertEqual(verdicts(scenario(both, wf(False, use("a/b@v1")))), [["sha-pinning", "require-lockfile"]])
        only_sha = policy(True, False)
        self.assertEqual(verdicts(scenario(only_sha, wf(False, use("a/b@" + SHA)))), [[]])
        self.assertEqual(verdicts(scenario(only_sha, wf(False, use("a/b@v1")))), [["sha-pinning"]])
        self.assertEqual(verdicts(scenario(policy(False, True), wf(False, use("a/b@v1")))), [["require-lockfile"]])
        self.assertEqual(verdicts(scenario(policy(False, False), wf(False, use("a/b@v1"), use("a/c@" + SHA)))), [[], []])

    def test_pinned_means_forty_hex(self) -> None:
        only_sha = policy(True, False)
        for ref, blocked in (("a/b@" + SHA.upper(), False), ("a/b@" + SHA[:39], True), ("a/b@" + SHA + "0", True), ("a/b@v1.2.3", True),
                             ("a/b@" + "g" * 40, True), ("a/b@main", True)):
            self.assertEqual(verdicts(scenario(only_sha, wf(False, use(ref)))), [["sha-pinning"]] if blocked else [[]], ref)

    def test_blocklist_overrides_allow_and_not_in_allow(self) -> None:
        pol = policy(False, False, ["a/*", "c/d@v1"], ["a/old@*", "c/d@v1"])
        got = verdicts(scenario(pol, wf(False, use("a/new@v1"), use("a/old@v2"), use("c/d@v1"), use("c/d@v2"), use("z/z@v1"))))
        self.assertEqual(got, [[], ["block-list"], ["block-list"], ["not-in-allow-list"], ["not-in-allow-list"]])
        only_block = policy(False, False, [], ["z/z@*"])
        self.assertEqual(verdicts(scenario(only_block, wf(False, use("a/b@v1"), use("z/z@v9")))), [[], ["block-list"]])
        both = policy(False, False, ["a/*"], ["z/z@*"])
        self.assertEqual(verdicts(scenario(both, wf(False, use("z/z@v1")))), [["not-in-allow-list", "block-list"]])

    def test_pattern_forms_and_matching(self) -> None:
        def hit(text: str, path: str, version: str) -> bool:
            pattern, why = parse_pattern(text)
            assert pattern is not None, why
            return matches(pattern, path, version)

        self.assertTrue(hit("*", "a/b", "v1"))
        self.assertTrue(hit("a/*", "a/b", "v1"))
        self.assertTrue(hit("a/*", "a/b/sub/x.yml", "v1"))
        self.assertFalse(hit("a/*", "ab/b", "v1"))
        self.assertTrue(hit("a/b@*", "a/b", "v9"))
        self.assertFalse(hit("a/b@*", "a/c", "v9"))
        self.assertFalse(hit("a/b@*", "a/b/sub", "v9"))
        self.assertTrue(hit("a/b@v1", "a/b", "v1"))
        self.assertFalse(hit("a/b@v1", "a/b", "v2"))
        self.assertFalse(hit("A/b@v1", "a/b", "v1"))
        self.assertTrue(hit("a/b/.github/workflows/x.yml@v1", "a/b/.github/workflows/x.yml", "v1"))
        self.assertTrue(hit("a/b@" + SHA, "a/b", SHA))
        self.assertTrue(hit("a/b@v1/x", "a/b", "v1/x"))

    def test_unlisted_pattern_forms_exit_two(self) -> None:
        for text in ("", "!a/b@v1", "a*/*", "*/octocat@*", "a/b*@v1", "a/b@v*", "a/*/c@v1", "a/b", "a", "a/b@", "@v1", "a/b@v1@v2", "a//b@v1",
                     "a/b/*", "**", "a/**", "a/b@**", "docker://x@v1", "./x@v1", "a b/c@v1", "a/b@v 1"):
            pattern, why = parse_pattern(text)
            self.assertIsNone(pattern, text)
            self.assertNotEqual(why, "", text)
        errs = errors_of(scenario(policy(False, False, ["a*/*"], ["a/b"]), wf(False)))
        self.assertEqual(len(errs), 2)
        self.assertTrue(errs[0].startswith("policy.allow[0]: a*/*: "))
        self.assertTrue(errs[1].startswith("policy.block[0]: a/b: "))

    def test_locked_commit_matching(self) -> None:
        def with_allow(entry: str, version: str = "v6") -> List[List[str]]:
            return verdicts(scenario(policy(False, False, [entry]), wf(True, use("actions/checkout@" + version, locked_commit=SHA))))

        self.assertEqual(with_allow("actions/checkout@v6"), [["not-in-allow-list (the locked commit does not match a tag entry)"]])
        self.assertEqual(with_allow("actions/checkout@*"), [[]])
        self.assertEqual(with_allow("actions/*"), [[]])
        self.assertEqual(with_allow("actions/checkout@" + SHA), [[]])
        self.assertEqual(with_allow("actions/checkout@" + SHA2), [["not-in-allow-list"]])
        not_onboarded = scenario(policy(False, False, ["actions/checkout@v6"]), wf(False, use("actions/checkout@v6", locked_commit=SHA)))
        self.assertEqual(verdicts(not_onboarded), [[]])
        no_lock = scenario(policy(False, False, ["actions/checkout@v6"]), wf(True, use("actions/checkout@v6")))
        self.assertEqual(verdicts(no_lock), [[]])

    def test_block_entry_tag_versus_locked_warning(self) -> None:
        blob = scenario(policy(False, False, [], ["a/b@v1", "a/b@" + SHA, "a/c@*"]), wf(True, use("a/b@v1", locked_commit=SHA), use("a/c@v1", locked_commit=SHA2)))
        sc, errors = parse_scenario(blob)
        assert sc is not None, errors
        first = evaluate(sc, sc.workflows[0], sc.workflows[0].uses[0])
        self.assertEqual(first[0], ["block-list"])
        self.assertEqual(first[1], ["block entry a/b@v1 is written as a tag and does not match the locked commit"])
        second = evaluate(sc, sc.workflows[0], sc.workflows[0].uses[1])
        self.assertEqual(second, (["block-list"], []))
        only_tag = scenario(policy(False, False, [], ["a/b@v1"]), wf(True, use("a/b@v1", locked_commit=SHA)))
        self.assertEqual(verdicts(only_tag), [[]])
        self.assertIn("warning: block entry a/b@v1 is written as a tag and does not match the locked commit (a/b@v1)" + chr(10), run(["-"], only_tag)[1])
        self.assertEqual(verdicts(scenario(policy(False, False, [], ["a/b@v1"]), wf(False, use("a/b@v1", locked_commit=SHA)))), [["block-list"]])

    def test_reusable_workflows(self) -> None:
        flow = "o/r/.github/workflows/f.yml@"
        lock = policy(False, True)
        self.assertEqual(verdicts(scenario(lock, wf(True, use(flow + "v1", "job", callee_onboarded=True)))), [[]])
        self.assertEqual(verdicts(scenario(lock, wf(True, use(flow + "v1", "job", callee_onboarded=False)))), [[REASON_JOB_LOCK]])
        self.assertEqual(verdicts(scenario(lock, wf(False, use(flow + "v1", "job", callee_onboarded=True)))), [[]])
        self.assertEqual(verdicts(scenario(lock, wf(True, use(flow + SHA, "job", callee_onboarded=False)))), [[REASON_JOB_LOCK]])
        sha = policy(True, False)
        self.assertEqual(verdicts(scenario(sha, wf(False, use(flow + "v1", "job"), use(flow + SHA, "job")))), [[], []])
        self.assertEqual(verdicts(scenario(sha, wf(True, use(flow + "v1", "job", callee_onboarded=False)))), [[]])
        both = policy(True, True, ["o/*"])
        self.assertEqual(verdicts(scenario(both, wf(True, use(flow + "v1", "job", callee_onboarded=True)))), [[]])

    def test_bad_input_names_field(self) -> None:
        good = policy(False, False)
        self.assertIn("policy: missing or not an object", errors_of(json.dumps({"workflows": []}).encode("utf-8")))
        self.assertEqual(errors_of(json.dumps({"policy": good}).encode("utf-8")), ["workflows: missing or not a list"])
        cases = [
            (wf(True, {"level": "step"}), "workflows[0].uses[0].ref: missing or not a string"),
            (wf(True, {"ref": "a/b@v1"}), "workflows[0].uses[0].level: missing or not one of step, job"),
            (wf(True, use("a/b@v1", "container")), "workflows[0].uses[0].level: missing or not one of step, job"),
            (wf(True, use("a/b@v1", locked_commit="abc")), "workflows[0].uses[0].locked_commit: expected 40 hex characters"),
            (wf(True, use("a/b@v1", locked_commit=SHA + "0")), "workflows[0].uses[0].locked_commit: expected 40 hex characters"),
            (wf(True, use("a/b@v1", locked_commit=5)), "workflows[0].uses[0].locked_commit: expected 40 hex characters"),
            (wf(True, use("a/b@v1", callee_onboarded=True)), "workflows[0].uses[0].callee_onboarded: only allowed on a job-level reference"),
            (wf(True, use("a/b/c.yml@v1", "job", locked_commit=SHA)), "workflows[0].uses[0].locked_commit: not allowed on a job-level reference"),
            (wf(True, use("a/b/c.yml@v1", "job", callee_onboarded="yes")), "workflows[0].uses[0].callee_onboarded: expected true or false"),
            (wf(True, use("a/b@v1", "job")), "workflows[0].uses[0].ref: a/b@v1: expected OWNER/REPOSITORY/PATH/FILENAME@TAG-OR-SHA"),
            (wf(True, use("a@v1")), "workflows[0].uses[0].ref: a@v1: expected OWNER/REPOSITORY@TAG-OR-SHA"),
            (wf(True, use("./x")), "workflows[0].uses[0].ref: ./x: local and docker references are not modeled"),
            (wf(True, use("docker://x:1")), "workflows[0].uses[0].ref: docker://x:1: local and docker references are not modeled"),
            ({"onboarded": True, "uses": []}, "workflows[0].path: missing or not a non-empty string"),
            ({"path": "x", "uses": []}, "workflows[0].onboarded: missing or not true or false"),
            ({"path": "x", "onboarded": 1, "uses": []}, "workflows[0].onboarded: missing or not true or false"),
            ({"path": "x", "onboarded": True}, "workflows[0].uses: missing or not a list"),
            ("text", "workflows[0]: expected an object"),
        ]
        for item, want in cases:
            self.assertEqual(errors_of(scenario(good, item)), [want], want)
        self.assertEqual(errors_of(scenario(policy(False, True), wf(True, use("a/b/c.yml@v1", "job")))),
                         ["workflows[0].uses[0].callee_onboarded: required for a job-level reference when require_lockfile is on"])
        self.assertEqual(verdicts(scenario(policy(False, False), wf(True, use("a/b/c.yml@v1", "job")))), [[]])
        for key in ("sha_pinning_required", "require_lockfile"):
            broken = policy(False, False)
            broken[key] = 1
            self.assertEqual(errors_of(scenario(broken)), ["policy.%s: missing or not true or false" % key])
        listy = policy(False, False)
        listy["allow"] = "a/b@v1"
        listy["block"] = [5]
        self.assertEqual(errors_of(scenario(listy)), ["policy.allow: expected a list of patterns", "policy.block[0]: expected a string"])


class CliTests(unittest.TestCase):
    def test_sample_outputs_and_exit_codes(self) -> None:
        code, out, err = run([sample("sha_only.json")])
        self.assertEqual([code, err], [1, ""])
        self.assertEqual(out, chr(10).join([
            "policy: sha_pinning_required=true require_lockfile=false allow=0 block=0",
            "workflow: .github/workflows/b-pinned.yml onboarded=false",
            "  step acme-labs/checkout@" + SHA + ": allowed",
            "  step orbit-co/build@" + SHA2 + ": allowed",
            "workflow: .github/workflows/c-tags.yml onboarded=false",
            "  step acme-labs/checkout@v6: blocked: sha-pinning",
            "  step orbit-co/build@main: blocked: sha-pinning",
            "references: 4, allowed: 2, blocked: 2",
            NOTE,
        ]) + chr(10))
        for name, want in (("lockfile_cases.json", 1), ("allow_block.json", 1), ("locked.json", 1), ("reusable.json", 1),
                           ("reusable_sha_only.json", 0), ("all_allowed.json", 0), ("bad.json", 2)):
            self.assertEqual(run([sample(name)])[0], want, name)
        code, out, err = run([sample("lockfile_cases.json")])
        self.assertIn("references: 6, allowed: 2, blocked: 4" + chr(10), out)
        self.assertIn("  step acme-labs/checkout@v6: blocked: sha-pinning, require-lockfile" + chr(10), out)
        code, out, err = run([sample("locked.json")])
        self.assertIn("  step acme-labs/checkout@v6: blocked: not-in-allow-list (the locked commit does not match a tag entry)" + chr(10), out)
        code, out, err = run([sample("bad.json")])
        self.assertEqual(out, "")
        self.assertEqual(len(err.splitlines()), 12)
        self.assertIn("policy.allow[0]: acme-labs*/*: only whole-segment wildcards are supported", err)

    def test_stdin_and_file_errors_exit_two(self) -> None:
        usage = "error: expected one argument: SCENARIO_JSON_FILE or -" + chr(10)
        for args in ([], ["a", "b"], [""]):
            self.assertEqual(run(args), [2, "", usage], args)
        self.assertEqual(run(["missing.json"]), [2, "", "error: missing.json: cannot read the file" + chr(10)])
        self.assertEqual(run(["-"], "{"), [2, "", "error: -: not valid JSON" + chr(10)])
        self.assertEqual(run(["-"], ""), [2, "", "error: -: not valid JSON" + chr(10)])
        self.assertEqual(run(["-"], bytes([255, 254])), [2, "", "error: -: not UTF-8" + chr(10)])
        self.assertEqual(run(["-"], "[]"), [2, "", "error: -: top level: expected an object" + chr(10)])
        self.assertEqual(run(["-"], b" " * 1000001), [2, "", "error: -: over 1000000 bytes" + chr(10)])
        self.assertEqual(run(["-"], b"[" * 50000 + b"]" * 50000), [2, "", "error: -: JSON nested too deeply" + chr(10)])
        self.assertEqual(run(["-"], b'{"a":' * 50000 + b"0" + b"}" * 50000), [2, "", "error: -: JSON nested too deeply" + chr(10)])
        self.assertEqual(run(["-"], b"[" * 65 + b"]" * 65), [2, "", "error: -: JSON nested too deeply" + chr(10)])
        self.assertEqual(run(["-"], b"[" * 64 + b"]" * 64), [2, "", "error: -: top level: expected an object" + chr(10)])
        deep_in_obj = b'{"policy":{"sha_pinning_required":false,"require_lockfile":false,"allow":' + b"[" * 50000 + b"]" * 50000 + b',"block":[]},"workflows":[]}'
        self.assertEqual(run(["-"], deep_in_obj), [2, "", "error: -: JSON nested too deeply" + chr(10)])
        quoted_brackets = json.dumps({
            "policy": policy(False, False),
            "workflows": [{"path": r'\"' + "[" * 200 + r'\\' + "{" * 200, "onboarded": True, "uses": []}],
        }).encode("utf-8")
        self.assertEqual(run(["-"], quoted_brackets)[0], 0)
        code, out, err = run(["-"], scenario(policy(False, False), wf(False, use("a/b@v1"))))
        self.assertEqual([code, err], [0, ""])
        self.assertIn("references: 1, allowed: 1, blocked: 0" + chr(10), out)
        self.assertEqual(run(["-"], scenario(policy(False, False)))[1].splitlines()[1], "references: 0, allowed: 0, blocked: 0")
        long_name = "x" * 70 + chr(233)
        code, out, err = run(["-"], json.dumps({"policy": policy(False, False), "workflows": [{"path": long_name, "onboarded": True, "uses": []}]}).encode("utf-8"))
        self.assertEqual(code, 0)
        self.assertIn("workflow: " + "x" * 60 + "... onboarded=true" + chr(10), out)


if __name__ == "__main__":
    unittest.main()
