from typing import Tuple

MAX_BYTES: int = 1000000
MAX_JSON_DEPTH: int = 64
HEX: str = "0123456789abcdefABCDEF"
NAME_CHARS: str = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-"
VERSION_CHARS: str = NAME_CHARS + "/"
LEVELS: Tuple[str, ...] = ("step", "job")

REASON_JOB_LOCK: str = "require-lockfile (reusable workflow not onboarded in its own repository)"
REASON_LOCKED_TAG: str = " (the locked commit does not match a tag entry)"

USAGE: str = "error: expected one argument: SCENARIO_JSON_FILE or -"
NOTE: str = "note: models documented behaviour only; GitHub's server decides; allowed does not mean an action is safe; not a vulnerability scanner."
