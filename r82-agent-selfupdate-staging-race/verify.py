#!/usr/bin/env python3
from __future__ import annotations

import json
import pathlib
import sys


def main() -> int:
    if len(sys.argv) != 2:
        print("usage: verify.py <evidence-directory>", file=sys.stderr)
        return 2

    evidence = pathlib.Path(sys.argv[1])
    result_path = evidence / "runtime" / "result.json"
    if not result_path.is_file():
        print("status=INVALID_RUNTIME")
        print("reason=result.json missing")
        return 2

    result = json.loads(result_path.read_text(encoding="utf-8-sig"))
    print(json.dumps(result, indent=2, sort_keys=True))
    status = result.get("status")
    if status == "STABLE_AGENT_RUNTIME_POSITIVE_SCOPE_REVIEW_REQUIRED":
        return 10
    if status == "RUNTIME_NEGATIVE_CLOSED":
        return 0
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
