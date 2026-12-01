#!/usr/bin/env python3
from __future__ import annotations

import hashlib
import pathlib
import sys


def replace_once(text: str, old: str, new: str, label: str) -> str:
    count = text.count(old)
    if count != 1:
        raise SystemExit(f"{label}: expected exactly one target, found {count}")
    print(f"R82_REPAIR={label}")
    return text.replace(old, new)


def main() -> int:
    if len(sys.argv) != 2:
        print("usage: repair_source.py <R82SelfUpdateStagingRaceL0.cs>", file=sys.stderr)
        return 2

    path = pathlib.Path(sys.argv[1])
    text = path.read_text(encoding="utf-8")
    if not text.startswith("#nullable enable\n"):
        text = "#nullable enable\n" + text
        print("R82_REPAIR=nullable context")

    text = replace_once(
        text,
        '            string version = $"5.282.0-r82-{name}-{Guid.NewGuid():N}";',
        '            string version = name == "control" ? "5.282.981" : "5.282.982";',
        "canonical distinct PackageVersion values",
    )
    text = replace_once(
        text,
        "                Version = version,",
        "                Version = new PackageVersion(version),",
        "PackageMetadata Version type",
    )
    text = replace_once(
        text,
        '            string attackerLog = Path.Combine(evidenceRoot, $"{name}-attacker.log");',
        '            string attackerLog = Path.Combine(evidenceRoot, $"{name}-attacker.log");\n'
        '            string attackerSeen = Path.Combine(work, $"r82-{name}-staging-seen");',
        "attacker seen sentinel path",
    )
    text = replace_once(
        text,
        '                    "payload=/__w/" + Path.GetFileName(payload),',
        '                    "payload=/__w/" + Path.GetFileName(payload),\n'
        '                    "seenfile=/__w/" + Path.GetFileName(attackerSeen),',
        "container seen sentinel mapping",
    )
    text = replace_once(
        text,
        '                    "    seen=1",\n'
        '                    "    cp \\\"$payload\\\" \\\"$target.r82-new\\\"",',
        '                    "    seen=1",\n'
        '                    "    echo 1 > \\\"$seenfile\\\"",\n'
        '                    "    cp \\\"$payload\\\" \\\"$target.r82-new\\\"",',
        "container staging observation write",
    )
    text = replace_once(
        text,
        '            bool attackerSawTarget = File.Exists(attackerLog) &&\n'
        '                (await File.ReadAllTextAsync(attackerLog)).Contains("R82_ATTACKER_STARTED", StringComparison.Ordinal);',
        '            bool attackerSawTarget = File.Exists(attackerSeen);',
        "sentinel-backed staging observation",
    )
    text = replace_once(
        text,
        '                _listener.Stop();\n'
        '                if (_loop is not null)',
        '                _listener.Stop();\n'
        '                _listener.Dispose();\n'
        '                if (_loop is not null)',
        "TcpListener disposal",
    )

    path.write_text(text, encoding="utf-8")
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    print(f"R82_PATCHED_SOURCE_SHA256={digest}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
