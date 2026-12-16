"""Check that the bundle's exact wheel pins satisfy the runtime's direct requirements."""

from __future__ import annotations

import argparse
import sys
import tomllib
from pathlib import Path

from packaging.requirements import Requirement
from packaging.utils import canonicalize_name
from packaging.version import Version

ROOT = Path(__file__).resolve().parents[1]


def read_pins(lock: Path) -> dict[str, Version]:
    pins: dict[str, Version] = {}
    for number, line in enumerate(lock.read_text(encoding="utf-8").splitlines(), 1):
        entry = line.split("#", 1)[0].strip()
        if not entry:
            continue
        try:
            requirement = Requirement(entry)
            specs = list(requirement.specifier)
            if requirement.url or requirement.extras or requirement.marker or len(specs) != 1 or specs[0].operator != "==":
                raise ValueError("expected a single unconditional exact version")
            version = Version(specs[0].version)
            name = canonicalize_name(requirement.name)
            if name in pins:
                raise ValueError(f"duplicate pin for {name}")
            pins[name] = version
        except ValueError as exc:
            raise ValueError(f"{lock.name}:{number}: {exc}") from exc
    return pins


def check(runtime_dir: Path) -> dict[str, Version]:
    lock = runtime_dir / "requirements-runtime.lock"
    pins = read_pins(lock)
    with (runtime_dir / "pyproject.toml").open("rb") as source:
        dependencies = tomllib.load(source)["project"]["dependencies"]
    if not dependencies:
        raise ValueError("runtime direct dependency list is empty")
    for item in dependencies:
        requirement = Requirement(item)
        if requirement.url or requirement.marker or requirement.extras:
            raise ValueError(f"{requirement}: direct URLs, extras and conditional requirements need an explicit lock policy")
        name = canonicalize_name(requirement.name)
        version = pins.get(name)
        if version is None:
            raise ValueError(f"{name} is required by pyproject.toml but not pinned in {lock.name}")
        if version not in requirement.specifier:
            raise ValueError(f"{name}=={version} does not satisfy {requirement}")
    return pins


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runtime-dir", type=Path, default=ROOT / "services" / "runtime")
    options = parser.parse_args()
    try:
        pins = check(options.runtime_dir)
    except (KeyError, OSError, ValueError) as exc:
        print(f"Runtime lock check failed: {exc}", file=sys.stderr)
        return 1
    print(f"Runtime lock check passed: {len(pins)} exact pins satisfy the declared direct requirements.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
