"""Verify built sdist and wheel distributions before publishing to PyPI.

Uses Python 3.11+ standard library only.
"""

from __future__ import annotations

import argparse
import pathlib
import sys
import tarfile
import tomllib
import zipfile

FORBIDDEN_SDIST_DIRS = frozenset({"tests", "fixtures", "docs", ".github", "_local_ops", "scripts"})
REQUIRED_SDIST_FILES = ("pyproject.toml", "README.md", "KNOWN_LIMITATIONS.md", "LICENSE", "aegis_prep/__init__.py")


def _load_project_meta(pyproject_path: pathlib.Path) -> tuple[str, str]:
    data = tomllib.loads(pyproject_path.read_text(encoding="utf-8"))
    project = data["project"]
    return str(project["name"]), str(project["version"])


def verify_distributions(dist_dir: pathlib.Path, pyproject_path: pathlib.Path) -> list[str]:
    """Validate sdist and wheel in dist_dir against pyproject.toml. Returns list of error messages."""
    errors: list[str] = []
    if not dist_dir.is_dir():
        return [f"Distribution directory does not exist: {dist_dir}"]

    name, version = _load_project_meta(pyproject_path)
    norm_name = name.replace("-", "_")

    sdists = sorted(dist_dir.glob("*.tar.gz"))
    wheels = sorted(dist_dir.glob("*.whl"))

    if len(sdists) != 1:
        errors.append(f"Expected exactly 1 sdist (*.tar.gz) in {dist_dir}, found {len(sdists)}: {[p.name for p in sdists]}")
    if len(wheels) != 1:
        errors.append(f"Expected exactly 1 wheel (*.whl) in {dist_dir}, found {len(wheels)}: {[p.name for p in wheels]}")
    if errors:
        return errors

    sdist_path = sdists[0]
    wheel_path = wheels[0]

    expected_sdist = f"{norm_name}-{version}.tar.gz"
    if sdist_path.name != expected_sdist:
        errors.append(f"sdist filename mismatch: expected {expected_sdist!r}, got {sdist_path.name!r}")

    expected_wheel_prefix = f"{norm_name}-{version}-"
    if not wheel_path.name.startswith(expected_wheel_prefix):
        errors.append(f"wheel filename version mismatch: expected prefix {expected_wheel_prefix!r}, got {wheel_path.name!r}")

    # Inspect sdist
    sdist_root = f"{norm_name}-{version}"
    sdist_rel_files: set[str] = set()
    with tarfile.open(sdist_path, "r:gz") as tf:
        for member in tf.getmembers():
            member_name = member.name.lstrip("./")
            if not member_name or member_name == sdist_root:
                continue
            prefix = f"{sdist_root}/"
            if not member_name.startswith(prefix):
                errors.append(f"sdist entry outside expected root {prefix!r}: {member.name!r}")
                continue
            rel = member_name[len(prefix) :]
            if not rel:
                continue
            parts = pathlib.PurePosixPath(rel).parts
            for forbidden in FORBIDDEN_SDIST_DIRS:
                if forbidden in parts:
                    errors.append(f"Forbidden path {forbidden!r} found in sdist: {rel}")
                    break
            if member.isfile():
                sdist_rel_files.add(rel)

    for req in REQUIRED_SDIST_FILES:
        if req not in sdist_rel_files:
            errors.append(f"Required file missing from sdist: {req}")

    # Inspect wheel
    allowed_dist_info_prefix = f"{norm_name}-{version}.dist-info/"
    allowed_pkg_prefix = f"{norm_name}/"
    wheel_files: list[str] = []
    with zipfile.ZipFile(wheel_path, "r") as zf:
        for info in zf.infolist():
            entry = info.filename
            wheel_files.append(entry)
            if not (entry.startswith(allowed_pkg_prefix) or entry.startswith(allowed_dist_info_prefix)):
                errors.append(
                    f"Unexpected entry in wheel (only {allowed_pkg_prefix!r} and {allowed_dist_info_prefix!r} allowed): {entry}"
                )

    if f"{allowed_pkg_prefix}__init__.py" not in wheel_files:
        errors.append(f"Missing {allowed_pkg_prefix}__init__.py in wheel")
    if f"{allowed_dist_info_prefix}METADATA" not in wheel_files:
        errors.append(f"Missing {allowed_dist_info_prefix}METADATA in wheel")

    return errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify built sdist and wheel contents for aegis-prep.")
    parser.add_argument("--dist-dir", default="dist", help="Directory containing built .tar.gz and .whl files (default: dist)")
    parser.add_argument("--pyproject", default="pyproject.toml", help="Path to pyproject.toml (default: pyproject.toml)")
    args = parser.parse_args(argv)

    dist_dir = pathlib.Path(args.dist_dir)
    pyproject_path = pathlib.Path(args.pyproject)
    errors = verify_distributions(dist_dir, pyproject_path)
    if errors:
        for err in errors:
            print(f"[check_dist] ERROR: {err}", file=sys.stderr)
        return 1

    name, version = _load_project_meta(pyproject_path)
    print(f"[check_dist] OK: verified sdist and wheel for {name}=={version} in {dist_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
