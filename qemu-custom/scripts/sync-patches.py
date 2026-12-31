#!/usr/bin/env python3
"""Export or verify OSKit QEMU patches between OSKit/QEMU git commits and qemu-custom/patches/.

Always invoke via:
    uv run python qemu-custom/scripts/sync-patches.py [--verify]
"""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
from pathlib import Path


def parse_version_file(version_path: Path) -> dict[str, str]:
    values: dict[str, str] = {}
    for raw_line in version_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        values[k.strip()] = v.strip()
    return values


def classify_subject(subject: str) -> str:
    lower = subject.lower()
    if any(
        lower.startswith(prefix)
        for prefix in ("whpx", "io/channel-file", "mem/win32", "win32", "windows")
    ):
        return "windows"
    if any(lower.startswith(prefix) for prefix in ("hvf", "macos", "darwin")):
        return "macos"
    if any(lower.startswith(prefix) for prefix in ("kvm", "linux", "vhost")):
        return "linux"
    return "common"


def slugify(subject: str) -> str:
    slug = subject.lower()
    slug = re.sub(r"[^a-z0-9]+", "-", slug).strip("-")
    return slug[:64].rstrip("-") or "patch"


def git_output(repo: Path, args: list[str]) -> str:
    proc = subprocess.run(
        ["git", "-C", str(repo), *args],
        check=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    return proc.stdout


def list_commits(repo: Path, base_ref: str) -> list[tuple[str, str]]:
    out = git_output(repo, ["log", "--reverse", "--format=%H\t%s", f"{base_ref}..HEAD"])
    commits: list[tuple[str, str]] = []
    for line in out.splitlines():
        if not line.strip():
            continue
        sha, subj = line.split("\t", 1)
        commits.append((sha.strip(), subj.strip()))
    return commits


def format_patch_content(repo: Path, sha: str, index: int, total: int) -> str:
    # Deterministic patch output independent of local git configuration
    # (core.abbrev, diff.stat*, diff.noprefix, format.numbered, etc.).
    out = git_output(
        repo,
        [
            "-c",
            "core.abbrev=40",
            "-c",
            "diff.noprefix=false",
            "-c",
            "diff.mnemonicPrefix=false",
            "-c",
            "diff.renames=true",
            "-c",
            "format.numbered=false",
            "format-patch",
            "-1",
            sha,
            "--stdout",
            "--no-signature",
            "--zero-commit",
            "--no-stat",
            "--full-index",
            "--subject-prefix=PATCH",
            f"--start-number={index}",
        ],
    )
    return out


def ensure_category_dirs(patches_dir: Path) -> list[Path]:
    categories = ["common", "linux", "windows", "macos"]
    dirs: list[Path] = []
    for cat in categories:
        d = patches_dir / cat
        d.mkdir(parents=True, exist_ok=True)
        gitkeep = d / ".gitkeep"
        if not gitkeep.exists():
            gitkeep.write_text("", encoding="utf-8")
        dirs.append(d)
    return dirs


def export_patches(repo: Path, patches_dir: Path, base_ref: str) -> int:
    ensure_category_dirs(patches_dir)
    for old_patch in patches_dir.rglob("*.patch"):
        old_patch.unlink()

    commits = list_commits(repo, base_ref)
    series_lines: list[str] = []

    for idx, (sha, subject) in enumerate(commits, start=1):
        category = classify_subject(subject)
        filename = f"{idx:04d}-{slugify(subject)}.patch"
        rel_path = f"{category}/{filename}"
        out_path = patches_dir / rel_path
        patch_text = format_patch_content(repo, sha, idx, len(commits))
        out_path.write_text(patch_text, encoding="utf-8")
        series_lines.append(rel_path)
        print(f"[sync-patches] exported {rel_path} ({sha[:7]} {subject})")

    (patches_dir / "series").write_text(
        "\n".join(series_lines) + ("\n" if series_lines else ""),
        encoding="utf-8",
    )
    print(f"[sync-patches] total exported patches: {len(commits)}")
    return 0


def verify_patches(repo: Path, patches_dir: Path, base_ref: str) -> int:
    series_file = patches_dir / "series"
    if not series_file.exists():
        print("[sync-patches] ERROR: missing patches/series", file=sys.stderr)
        return 1

    series_entries = [
        line.strip()
        for line in series_file.read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]
    commits = list_commits(repo, base_ref)
    if len(series_entries) != len(commits):
        print(
            f"[sync-patches] ERROR: series count ({len(series_entries)}) != "
            f"git commit count ({len(commits)})",
            file=sys.stderr,
        )
        return 1

    for idx, ((sha, subject), rel_path) in enumerate(
        zip(commits, series_entries), start=1
    ):
        patch_file = patches_dir / rel_path
        if not patch_file.is_file():
            print(f"[sync-patches] ERROR: missing {patch_file}", file=sys.stderr)
            return 1
        expected = format_patch_content(repo, sha, idx, len(commits))
        actual = patch_file.read_text(encoding="utf-8")
        if expected != actual:
            print(
                f"[sync-patches] ERROR: content mismatch for {rel_path} ({sha[:7]} {subject})",
                file=sys.stderr,
            )
            return 1

    print(f"[sync-patches] verified {len(commits)} patch(es) match {base_ref}..HEAD")
    return 0


def main() -> int:
    root = Path(__file__).resolve().parents[2]
    default_repo = root / "QEMU"
    default_custom = root / "qemu-custom"
    version_info = parse_version_file(default_custom / "VERSION")
    default_base = version_info.get("QEMU_COMMIT", "v11.2.0")

    parser = argparse.ArgumentParser(description="Sync OSKit QEMU patches")
    parser.add_argument("--repo", type=Path, default=default_repo)
    parser.add_argument("--patches-dir", type=Path, default=default_custom / "patches")
    parser.add_argument("--base", default=default_base)
    parser.add_argument("--verify", action="store_true", help="Verify exported patches match git history")
    args = parser.parse_args()

    if args.verify:
        return verify_patches(args.repo, args.patches_dir, args.base)
    return export_patches(args.repo, args.patches_dir, args.base)


if __name__ == "__main__":
    raise SystemExit(main())
