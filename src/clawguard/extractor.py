"""
ClawGuard — ZIP Extractor & Context Builder
CLI helper that unpacks a ClawHub skill .zip and collects all
contents into a single context.txt for the scanner agent.
"""

import os
import sys
import zipfile
import argparse
from pathlib import Path
from datetime import datetime

# File types to include in context
INCLUDE_EXTENSIONS = {
    ".md", ".txt", ".yaml", ".yml", ".json",
    ".py", ".js", ".ts", ".sh", ".bash",
    ".toml", ".cfg", ".ini", ".env.example",
    ".html", ".xml", ".rb", ".go", ".rs",
}

# Files to always prioritize at the top of context
PRIORITY_FILES = {
    "skill.md", "readme.md", "manifest.yaml",
    "manifest.yml", "package.json", "pyproject.toml",
    "requirements.txt", "setup.py", "setup.cfg",
}

# Hard skip — binary, media, compiled
SKIP_EXTENSIONS = {
    ".png", ".jpg", ".jpeg", ".gif", ".ico", ".svg",
    ".woff", ".woff2", ".ttf", ".eot",
    ".zip", ".tar", ".gz", ".rar",
    ".pyc", ".pyo", ".pyd", ".so", ".dll", ".exe",
    ".pdf", ".docx", ".xlsx",
    ".lock",  # lockfiles are noise
}

MAX_FILE_SIZE_BYTES = 500_000   # skip files over 500KB
MAX_TOTAL_CONTEXT_BYTES = 4_000_000  # 4MB total context cap


def extract_zip(zip_path: str, extract_to: str) -> list[str]:
    """Extract zip to a temp directory. Returns list of extracted file paths."""
    os.makedirs(extract_to, exist_ok=True)
    extracted = []

    with zipfile.ZipFile(zip_path, "r") as zf:
        # Security check — zip slip protection
        for member in zf.namelist():
            member_path = os.path.realpath(os.path.join(extract_to, member))
            if not member_path.startswith(os.path.realpath(extract_to)):
                print(f"  ⚠️  ZIP SLIP DETECTED — skipping: {member}")
                continue
            zf.extract(member, extract_to)
            extracted.append(os.path.join(extract_to, member))

    return extracted


def collect_files(root_dir: str) -> tuple[list, list]:
    """
    Walk extracted directory and return (priority_files, other_files).
    Sorted: SKILL.md first, then alphabetical.
    """
    priority = []
    others = []

    for dirpath, _, filenames in os.walk(root_dir):
        for fname in filenames:
            fpath = os.path.join(dirpath, fname)
            ext = Path(fname).suffix.lower()
            fname_lower = fname.lower()

            if ext in SKIP_EXTENSIONS:
                continue
            if ext not in INCLUDE_EXTENSIONS:
                # include extensionless files if small (could be scripts)
                if os.path.getsize(fpath) > 50_000:
                    continue

            if os.path.getsize(fpath) > MAX_FILE_SIZE_BYTES:
                print(f"  ⏭  Skipping large file: {fname} ({os.path.getsize(fpath)//1024}KB)")
                continue

            if fname_lower in PRIORITY_FILES:
                priority.append(fpath)
            else:
                others.append(fpath)

    priority.sort(key=lambda p: (
        0 if Path(p).name.lower() == "skill.md" else
        1 if Path(p).name.lower() == "readme.md" else
        2
    ))
    others.sort()
    return priority, others


def read_file_safe(fpath: str) -> str:
    """Read file with fallback encoding handling."""
    try:
        with open(fpath, "r", encoding="utf-8") as f:
            return f.read()
    except UnicodeDecodeError:
        try:
            with open(fpath, "r", encoding="latin-1") as f:
                return f.read()
        except Exception:
            return "[BINARY OR UNREADABLE CONTENT]"
    except Exception as e:
        return f"[ERROR READING FILE: {e}]"


def build_context(
    zip_path: str,
    output_path: str = "context.txt",
    work_dir: str = ".clawguard_tmp"
) -> str:
    """
    Main entry point.
    Extracts zip → collects files → writes context.txt
    Returns path to context.txt.
    """
    zip_path = os.path.abspath(zip_path)
    work_dir = os.path.abspath(work_dir)
    output_path = os.path.abspath(output_path)

    print(f"\n🔍 ClawGuard — Context Builder")
    print(f"   Input : {zip_path}")
    print(f"   Output: {output_path}")
    print(f"   Work  : {work_dir}\n")

    # Step 1 — extract
    print("📦 Extracting ZIP...")
    extracted = extract_zip(zip_path, work_dir)
    print(f"   Extracted {len(extracted)} entries\n")

    # Step 2 — collect
    print("📂 Collecting files...")
    priority_files, other_files = collect_files(work_dir)
    all_files = priority_files + other_files
    print(f"   Priority files : {len(priority_files)}")
    print(f"   Other files    : {len(other_files)}")
    print(f"   Total to scan  : {len(all_files)}\n")

    # Step 3 — build context
    print("✍️  Building context.txt...")
    lines = []
    total_bytes = 0
    files_included = 0
    files_skipped = 0

    # Header
    lines.append("=" * 70)
    lines.append("CLAWGUARD SKILL CONTEXT")
    lines.append(f"Source    : {os.path.basename(zip_path)}")
    lines.append(f"Generated : {datetime.now().isoformat()}")
    lines.append(f"Files     : {len(all_files)}")
    lines.append("=" * 70)
    lines.append("")

    for fpath in all_files:
        rel_path = os.path.relpath(fpath, work_dir)
        content = read_file_safe(fpath)
        file_size = len(content.encode("utf-8"))

        if total_bytes + file_size > MAX_TOTAL_CONTEXT_BYTES:
            print(f"  ⚠️  Context size limit reached. Stopping at {files_included} files.")
            files_skipped += 1
            continue

        separator = f"\n{'─' * 70}\n"
        header = f"FILE: {rel_path}\nSIZE: {os.path.getsize(fpath)} bytes\n{'─' * 70}\n"
        block = separator + header + content + "\n"

        lines.append(block)
        total_bytes += file_size
        files_included += 1
        print(f"  ✓  {rel_path} ({file_size} bytes)")

    # Footer
    lines.append("\n" + "=" * 70)
    lines.append(f"END OF CONTEXT")
    lines.append(f"Files included : {files_included}")
    lines.append(f"Files skipped  : {files_skipped}")
    lines.append(f"Total size     : {total_bytes:,} bytes")
    lines.append("=" * 70)

    # Step 4 — write
    final_content = "\n".join(lines)
    with open(output_path, "w", encoding="utf-8") as f:
        f.write(final_content)

    print(f"\n✅ context.txt written → {output_path}")
    print(f"   {files_included} files, {total_bytes:,} bytes\n")

    return output_path


# ─────────────────────────────────────────────
#  CLI ENTRY POINT
# ─────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        description="ClawGuard Context Builder — extract a ClawHub skill zip into context.txt",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python extractor.py skill.zip
  python extractor.py skill.zip --output my_context.txt
  python extractor.py skill.zip --output context.txt --workdir /tmp/cg_work
        """
    )
    parser.add_argument("zip_file", help="Path to the ClawHub skill .zip file")
    parser.add_argument(
        "--output", "-o",
        default="context.txt",
        help="Output context file path (default: context.txt)"
    )
    parser.add_argument(
        "--workdir", "-w",
        default=".clawguard_tmp",
        help="Temporary extraction directory (default: .clawguard_tmp)"
    )
    parser.add_argument(
        "--scan", "-s",
        action="store_true",
        help="Immediately run the scanner agent after building context"
    )

    args = parser.parse_args()

    if not os.path.exists(args.zip_file):
        print(f"❌ Error: file not found: {args.zip_file}")
        sys.exit(1)

    if not zipfile.is_zipfile(args.zip_file):
        print(f"❌ Error: not a valid zip file: {args.zip_file}")
        sys.exit(1)

    context_path = build_context(
        zip_path=args.zip_file,
        output_path=args.output,
        work_dir=args.workdir
    )

    if args.scan:
        print("🤖 Starting scanner agent...\n")
        from scanner_agent import run_scan
        result = run_scan(context_path)
        print(result)


if __name__ == "__main__":
    main()
