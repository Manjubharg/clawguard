#!/usr/bin/env python3
"""
ClawGuard — ClawHub Skill Security Scanner
Usage:
  clawguard scan <zip_file>
  clawguard scan <zip_file> --output report.txt
  clawguard context <zip_file>      # build context only, no scan
"""

import sys
import os
import argparse
import shutil

BANNER = r"""
  ___  _                ____                     _
 / __\| | __ ___      _/ ___|_   _  __ _ _ __ __| |
/ /   | |/ _` \ \ /\ / / |  _| | || |/ _` | '__/ _` |
/ /___| | (_| |\ V  V /| |_| | |_| | (_| | | | (_| |
\____/|_|\__,_| \_/\_/  \____|\_,_|\__,_|_|  \__,_|

ClawHub Skill Security Scanner  |  20-Vulnerability Analysis
"""


def cmd_list_providers():
    from clawguard.scanner_agent import list_providers
    print(BANNER)
    print(list_providers())
    print("Install extras for non-default providers:")
    print("  pip install strands-agents[litellm]   # OpenAI, Azure, any LiteLLM provider")
    print("  pip install strands-agents[gemini]    # Google Gemini")
    print("  pip install strands-agents[ollama]    # Ollama local models")
    print("  pip install strands-agents[llamaapi]  # Llama API")
    print("  pip install strands-agents[all]       # Everything\n")


def cmd_context(args):
    """Build context.txt from a zip file."""
    from clawguard.extractor import build_context
    build_context(
        zip_path=args.zip_file,
        output_path=args.output,
        work_dir=args.workdir
    )


def cmd_scan(args):
    """Full scan: extract → context → agent analysis → report."""
    from clawguard.extractor import build_context
    from clawguard.scanner_agent import run_scan

    print(BANNER)

    # Step 1 — build context
    context_path = build_context(
        zip_path=args.zip_file,
        output_path=args.context_file,
        work_dir=args.workdir
    )

    # Step 2 — run scanner agent
    print(f"🤖 Launching ClawGuard scanner agent...")
    print(f"─" * 60)
    result = run_scan(
        context_path=context_path,
        provider=args.provider,
        model_id=args.model,
    )
    print(result)

    # Step 3 — optionally save report
    if args.output:
        with open(args.output, "w", encoding="utf-8") as f:
            f.write(result)
        print(f"\n💾 Report saved to: {args.output}")

    # Step 4 — cleanup context file
    if os.path.exists(context_path):
        os.remove(context_path)
        print(f"🧹 Cleaned up context file: {context_path}")

    # Step 5 — cleanup temp dir
    if not args.keep_tmp and os.path.exists(args.workdir):
        shutil.rmtree(args.workdir)
        print(f"🧹 Cleaned up temp dir: {args.workdir}")


def main():
    parser = argparse.ArgumentParser(
        prog="clawguard",
        description="ClawGuard — ClawHub Skill Security Scanner",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Commands:
  scan     Full scan: extract zip → build context → run agent analysis
  context  Extract zip and build context.txt only (no scan)

Examples:
  clawguard scan suspicious-skill.zip
  clawguard scan skill.zip --output report.txt
  clawguard scan skill.zip --keep-tmp
  clawguard context skill.zip --output my_context.txt
        """
    )

    subparsers = parser.add_subparsers(dest="command")

    # ── list-providers command ──
    subparsers.add_parser(
        "list-providers",
        help="List all supported model providers and their setup requirements"
    )

    # ── scan command ──
    scan_parser = subparsers.add_parser("scan", help="Full scan a skill zip")
    scan_parser.add_argument("zip_file", help="Path to skill .zip file")
    scan_parser.add_argument(
        "--provider", "-p",
        default="anthropic",
        choices=["anthropic", "bedrock", "openai", "gemini", "ollama", "llama", "litellm"],
        help="Model provider to use (default: anthropic)"
    )
    scan_parser.add_argument(
        "--model", "-m",
        default=None,
        help="Override the default model ID for the chosen provider"
    )
    scan_parser.add_argument(
        "--output", "-o",
        default=None,
        help="Save report to this file (optional)"
    )
    scan_parser.add_argument(
        "--context-file", "-c",
        default="context.txt",
        help="Context file path (default: context.txt)"
    )
    scan_parser.add_argument(
        "--workdir", "-w",
        default=".clawguard_tmp",
        help="Temp extraction directory (default: .clawguard_tmp)"
    )
    scan_parser.add_argument(
        "--keep-tmp",
        action="store_true",
        help="Keep temp extraction directory after scan"
    )

    # ── context command ──
    ctx_parser = subparsers.add_parser("context", help="Build context.txt only")
    ctx_parser.add_argument("zip_file", help="Path to skill .zip file")
    ctx_parser.add_argument(
        "--output", "-o",
        default="context.txt",
        help="Output context file (default: context.txt)"
    )
    ctx_parser.add_argument(
        "--workdir", "-w",
        default=".clawguard_tmp",
        help="Temp extraction directory (default: .clawguard_tmp)"
    )

    args = parser.parse_args()

    if not args.command:
        print(BANNER)
        parser.print_help()
        sys.exit(0)

    # Validate zip file exists (not needed for list-providers)
    if args.command != "list-providers" and not os.path.exists(args.zip_file):
        print(f"❌ File not found: {args.zip_file}")
        sys.exit(1)

    if args.command == "list-providers":
        cmd_list_providers()
    elif args.command == "scan":
        cmd_scan(args)
    elif args.command == "context":
        cmd_context(args)


if __name__ == "__main__":
    main()