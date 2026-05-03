"""
ThreatScribe — CLI entry point.

Usage:
    python -m src.cli analyze \\
        --logs samples/healthcare_phishing/* \\
        --name "phishing-radiology-2026-04-30" \\
        --context "Help desk reported 3 radiology users locked out simultaneously" \\
        --out reports/

    python -m src.cli analyze --logs samples/ransomware/server_logs.txt --name "ransomware-fileserver"
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

# Make sibling imports work whether run as module or script
if __package__ is None or __package__ == "":
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
    from src.analyzer import DEFAULT_MODEL, analyze_incident
    from src.enrichment import extract_iocs, summarize_iocs
    from src.parsers import assemble_evidence, parse_file
    from src.report_builder import render_markdown, write_outputs
else:
    from .analyzer import DEFAULT_MODEL, analyze_incident
    from .enrichment import extract_iocs, summarize_iocs
    from .parsers import assemble_evidence, parse_file
    from .report_builder import render_markdown, write_outputs


def _expand_log_args(log_args: list[str]) -> list[Path]:
    """Expand globs and verify files exist."""
    paths: list[Path] = []
    for arg in log_args:
        p = Path(arg)
        if p.is_dir():
            paths.extend(sorted(f for f in p.iterdir() if f.is_file()))
        elif "*" in arg or "?" in arg:
            # Manual glob in case shell didn't expand
            from glob import glob
            paths.extend(Path(g) for g in sorted(glob(arg)))
        elif p.exists():
            paths.append(p)
        else:
            print(f"⚠️  Skipping missing path: {arg}", file=sys.stderr)
    return paths


def cmd_analyze(args: argparse.Namespace) -> int:
    log_paths = _expand_log_args(args.logs)
    if not log_paths:
        print("❌ No log files found.", file=sys.stderr)
        return 2

    print(f"📄 Parsing {len(log_paths)} log source(s)...")
    sources = [parse_file(p) for p in log_paths]
    for s in sources:
        print(f"   • {s.name}: format={s.format}, lines={s.line_count}")

    evidence = assemble_evidence(sources, max_chars=args.max_chars)
    print(f"📦 Assembled evidence: {len(evidence):,} chars")

    print("🔍 Running IOC sweep...")
    iocs = extract_iocs(evidence)
    print(summarize_iocs(iocs))

    print(f"\n🤖 Sending to {args.model} for analysis...")
    print("   (this typically takes 15–60 seconds)\n")

    try:
        result = analyze_incident(
            log_evidence=evidence,
            incident_context=args.context,
            pre_extracted_iocs=iocs,
            model=args.model,
        )
    except Exception as e:
        print(f"❌ Analysis failed: {e}", file=sys.stderr)
        return 1

    print(f"✅ Analysis complete.")
    print(f"   Tokens: {result.input_tokens:,} in / {result.output_tokens:,} out")

    severity = (
        result.report.get("incident_classification", {}).get("severity", "Unknown")
    )
    category = (
        result.report.get("incident_classification", {}).get("category", "Unknown")
    )
    print(f"   Verdict: {severity} {category}\n")

    markdown = render_markdown(
        report=result.report,
        model=result.model,
        input_tokens=result.input_tokens,
        output_tokens=result.output_tokens,
    )

    md_path, json_path = write_outputs(
        report=result.report,
        markdown=markdown,
        output_dir=args.out,
        incident_name=args.name,
    )

    print(f"📝 Markdown: {md_path}")
    print(f"📊 JSON:     {json_path}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="threatscribe",
        description="AI-powered incident response report generator (Claude API).",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    a = sub.add_parser("analyze", help="Analyze logs and generate an IR report.")
    a.add_argument(
        "--logs",
        nargs="+",
        required=True,
        help="Log files, directories, or globs to analyze.",
    )
    a.add_argument(
        "--name",
        required=True,
        help="Short incident identifier (used in output filenames).",
    )
    a.add_argument(
        "--context",
        default=None,
        help="Optional analyst context: trigger, affected unit, etc.",
    )
    a.add_argument(
        "--out",
        default="reports/",
        help="Output directory for .md and .json reports.",
    )
    a.add_argument(
        "--model",
        default=DEFAULT_MODEL,
        help=f"Claude model ID (default: {DEFAULT_MODEL}).",
    )
    a.add_argument(
        "--max-chars",
        type=int,
        default=80_000,
        help="Cap on evidence size sent to model (default: 80,000 chars).",
    )
    a.set_defaults(func=cmd_analyze)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
