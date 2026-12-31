"""Generate an offline HTML investigation dashboard from a JSONL evidence file."""
import argparse
from pathlib import Path
from tracelens.core import investigate
from tracelens.dashboard import save_dashboard

def main():
    parser = argparse.ArgumentParser(description="Generate TraceLens HTML investigation dashboard")
    parser.add_argument("evidence", type=Path)
    parser.add_argument("--output", type=Path, default=Path("tracelens-report.html"))
    args = parser.parse_args()
    report = investigate(args.evidence)
    save_dashboard(report, args.output)
    print(f"Dashboard saved to {args.output}")

if __name__ == "__main__":
    main()
