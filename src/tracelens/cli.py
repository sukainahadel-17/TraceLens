import argparse
import json
from pathlib import Path
from .core import investigate

def main():
    parser = argparse.ArgumentParser(description="TraceLens offline forensic log triage")
    parser.add_argument("evidence", type=Path)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--threshold", type=int, default=5)
    parser.add_argument("--window-minutes", type=int, default=10)
    args = parser.parse_args()
    report = json.dumps(investigate(args.evidence, args.threshold, args.window_minutes), indent=2)
    if args.output:
        args.output.write_text(report + "\n", encoding="utf-8")
        print(f"Saved {args.output}")
    else:
        print(report)

if __name__ == "__main__":
    main()
