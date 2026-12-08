"""Render docs/deliverables/src/*.html to PDF with a headless Chromium-family browser (Edge or Chrome), then
report page counts (proposal and report must be <= 5 pages).

    uv run python scripts/build_docs.py [--browser PATH]
"""

import argparse
import re
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "docs" / "deliverables" / "src"
OUT = ROOT / "docs" / "deliverables"
DOCS = {"proposal.html": "Technical_Proposal.pdf", "report.html": "Security_Evaluation_Report.pdf"}
CANDIDATES = [
    r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
    r"C:\Program Files\Google\Chrome\Application\chrome.exe",
    "google-chrome", "chromium", "chromium-browser", "microsoft-edge",
]


def browser(explicit: str | None) -> str:
    for c in [explicit] if explicit else CANDIDATES:
        if c and (Path(c).exists() or shutil.which(c)):
            return c
    sys.exit("no Chromium-family browser found; pass --browser")


def pages(pdf: Path) -> int:
    return len(re.findall(rb"/Type\s*/Page(?![s\w])", pdf.read_bytes()))


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--browser")
    args = ap.parse_args()
    exe = browser(args.browser)
    ok = True
    for src, out in DOCS.items():
        pdf = OUT / out
        subprocess.run([exe, "--headless=new", "--disable-gpu", "--no-pdf-header-footer",
                        f"--print-to-pdf={pdf}", (SRC / src).as_uri()], check=True, capture_output=True, timeout=120)
        n = pages(pdf)
        ok &= n <= 5
        print(f"{out}: {n} pages{'' if n <= 5 else '  <-- over the 5-page limit'}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
