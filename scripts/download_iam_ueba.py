#!/usr/bin/env python3
"""Download the openly licensed IAM-UEBA dataset from its official Zenodo record."""

import argparse
import hashlib
import urllib.request
from pathlib import Path


URL = "https://zenodo.org/records/22871318/files/events.csv?download=1"
EXPECTED_MD5 = "c06ba9fedb7442c2d7bf755c0f0b501a"
ROOT = Path(__file__).resolve().parents[1]
DEFAULT_OUTPUT = ROOT / "data" / "iam_ueba" / "events.csv"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    args = parser.parse_args()
    output = args.output
    output.parent.mkdir(parents=True, exist_ok=True)
    temporary = output.with_suffix(output.suffix + ".part")
    digest = hashlib.md5()
    request = urllib.request.Request(URL, headers={"User-Agent": "ContextLatch-research/1.0"})
    try:
        with urllib.request.urlopen(request, timeout=90) as response, temporary.open("wb") as target:
            total = 0
            while True:
                chunk = response.read(1024 * 1024)
                if not chunk:
                    break
                target.write(chunk)
                digest.update(chunk)
                total += len(chunk)
                print(f"\rDownloaded {total / (1024 * 1024):,.1f} MiB", end="", flush=True)
        print()
        actual = digest.hexdigest()
        if actual != EXPECTED_MD5:
            raise SystemExit(f"Checksum mismatch: expected {EXPECTED_MD5}, got {actual}")
        temporary.replace(output)
        print(f"Verified official dataset checksum and saved {output} ({total:,} bytes).")
        print("Dataset: IAM-UEBA, DOI 10.5281/zenodo.22871318, CC BY 4.0.")
        print("Use the attribution and do not attempt to re-identify tokenized entities.")
    finally:
        temporary.unlink(missing_ok=True)


if __name__ == "__main__":
    main()
