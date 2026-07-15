"""Report container image sizes and enforce explicit upper bounds."""

import argparse
import json
import subprocess
import sys


def image_size(image: str) -> int:
    result = subprocess.run(
        ["docker", "image", "inspect", image, "--format", "{{json .Size}}"],
        check=True,
        capture_output=True,
        text=True,
    )
    return int(json.loads(result.stdout))


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "image",
        nargs="+",
        help="Image and maximum size in MiB, formatted as IMAGE=LIMIT",
    )
    args = parser.parse_args()

    failures = []
    print("| Image | Size | Limit |")
    print("| --- | ---: | ---: |")
    for value in args.image:
        image, limit_text = value.rsplit("=", 1)
        limit_mib = float(limit_text)
        size_mib = image_size(image) / (1024 * 1024)
        print(f"| `{image}` | {size_mib:.1f} MiB | {limit_mib:.1f} MiB |")
        if size_mib > limit_mib:
            failures.append(f"{image} is {size_mib:.1f} MiB, above its {limit_mib:.1f} MiB limit")

    if failures:
        print("\n".join(failures), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
