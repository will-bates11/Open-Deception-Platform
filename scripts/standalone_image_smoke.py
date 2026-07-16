"""Start every standalone honeypot image and require a healthy non-root process."""

import argparse
import json
import subprocess
import sys
import time


def docker(*args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
    return subprocess.run(["docker", *args], check=check, capture_output=True, text=True)


def inspect(container: str) -> dict:
    return json.loads(docker("inspect", container).stdout)[0]


def verify_image(image: str) -> None:
    name = f"odp-smoke-{image.split(':')[0].removeprefix('odp-')}"
    docker("rm", "-f", name, check=False)
    try:
        docker(
            "run",
            "-d",
            "--name",
            name,
            "--read-only",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges",
            "--tmpfs",
            "/tmp:rw,noexec,nosuid,nodev,size=16m",
            image,
        )
        deadline = time.monotonic() + 45
        state = inspect(name)["State"]
        while state.get("Running") and state.get("Health", {}).get("Status") == "starting":
            if time.monotonic() >= deadline:
                break
            time.sleep(1)
            state = inspect(name)["State"]

        details = inspect(name)
        state = details["State"]
        user = details["Config"].get("User", "")
        if not state.get("Running") or state.get("Health", {}).get("Status") != "healthy":
            logs = docker("logs", name, check=False).stdout
            raise RuntimeError(f"{image} did not become healthy: {state}\n{logs}")
        if not user or user in {"0", "0:0", "root"}:
            raise RuntimeError(f"{image} is configured to run as root")
        print(f"{image}: healthy as user {user}")
    finally:
        docker("rm", "-f", name, check=False)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("images", nargs="+")
    args = parser.parse_args()
    try:
        for image in args.images:
            verify_image(image)
    except (RuntimeError, subprocess.CalledProcessError, json.JSONDecodeError) as error:
        print(f"Standalone image smoke test failed: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
