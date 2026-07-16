"""Run one in-process HTTP honeypot as a factory integration example."""

import argparse
import logging
import sys
import time
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from honeypots.factory import HoneypotFactory


def run_example(port: int, duration: float) -> list[dict[str, Any]]:
    """Start the example listener, collect lifecycle events, and clean up."""
    events: list[dict[str, Any]] = []
    factory = HoneypotFactory()
    config = {"id": "example-http", "type": "http", "host": "127.0.0.1", "port": port}
    honeypot = factory.create_honeypot(config, event_callback=events.append)
    if honeypot is None or not factory.start_honeypot("example-http"):
        raise RuntimeError("failed to start the example HTTP honeypot")

    try:
        logging.info("Example HTTP honeypot is listening on 127.0.0.1:%s", port)
        time.sleep(duration)
    finally:
        factory.cleanup()
    return events


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=18080)
    parser.add_argument("--duration", type=float, default=30.0)
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    events = run_example(args.port, args.duration)
    if {event["event_type"] for event in events} != {"honeypot_started", "honeypot_stopped"}:
        raise RuntimeError("example did not emit both lifecycle events")
    logging.info("Example completed with %s lifecycle events", len(events))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
