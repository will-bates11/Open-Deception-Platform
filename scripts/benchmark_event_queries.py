"""Measure event store query latency against a synthetic history.

Usage:
    python scripts/benchmark_event_queries.py [--events 500000] [--days 29] [--sources 20000]

The script creates a temporary SQLite event store, fills it with evenly
distributed synthetic events, and reports the latency of the queries behind the
dashboard and analytics endpoints, plus event publish latency while a slow
aggregation runs concurrently. It never touches the configured event store.
"""

from __future__ import annotations

import argparse
import json
import logging
import random
import sqlite3
import sys
import tempfile
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from core.event_bus import EventBus  # noqa: E402

EVENT_SHAPES = [
    ("ssh", "ssh_auth_attempt", "medium"),
    ("http", "http_request", "low"),
    ("telnet", "telnet_login_attempt", "low"),
    ("ftp", "ftp_auth_attempt", "low"),
    ("http", "attack_detected", "high"),
]


def seed(db_path: str, count: int, days: int, sources: int) -> None:
    """Insert synthetic events directly, in the canonical stored format."""
    bus = EventBus(db_path=db_path)
    bus.close()
    now = datetime.now(timezone.utc)
    generator = random.Random(1)
    rows = []
    for index in range(count):
        timestamp = now - timedelta(seconds=generator.random() * days * 86400)
        protocol, event_type, severity = generator.choice(EVENT_SHAPES)
        source = generator.randrange(sources)
        source_ip = f"10.{source >> 16 & 255}.{source >> 8 & 255}.{source & 255}"
        data = {
            "ip": source_ip,
            "port": 4000,
            "username": generator.choice(["root", "admin", "pi", "user"]),
            "password": f"pw{generator.randrange(5000)}",
        }
        rows.append(
            (
                timestamp.isoformat(),
                "hp-1",
                protocol,
                protocol,
                event_type,
                severity,
                source_ip,
                4000,
                f"s{index // 5}",
                json.dumps(data),
            )
        )
    connection = sqlite3.connect(db_path)
    connection.executemany(
        "INSERT INTO events (timestamp, honeypot_id, honeypot_type, protocol, event_type, severity, "
        "source_ip, source_port, session_id, data) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        rows,
    )
    connection.commit()
    connection.close()
    # The rows were written directly, so the rollups that publish maintains
    # are rebuilt once here.
    bus = EventBus(db_path=db_path)
    bus.rebuild_rollups()
    bus.close()


def timed(label: str, operation) -> float:
    started = time.perf_counter()
    operation()
    elapsed = time.perf_counter() - started
    print(f"{label:<44} {elapsed * 1000:9.1f} ms")
    return elapsed


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--events", type=int, default=500_000)
    parser.add_argument("--days", type=int, default=29)
    parser.add_argument(
        "--sources",
        type=int,
        default=20_000,
        help="number of distinct source addresses; distinct-source counting scales with this value",
    )
    arguments = parser.parse_args()
    logging.disable(logging.CRITICAL)

    with tempfile.TemporaryDirectory() as directory:
        db_path = str(Path(directory) / "events.db")
        print(f"Seeding {arguments.events} events from {arguments.sources} sources over {arguments.days} days ...")
        seed(db_path, arguments.events, arguments.days, arguments.sources)
        bus = EventBus(db_path=db_path)
        now = datetime.now(timezone.utc)

        def activity(duration: timedelta, interval: int):
            return lambda: bus.query_dashboard_activity((now - duration).isoformat(), now.isoformat(), interval)

        day_ago = (now - timedelta(days=1)).isoformat()
        print(f"{'query':<44} {'latency':>12}")
        timed("dashboard activity, 1h", activity(timedelta(hours=1), 300))
        timed("dashboard activity, 24h", activity(timedelta(hours=24), 3600))
        timed("dashboard activity, 7d", activity(timedelta(days=7), 21600))
        slowest = timed("dashboard activity, 30d", activity(timedelta(days=30), 86400))
        timed("count, last 24h", lambda: bus.count_events(time_from=day_ago))
        timed("count, high severity last 24h", lambda: bus.count_events(severity="high", time_from=day_ago))
        timed("alerts page, unfiltered", lambda: bus.get_events(limit=50))
        timed(
            "alerts page, high severity last 24h", lambda: bus.get_events(limit=50, severity="high", time_from=day_ago)
        )
        timed("alerts page, deep offset", lambda: bus.get_events(limit=50, offset=arguments.events * 4 // 5))
        timed("alert search page with totals, all time", lambda: bus.search_events(limit=25))
        timed("alert search page with totals, last 24h", lambda: bus.search_events(limit=25, time_from=day_ago))
        timed("alert text search, all time", lambda: bus.search_events(limit=25, search="10.0.3."))
        timed("asset activity, last 24h", lambda: bus.query_asset_activity(time_from=day_ago))
        timed("asset activity, all time", lambda: bus.query_asset_activity())
        timed("credential analytics, all time", lambda: bus.query_credentials(limit=20))
        timed("credential analytics, last 24h", lambda: bus.query_credentials(limit=20, time_from=day_ago))
        month_ago = (now - timedelta(days=30)).isoformat()
        timed("credential analytics, last 30d", lambda: bus.query_credentials(limit=20, time_from=month_ago))
        timed("source analytics, all time", lambda: bus.query_sources(limit=20))
        timed("source analytics, last 24h", lambda: bus.query_sources(limit=20, time_from=day_ago))
        timed("session analytics", lambda: bus.query_sessions(limit=50))

        stop = threading.Event()

        def reader():
            while not stop.is_set():
                activity(timedelta(days=30), 86400)()

        thread = threading.Thread(target=reader, daemon=True)
        thread.start()
        time.sleep(min(0.2, slowest / 2))
        latencies = []
        for _ in range(50):
            started = time.perf_counter()
            bus.publish({"honeypot_id": "hp-1", "honeypot_type": "http", "event_type": "http_request"})
            latencies.append(time.perf_counter() - started)
        stop.set()
        thread.join()
        latencies.sort()
        print(f"{'publish during 30d aggregation, median':<44} {latencies[len(latencies) // 2] * 1000:9.1f} ms")
        print(f"{'publish during 30d aggregation, worst':<44} {latencies[-1] * 1000:9.1f} ms")

        # Sustained write load: several producer threads, as during a scan or
        # a brute-force burst. The clock stops when every event is durable.
        producers, per_producer = 4, 5000

        def produce(worker: int) -> None:
            for index in range(per_producer):
                bus.publish(
                    {
                        "honeypot_id": "hp-1",
                        "honeypot_type": "ssh",
                        "event_type": "ssh_command",
                        "source_ip": f"10.9.{worker}.{index % 250}",
                        "session_id": f"bench-{worker}-{index // 5}",
                        "data": {"command": "uname -a"},
                    }
                )

        threads = [threading.Thread(target=produce, args=(worker,)) for worker in range(producers)]
        started = time.perf_counter()
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        accepted = time.perf_counter() - started
        flush = getattr(bus, "flush", None)
        if flush is not None:
            flush()
        durable = time.perf_counter() - started
        total = producers * per_producer
        print(f"{'sustained publish, accepted':<44} {total / accepted:9.0f} events/s")
        print(f"{'sustained publish, durable':<44} {total / durable:9.0f} events/s")
        print(f"{'sustained publish, mean per event':<44} {accepted / total * 1_000_000:9.0f} us")
        bus.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
