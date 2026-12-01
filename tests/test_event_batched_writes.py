"""Batched persistence: identifiers, durability, overflow, and read consistency."""

import logging
import sqlite3
import threading

from core.event_bus import EventBus
from core.monitoring import monitoring


def _event(index=0, **overrides):
    event = {
        "honeypot_id": "asset-1",
        "honeypot_type": "http",
        "event_type": "http_request",
        "source_ip": f"198.51.100.{index % 200}",
    }
    event.update(overrides)
    return event


def _stored_ids(path):
    connection = sqlite3.connect(path)
    try:
        return [row[0] for row in connection.execute("SELECT id FROM events ORDER BY id")]
    finally:
        connection.close()


def test_publish_returns_the_identifier_the_row_is_stored_under(tmp_path):
    path = str(tmp_path / "events.db")
    bus = EventBus(db_path=path)
    try:
        published = [bus.publish(_event(index))["id"] for index in range(25)]
        bus.flush()
    finally:
        bus.close()

    assert published == list(range(1, 26))
    assert _stored_ids(path) == published


def test_a_query_sees_events_published_just_before_it(tmp_path):
    bus = EventBus(db_path=str(tmp_path / "events.db"))
    try:
        for index in range(40):
            bus.publish(_event(index))
            assert bus.count_events() == index + 1
        assert bus.get_event(40)["id"] == 40
    finally:
        bus.close()


def test_a_burst_is_committed_in_few_transactions(tmp_path):
    bus = EventBus(db_path=str(tmp_path / "events.db"))
    batches = []
    write_batch = bus._write_batch
    bus._write_batch = lambda batch: (batches.append(len(batch)), write_batch(batch))[1]
    try:
        for index in range(600):
            bus.publish(_event(index))
        bus.flush()
        assert bus.count_events() == 600
    finally:
        bus.close()

    assert sum(batches) == 600
    assert len(batches) < 60


def test_concurrent_publishers_get_unique_identifiers_and_every_row_is_stored(tmp_path):
    path = str(tmp_path / "events.db")
    bus = EventBus(db_path=path)
    identifiers = []
    lock = threading.Lock()

    def produce(worker):
        for index in range(250):
            event_id = bus.publish(_event(index, session_id=f"w{worker}"))["id"]
            with lock:
                identifiers.append(event_id)

    threads = [threading.Thread(target=produce, args=(worker,)) for worker in range(6)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    bus.close()

    assert len(set(identifiers)) == 1500
    assert _stored_ids(path) == sorted(identifiers)
    connection = sqlite3.connect(path)
    assert connection.execute("SELECT SUM(count) FROM activity_rollup").fetchone()[0] == 1500
    connection.close()


def test_clean_shutdown_writes_every_queued_event(tmp_path):
    path = str(tmp_path / "events.db")
    bus = EventBus(db_path=path)
    # Hold the writer back so that the events are still queued at shutdown.
    bus.WRITE_BATCH_SECONDS = 5
    for index in range(300):
        bus.publish(_event(index))

    bus.close()

    assert len(_stored_ids(path)) == 300


def test_identifiers_continue_after_a_clean_restart(tmp_path):
    path = str(tmp_path / "events.db")
    first = EventBus(db_path=path)
    for index in range(5):
        first.publish(_event(index))
    first.close()

    second = EventBus(db_path=path)
    try:
        assert second.publish(_event())["id"] == 6
    finally:
        second.close()

    assert _stored_ids(path) == [1, 2, 3, 4, 5, 6]


def test_identifiers_handed_out_before_a_crash_are_never_reused(tmp_path):
    path = str(tmp_path / "events.db")
    crashed = EventBus(db_path=path)
    crashed.WRITE_BATCH_SECONDS = 60
    written = crashed.publish(_event())["id"]
    crashed.flush()
    # These identifiers reach subscribers, but the process dies before the
    # rows are written: the connections are dropped without the shutdown path.
    lost = [crashed.publish(_event(index))["id"] for index in range(1, 8)]
    crashed._flush_now.clear()
    crashed._conn.close()
    crashed._read_conn.close()

    restarted = EventBus(db_path=path)
    try:
        resumed = restarted.publish(_event())["id"]
        restarted.flush()
    finally:
        restarted.close()

    assert written == 1
    assert lost == list(range(2, 9))
    assert resumed > max(lost)
    assert _stored_ids(path) == [written, resumed]


def test_identifier_reservation_is_extended_as_events_arrive(tmp_path):
    path = str(tmp_path / "events.db")
    bus = EventBus(db_path=path)
    bus.ID_RESERVATION_BLOCK = 10
    bus._id_ceiling = 0
    try:
        identifiers = [bus.publish(_event(index))["id"] for index in range(35)]
        bus.flush()
        reserved = bus._conn.execute("SELECT seq FROM sqlite_sequence WHERE name = 'events'").fetchone()[0]
    finally:
        bus.close()

    assert identifiers == list(range(1, 36))
    assert reserved >= 35
    assert _stored_ids(path) == identifiers


def test_overflow_is_counted_and_logged_and_delivery_continues(tmp_path, caplog):
    path = str(tmp_path / "events.db")
    bus = EventBus(db_path=path)
    delivered = []
    bus.subscribe(delivered.append)
    # Stop the writer from draining and shrink the queue so that it fills.
    gate = threading.Event()
    write_batch = bus._write_batch
    bus._write_batch = lambda batch: (gate.wait(10), write_batch(batch))[1]
    bus._pending.maxsize = 5
    before = monitoring.persist_failures._value.get()

    with caplog.at_level(logging.ERROR, logger="core.event_bus"):
        results = [bus.publish(_event(index)) for index in range(40)]
    gate.set()
    bus.close()

    dropped = monitoring.persist_failures._value.get() - before
    stored = _stored_ids(path)
    assert dropped > 0
    assert len(stored) == 40 - dropped
    assert len(delivered) == 40
    assert len({result["id"] for result in results}) == 40
    assert set(stored) <= {result["id"] for result in results}
    assert any("write queue is full" in record.getMessage() for record in caplog.records)


def test_initializing_the_store_again_does_not_leave_a_second_writer(tmp_path):
    bus = EventBus(db_path=str(tmp_path / "first.db"))
    first_writer = bus._writer
    bus.publish(_event())

    bus._init_db(str(tmp_path / "second.db"))
    try:
        assert not first_writer.is_alive()
        assert bus._writer is not first_writer
        assert _stored_ids(str(tmp_path / "first.db")) == [1]
        bus.publish(_event())
        assert bus.count_events() == 1
    finally:
        bus.close()

    assert not bus._writer or not bus._writer.is_alive()
