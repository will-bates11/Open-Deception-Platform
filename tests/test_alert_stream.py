"""Server-Sent Events stream of new alerts."""

import asyncio
import json

from api import app as api_module
from api.app import alerts_stream, orchestrator


async def _collect(iterator, wanted, limit=40):
    """Read chunks until one satisfies ``wanted`` and return everything read."""
    chunks = []
    for _ in range(limit):
        chunk = await iterator.__anext__()
        chunks.append(chunk if isinstance(chunk, str) else chunk.decode())
        if wanted(chunks[-1]):
            return chunks
    raise AssertionError(f"stream did not produce the expected chunk: {chunks}")


def _run(coroutine):
    return asyncio.run(coroutine)


def test_stream_opens_with_a_heartbeat_and_delivers_published_events(monkeypatch):
    async def scenario():
        monkeypatch.setattr(asyncio, "sleep", _no_sleep)
        response = await alerts_stream(user={"username": "admin", "role": "admin"})
        iterator = response.body_iterator
        first = await iterator.__anext__()
        orchestrator.event_bus.publish(
            {"honeypot_id": "stream-test", "honeypot_type": "ssh", "event_type": "ssh_auth_attempt"}
        )
        chunks = await _collect(iterator, lambda chunk: chunk.startswith("data: "))
        await iterator.aclose()
        return response, first, chunks[-1]

    response, first, delivered = _run(scenario())

    assert response.media_type == "text/event-stream"
    assert response.headers["cache-control"] == "no-cache"
    assert first == "event: heartbeat\ndata: {}\n\n"
    assert delivered.endswith("\n\n")
    event = json.loads(delivered[len("data: ") :])
    assert event["honeypot_id"] == "stream-test"
    assert event["event_type"] == "ssh_auth_attempt"
    assert event["id"]


async def _no_sleep(_seconds):
    return None


def test_idle_stream_sends_periodic_heartbeats(monkeypatch):
    async def scenario():
        monkeypatch.setattr(asyncio, "sleep", _no_sleep)
        monkeypatch.setattr(api_module, "STREAM_HEARTBEAT_SECONDS", 3)
        response = await alerts_stream(user={"username": "admin", "role": "admin"})
        iterator = response.body_iterator
        chunks = [await iterator.__anext__() for _ in range(8)]
        await iterator.aclose()
        return chunks

    chunks = _run(scenario())

    assert chunks[0].startswith("event: heartbeat")
    assert chunks[1:4] == [": keepalive\n\n", ": keepalive\n\n", "event: heartbeat\ndata: {}\n\n"]
    assert chunks[4:7] == [": keepalive\n\n", ": keepalive\n\n", "event: heartbeat\ndata: {}\n\n"]


def test_stream_redacts_credentials_for_viewers(monkeypatch):
    async def scenario():
        monkeypatch.setattr(asyncio, "sleep", _no_sleep)
        response = await alerts_stream(user={"username": "viewer", "role": "viewer"})
        iterator = response.body_iterator
        await iterator.__anext__()
        orchestrator.event_bus.publish(
            {
                "honeypot_id": "stream-redaction",
                "honeypot_type": "ssh",
                "event_type": "ssh_auth_attempt",
                "data": {"username": "root", "password": "hunter2"},
            }
        )
        chunks = await _collect(iterator, lambda chunk: chunk.startswith("data: "))
        await iterator.aclose()
        return chunks[-1]

    assert "hunter2" not in _run(scenario())


def test_closing_the_stream_removes_its_subscription(monkeypatch):
    async def scenario():
        monkeypatch.setattr(asyncio, "sleep", _no_sleep)
        before = len(orchestrator.event_bus._subscribers)
        response = await alerts_stream(user={"username": "admin", "role": "admin"})
        iterator = response.body_iterator
        await iterator.__anext__()
        during = len(orchestrator.event_bus._subscribers)
        await iterator.aclose()
        return before, during, len(orchestrator.event_bus._subscribers)

    before, during, after = _run(scenario())

    assert during == before + 1
    assert after == before
