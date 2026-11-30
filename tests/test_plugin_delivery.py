"""Plugin delivery must never block the threads that capture traffic."""

import threading
import time
from unittest.mock import MagicMock

import pytest

from core.event_bus import EventBus
from core.plugin_manager import Plugin, PluginManager


class RecordingPlugin(Plugin):
    def __init__(self, gate=None):
        super().__init__(name="recording", version="1.0.0")
        self.calls = []
        self.gate = gate

    def _record(self, hook, payload):
        if self.gate is not None:
            self.gate.wait(10)
        self.calls.append((hook, payload))

    def on_deploy(self, asset):
        self._record("on_deploy", asset)

    def on_remove(self, asset):
        self._record("on_remove", asset)

    def on_config_update(self, asset):
        self._record("on_config_update", asset)

    def on_event(self, event):
        self._record("on_event", event)


@pytest.fixture
def manager(monkeypatch):
    instances = []

    def factory(queue_size=None, plugin=None):
        if queue_size is not None:
            monkeypatch.setenv("PLUGIN_QUEUE_SIZE", str(queue_size))
        instance = PluginManager(plugin_dir="nonexistent_dir_for_test")
        if plugin is not None:
            instance.plugins[plugin.name] = plugin
        instances.append(instance)
        return instance

    yield factory
    for instance in instances:
        for plugin in instance.plugins.values():
            gate = getattr(plugin, "gate", None)
            if gate is not None:
                gate.set()
        instance.shutdown(timeout=2)


def test_notifications_are_delivered_in_order_off_the_calling_thread(manager):
    plugin = RecordingPlugin()
    threads = []
    original = plugin._record
    plugin._record = lambda hook, payload: (threads.append(threading.current_thread().name), original(hook, payload))
    pm = manager(plugin=plugin)

    pm.notify_deployment({"id": "a"})
    pm.notify_event({"id": 1})
    pm.notify_config_update({"id": "a", "config": {"port": 1}})
    pm.notify_removal({"id": "a"})

    assert pm.flush()
    assert [hook for hook, _ in plugin.calls] == ["on_deploy", "on_event", "on_config_update", "on_remove"]
    assert set(threads) == {"plugin-delivery"}
    assert pm.delivered == 4


def test_blocked_plugin_does_not_block_publishers(manager):
    gate = threading.Event()
    pm = manager(plugin=RecordingPlugin(gate=gate))
    bus = EventBus(plugin_manager=pm)

    started = time.perf_counter()
    for _ in range(50):
        bus.publish({"honeypot_type": "telnet", "event_type": "telnet_command"})
    elapsed = time.perf_counter() - started

    assert elapsed < 1, "publishing waited on a blocked plugin"
    assert not pm.flush(timeout=0.1)
    gate.set()
    assert pm.flush()
    assert pm.delivered == 50


def test_full_queue_drops_and_counts_notifications(manager):
    gate = threading.Event()
    plugin = RecordingPlugin(gate=gate)
    pm = manager(queue_size=3, plugin=plugin)

    for index in range(20):
        pm.notify_event({"id": index})

    # One notification is held by the blocked worker, three wait in the queue.
    assert pm.dropped >= 16
    assert pm.queue_depth <= 3
    gate.set()
    assert pm.flush()
    assert pm.delivered + pm.dropped == 20
    assert [payload["id"] for _, payload in plugin.calls][0] == 0


def test_failing_plugin_is_counted_and_does_not_stop_delivery(manager):
    pm = manager()
    broken = MagicMock(spec=Plugin)
    broken.name, broken.version, broken.enabled = "broken", "1.0.0", True
    broken.on_event.side_effect = RuntimeError("boom")
    healthy = RecordingPlugin()
    pm.plugins["broken"] = broken
    pm.plugins["recording"] = healthy

    pm.notify_event({"id": 1})
    pm.notify_event({"id": 2})

    assert pm.flush()
    assert pm.failed == 2
    assert [payload["id"] for _, payload in healthy.calls] == [1, 2]


def test_nothing_is_queued_without_enabled_plugins(manager):
    plugin = RecordingPlugin()
    plugin.enabled = False
    pm = manager(plugin=plugin)

    pm.notify_event({"id": 1})

    assert pm.queue_depth == 0
    assert pm._worker is None


def test_asset_payload_is_a_snapshot(manager):
    gate = threading.Event()
    plugin = RecordingPlugin(gate=gate)
    pm = manager(plugin=plugin)
    asset = {"id": "a", "config": {"port": 1}}

    pm.notify_deployment(asset)
    asset["config"]["port"] = 2
    gate.set()

    assert pm.flush()
    assert plugin.calls[0][1]["config"]["port"] == 1


def test_shutdown_delivers_pending_work_and_allows_restart(manager):
    plugin = RecordingPlugin()
    pm = manager(plugin=plugin)

    pm.notify_event({"id": 1})
    pm.shutdown()
    assert [payload["id"] for _, payload in plugin.calls] == [1]

    pm.notify_event({"id": 2})
    assert pm.flush()
    assert [payload["id"] for _, payload in plugin.calls] == [1, 2]


def test_invalid_queue_size_falls_back_to_default(manager):
    assert manager(queue_size="not-a-number")._queue.maxsize == 10_000
    assert manager(queue_size=0)._queue.maxsize == 1
