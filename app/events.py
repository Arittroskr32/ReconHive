"""Tiny in-process pub/sub used for Server-Sent Events."""
from __future__ import annotations

import asyncio
from collections import defaultdict


class Bus:
    def __init__(self):
        self._subs: dict[str, set[asyncio.Queue]] = defaultdict(set)

    def subscribe(self, channel: str) -> asyncio.Queue:
        q: asyncio.Queue = asyncio.Queue(maxsize=5000)
        self._subs[channel].add(q)
        return q

    def unsubscribe(self, channel: str, q: asyncio.Queue):
        self._subs[channel].discard(q)

    def publish(self, channel: str, event: dict):
        for q in list(self._subs.get(channel, ())):
            try:
                q.put_nowait(event)
            except asyncio.QueueFull:
                pass  # slow browser tab: drop log lines rather than block


bus = Bus()
