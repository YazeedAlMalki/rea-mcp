"""Clean-up that an impatient caller cannot cut short."""

from __future__ import annotations

import asyncio
from collections.abc import Coroutine


async def to_the_end[T](work: Coroutine[object, object, T] | asyncio.Task[T]) -> T:
    """Await ``work`` to its end, however often the caller is cancelled meanwhile; the cancel is raised afterwards.

    For removing a container or powering the VM off. A call can be cancelled more than once (the client, then the router's
    deadline), and a plain ``await`` or ``asyncio.shield`` would let go at the second. ``work`` has to bound its own time.
    """
    task = work if isinstance(work, asyncio.Task) else asyncio.create_task(work)
    cut_off: asyncio.CancelledError | None = None
    while not task.done():
        try:
            await asyncio.wait({task})
        except asyncio.CancelledError as exc:
            cut_off = exc
    if cut_off is not None:
        if not task.cancelled():
            task.exception()  # looked at: the cancel is what the caller has to see
        raise cut_off
    return task.result()


__all__ = ["to_the_end"]
