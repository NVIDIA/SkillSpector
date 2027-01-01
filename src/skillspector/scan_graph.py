# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0
"""Compiled workflow with resources owned by each execution, including streams."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncGenerator, Generator
from contextvars import copy_context
from typing import Any, cast

from langgraph.graph.state import CompiledStateGraph

from skillspector.security_text_cache import security_text_cache_scope


class ScanGraph(CompiledStateGraph):
    """Keep the compiled API; invoke/batch delegate to stream, also asynchronously."""

    @classmethod
    def from_compiled(cls, graph: CompiledStateGraph) -> ScanGraph:
        # Same constructor protocol used by Pregel.copy().
        return cls(
            **{key: value for key, value in graph.__dict__.items() if key != "__orig_class__"}
        )

    def stream(self, *args: Any, **kwargs: Any) -> Generator[Any, None, None]:
        # A generator's context must not leak to its caller or to an interleaved scan.
        context = copy_context()
        scope = security_text_cache_scope()
        context.run(scope.__enter__)
        iterator: Generator[Any, None, None] | None = None
        try:
            iterator = cast(Generator[Any, None, None], super().stream(*args, **kwargs))
            while True:
                try:
                    item = context.run(next, iterator)
                except StopIteration:
                    break
                yield item
        finally:
            try:
                if iterator is not None:
                    context.run(iterator.close)
            finally:
                context.run(scope.__exit__, None, None, None)

    async def astream(self, *args: Any, **kwargs: Any) -> AsyncGenerator[Any, None]:
        context = copy_context()
        scope = security_text_cache_scope()
        context.run(scope.__enter__)
        iterator: AsyncGenerator[Any, None] | None = None

        async def advance() -> Any:
            assert iterator is not None
            return await iterator.__anext__()

        async def close() -> None:
            assert iterator is not None
            await iterator.aclose()

        try:
            iterator = cast(AsyncGenerator[Any, None], super().astream(*args, **kwargs))
            while True:
                try:
                    item = await asyncio.create_task(advance(), context=context)
                except StopAsyncIteration:
                    break
                yield item
        finally:
            try:
                if iterator is not None:
                    await asyncio.create_task(close(), context=context)
            finally:
                context.run(scope.__exit__, None, None, None)
