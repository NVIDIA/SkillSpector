# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
# http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""Batch scanner for SkillSpector with multilingual enhancement and concurrent execution.

Scans a directory of AI agent skills in parallel (configurable worker pool)
and produces a single aggregated report (terminal / JSON / Markdown).  For
non-English skills, runs a targeted LLM gap-fill pass covering 8 vulnerability
categories that have no semantic-analyzer equivalent.

Concurrency model
-----------------
Each skill runs the full ``graph.invoke(state)`` pipeline in a dedicated
process supervised by a :class:`~concurrent.futures.ThreadPoolExecutor`. The number of
parallel workers is controlled by ``--workers`` (default 4).  A 90-second
per-skill work timeout prevents stalled workers from blocking the batch. Worker
startup has a separate 90-second bound. Failed skills remain in reports. This
sits on top of two built-in parallelism layers:

* **Layer 1** — 20 analyzers fan-out inside the LangGraph (per-skill)
* **Layer 2** — :meth:`~skillspector.llm_analyzer_base.LLMAnalyzerBase.arun_batches`
  with ``Semaphore(10)`` (per-analyzer)
* **Layer 3** — ``ThreadPoolExecutor(max_workers)`` across skills (this module)

API rate-limit protection is provided by the :class:`~.api_pool.ApiKeyPool`
for **all** LLM calls — graph-internal analyzers, meta-analyzer, and gap-fill
alike.  The pool is wired in via :func:`~.runner.set_api_pool` (monkey-patches
:func:`~skillspector.llm_utils.get_chat_model`) before any scan work starts.

Usage::

    python -m contrib.batch_scan.batch_scan ./skills/ --no-llm
    python -m contrib.batch_scan.batch_scan ./skills/ -f json -o report.json
    python -m contrib.batch_scan.batch_scan ./skills/ --lang zh --workers 8
"""

from __future__ import annotations

# -- .env must load BEFORE any skillspector imports, because constants.py
#    reads SKILLSPECTOR_MODEL / SKILLSPECTOR_PROVIDER at import time.
try:
    import dotenv as _dotenv  # noqa: I001
except ImportError:
    pass
else:
    _dotenv.load_dotenv(_dotenv.find_dotenv(usecwd=True), override=True)

import argparse
import json
import multiprocessing
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, TimeoutError, as_completed
from contextlib import ExitStack
from functools import partial
from multiprocessing.connection import wait
from multiprocessing.managers import BaseManager
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from uuid import uuid4

from skillspector.file_output import require_secure_file_output, write_text_no_follow
from skillspector.logging_config import set_level
from skillspector.report_outputs import parse_reports

from .api_pool import create_api_key_pool_from_env
from .discovery import discover_skills
from .reports import _format_json as format_json
from .reports import _format_markdown as format_markdown
from .reports import _format_terminal as format_terminal
from .reports import _terminal_text
from .runner import entry_from_error, run_one

# Progress-print lock — Rich consoles are not thread-safe; serialize output
# from the main thread via this lock.
_print_lock = threading.Lock()
# Process.start() reaps finished siblings; serialize it with live-worker cleanup.
_process_lock = threading.Lock()


class _PoolManager(BaseManager):
    """Keep rate limits shared across independently killable scan processes."""


_PoolManager.register("create_pool", create_api_key_pool_from_env)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _scan_skill(
    skill_dir: Path,
    root: Path,
    *,
    use_llm: bool,
    lang: str,
    require_llm: bool,
    api_pool=None,
    verbose: bool = False,
    timeout: float = 90,
) -> tuple[dict[str, object], str | None, str]:
    """Scan a single skill through the full pipeline.

    Returns
    -------
    (entry, error_message_or_None, relative_name)
    """
    try:
        rel_name = str(skill_dir.relative_to(root))
    except ValueError:
        rel_name = skill_dir.name

    if verbose:
        set_level("DEBUG")

    # Core scan and optional gap-fill share the graph's validated file cache.
    entry, error_msg = run_one(
        skill_dir,
        root,
        use_llm=use_llm,
        detected_language=lang,
        apply_gap_fill=True,
        api_pool=api_pool,
        timeout=timeout,
    )

    return entry, error_msg, rel_name


def _kill_worker_group(pid: int) -> None:
    """Stop a worker and any descendants that share its process group."""
    if os.name == "posix":
        try:
            os.killpg(pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
    else:
        try:
            subprocess.run(
                ["taskkill", "/PID", str(pid), "/T", "/F"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=5,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired):
            pass


def _watch_parent(scratch: Path | None = None) -> None:
    parent = multiprocessing.parent_process()
    if parent is None:
        return
    wait([parent.sentinel])
    if scratch is not None:
        # A dead supervisor cannot clean its scratch or stop the worker group.
        shutil.rmtree(scratch, ignore_errors=True)
        _kill_worker_group(os.getpid())
    # The pool manager has no worker group, but must not retain API keys after
    # its supervisor disappears.
    os._exit(0)


def _start_parent_watch(scratch: Path | None = None) -> None:
    threading.Thread(target=_watch_parent, args=(scratch,), daemon=True).start()


def _scan_skill_process(
    skill_dir: Path, root: Path, result_path: Path, options: dict, started
) -> None:
    if os.name == "posix":
        os.setsid()
    _start_parent_watch(result_path.parent)
    # A killed worker cannot run finally blocks. Its supervisor owns all scratch.
    tempfile.tempdir = str(result_path.parent)
    for name in ("TMPDIR", "TEMP", "TMP"):
        os.environ[name] = str(result_path.parent)
    from .runner import deepseek_compat, set_api_pool

    if options.get("api_pool") is not None:
        set_api_pool(options["api_pool"])
    with deepseek_compat():
        started.set()
        result = _scan_skill(skill_dir, root, **options)
    result_path.write_text(json.dumps(result), encoding="utf-8")


def _scan_skill_bounded(
    skill_dir: Path,
    root: Path,
    *,
    api_pool=None,
    timeout: float = 90,
    startup_timeout: float = 90,
    **options,
) -> tuple[dict[str, object], str | None, str]:
    """Enforce the wall-clock limit on actual work, including local analysis."""
    options["timeout"] = timeout
    owner = uuid4().hex
    if api_pool is not None:
        options["api_pool"] = SimpleNamespace(
            acquire=partial(api_pool.acquire, owner=owner),
            try_acquire=partial(api_pool.try_acquire, owner=owner),
            release=partial(api_pool.release, owner=owner),
            record_retry_success=api_pool.record_retry_success,
        )
    with TemporaryDirectory(prefix="skillspector-batch-") as scratch:
        result_path = Path(scratch) / "result.json"
        context = multiprocessing.get_context("spawn")
        started = context.Event()
        process = context.Process(
            target=_scan_skill_process, args=(skill_dir, root, result_path, options, started)
        )
        try:
            with _process_lock:
                process.start()
            startup_deadline = time.monotonic() + startup_timeout
            while not started.is_set() and process.is_alive():
                remaining = startup_deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError(f"scan worker startup timed out after {startup_timeout:g}s")
                started.wait(min(0.1, remaining))
            process.join(timeout if started.is_set() else 0)
            if process.is_alive():
                raise TimeoutError(f"scan timed out after {timeout:g}s")
            if process.exitcode != 0:
                raise RuntimeError(f"Skill scan worker exited with code {process.exitcode}")
            entry, error, name = json.loads(result_path.read_text(encoding="utf-8"))
            return entry, error, name
        finally:
            with _process_lock:
                if process.pid is not None:
                    # Only signal a live, unreaped worker while sibling starts
                    # cannot recycle its PID. Providers own normal-exit cleanup.
                    if process.exitcode is None:
                        _kill_worker_group(process.pid)
                        if process.is_alive():
                            process.kill()
                    process.join()
                    process.close()
            if api_pool is not None:
                api_pool.release_owner(owner)


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------


def main() -> None:
    """Entry point for the batch scanner CLI."""
    # -- DeepSeek compatibility patches (scoped context manager) --------------
    # Patches are active for the entire scan and restored on exit — even if
    # an exception occurs.  Pattern: Save → Patch → Yield → Restore (finally).
    from .runner import deepseek_compat

    with deepseek_compat():
        _main_impl()


def _main_impl() -> None:
    """Body of main(), wrapped by deepseek_compat context manager."""
    # -- Windows Unicode support ---------------------------------------------
    if sys.platform == "win32":
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[attr-defined]

    # -- Rich detection -------------------------------------------------------
    try:
        from rich.console import Console
        from rich.markup import escape
        from rich.text import Text
    except ImportError:
        Console = None  # type: ignore[assignment]  # noqa: N806

    # -- CLI arguments -------------------------------------------------------
    parser = argparse.ArgumentParser(
        description="Batch-scan a directory of AI agent skills with SkillSpector.",
    )
    parser.add_argument(
        "input_dir",
        type=Path,
        help="Directory containing skill subdirectories (each with a SKILL.md).",
    )
    parser.add_argument(
        "-f",
        "--format",
        choices=("terminal", "json", "markdown"),
        default="terminal",
        help="Output format (default: terminal).",
    )
    parser.add_argument(
        "-o",
        "--output",
        type=Path,
        default=None,
        help="Write report to FILE (default: stdout).",
    )
    parser.add_argument(
        "--report",
        action="append",
        metavar="FORMAT=PATH",
        help="Additional file report (repeatable): terminal, json, markdown.",
    )
    parser.add_argument(
        "--no-llm",
        action="store_true",
        default=False,
        help="Skip LLM analysis — static patterns only.",
    )
    parser.add_argument(
        "--workers",
        type=int,
        default=4,
        metavar="N",
        help="Number of parallel scan workers (positive integer, default: 4).  "
        "Reduce to 1 for free-tier API keys, increase for enterprise tiers.  "
        "Skills that time out (90s of scanning, plus up to 90s for startup) "
        "are reported as errors; other workers continue.",
    )
    parser.add_argument(
        "-V",
        "--verbose",
        action="store_true",
        default=False,
        help="Enable DEBUG-level logging.",
    )
    parser.add_argument(
        "--lang",
        choices=("auto", "en", "zh", "ja", "ko"),
        default="auto",
        help="Expected skill language (default: auto-detect).",
    )
    parser.add_argument(
        "--require-llm",
        action="store_true",
        default=True,
        help="Require LLM for non-English skills (default).",
    )
    parser.add_argument(
        "--no-require-llm",
        action="store_false",
        dest="require_llm",
        help="Allow non-English scans without LLM (results will be incomplete).",
    )
    args = parser.parse_args()
    if args.workers < 1:
        parser.error("--workers must be a positive integer")

    try:
        reports = parse_reports(args.report, ("terminal", "json", "markdown"), args.output)
    except ValueError as exc:
        parser.error(str(exc))

    # Structured reports must not share stdout with progress or diagnostics.
    progress_file = sys.stdout if args.format == "terminal" else sys.stderr
    c = Console(file=progress_file, emoji=False) if Console is not None else None

    def display(value: object) -> str:
        text = _terminal_text(value)
        return escape(text) if c else text

    def _print(*args: object, **kwargs: object) -> None:
        """Print to the requested stream, with Rich or plain text."""
        file = kwargs.pop("file", progress_file)
        if c:
            console = c if file is progress_file else Console(file=file, emoji=False)
            console.print(*args, **kwargs)
        else:
            print(" ".join(str(a) for a in args), file=file)  # type: ignore[arg-type]

    if args.output or reports:
        try:
            require_secure_file_output()
        except ValueError as exc:
            _print(f"Error: {exc}", markup=False, file=sys.stderr)
            sys.exit(2)

    if args.verbose:
        set_level("DEBUG")

    # -- Validation ----------------------------------------------------------
    root = args.input_dir.resolve()
    if not root.is_dir():
        _print(f"[red]Error:[/red] {display(root)} is not a directory", file=sys.stderr)
        sys.exit(2)

    for _, destination in reports:
        if destination.exists() and destination.resolve().is_relative_to(root):
            _print("Error: --report must not overwrite a batch input.", file=sys.stderr)
            sys.exit(2)

    skill_dirs = discover_skills(root)
    if not skill_dirs:
        _print(
            "[yellow]No skills found.[/yellow] Each skill must be a subdirectory "
            "containing a SKILL.md file.",
            file=sys.stderr,
        )
        sys.exit(2)

    # -- API Pool (optional — returns None if single-key) --------------------
    api_pool = create_api_key_pool_from_env()
    use_llm = not args.no_llm

    # -- Header --------------------------------------------------------------
    pool_note = (
        f", [green]{api_pool.keys_configured} keys ({api_pool.total_capacity} slots)[/green]"
        if api_pool
        else ""
    )
    _print(
        f"\n[bold]SkillSpector Batch Scan[/bold] — "
        f"{len(skill_dirs)} skill(s) in [dim]{display(root)}[/dim]"
        f"  ([cyan]{args.workers} workers[/cyan]{pool_note})\n"
    )

    # -- Scan (parallel) -----------------------------------------------------
    results: list[dict[str, object]] = []
    errors = 0
    has_high_risk = False

    _sev_colors: dict[str, str] = {
        "LOW": "green",
        "MEDIUM": "yellow",
        "HIGH": "red",
        "CRITICAL": "bold red",
        "ERROR": "red",
    }

    total = len(skill_dirs)

    pool_snapshot = None
    with ExitStack() as cleanup, ThreadPoolExecutor(max_workers=args.workers) as executor:
        if api_pool is not None:
            pool_manager = _PoolManager(ctx=multiprocessing.get_context("spawn"))
            pool_manager.start(_start_parent_watch)
            cleanup.callback(pool_manager.shutdown)
            api_pool = pool_manager.create_pool()
        future_map = {
            executor.submit(
                _scan_skill_bounded,
                skill_dir,
                root,
                use_llm=use_llm,
                lang=args.lang,
                require_llm=args.require_llm,
                api_pool=api_pool,
                verbose=args.verbose,
            ): idx
            for idx, skill_dir in enumerate(skill_dirs, 1)
        }

        for future in as_completed(future_map):
            idx = future_map[future]
            rel_name = str(skill_dirs[idx - 1].relative_to(root)) if idx <= len(skill_dirs) else "?"
            try:
                entry, error_msg, rel_name = future.result()
            except Exception as exc:
                error_msg = str(exc) or type(exc).__name__
                entry = entry_from_error(skill_dirs[idx - 1], root, error_msg, args.lang)
            lang = entry["skill"]["language"]
            results.append(entry)

            # -- Progress (main thread via lock — safe for Rich) ---------
            with _print_lock:
                # Non-English LLM guard warning
                if not error_msg and lang != "en" and not use_llm and args.require_llm:
                    warning = (
                        f"non-English skill '{_terminal_text(rel_name)}' "
                        f"({_terminal_text(lang)}) scanned with --no-llm. "
                        "Static pattern recall is reduced for this language. "
                        "Re-run without --no-llm for full coverage, or use "
                        "--no-require-llm to suppress this warning."
                    )
                    _print(
                        Text.assemble(("WARNING:", "yellow"), " ", warning)
                        if c
                        else f"WARNING: {warning}",
                        file=sys.stderr,
                    )

                if error_msg:
                    errors += 1
                    _print(
                        f"  [{idx}/{total}] [cyan]{display(rel_name)}[/cyan] → "
                        f"[red]ERROR: {display(error_msg)}[/red]"
                    )
                else:
                    risk = entry.get("risk_assessment", {})
                    score = risk.get("score", 0)
                    severity = risk.get("severity", "LOW")
                    n_issues = len(entry.get("issues", []))
                    if score > 50:
                        has_high_risk = True
                    color = _sev_colors.get(severity, "")
                    _print(
                        f"  [{idx}/{total}] [cyan]{display(rel_name)}[/cyan] → "
                        f"[{color}]{score}/100 {display(severity)}[/{color}] "
                        f"({n_issues} issue(s))"
                    )

        if api_pool is not None:
            pool_snapshot = api_pool.snapshot()

    # -- Sort results by risk score descending -------------------------------
    results.sort(
        key=lambda x: x.get("risk_assessment", {}).get("score", 0),  # type: ignore[no-any-return]
        reverse=True,
    )

    # -- API Pool summary (if active) ----------------------------------------
    if pool_snapshot:
        snap = pool_snapshot
        _parts = [
            f"{snap['total_requests_served']} requests served",
        ]
        if snap.get("peak_active_requests", 0) > 0:
            _parts.append(f"peak {snap['peak_active_requests']}/{snap['total_capacity']} slots")
        if snap.get("rate_limits_hit", 0) > 0:
            _parts.append(
                f"{snap['rate_limits_hit']} rate-limit(s), {snap['retry_successes']} retried"
            )
        _parts.append(f"{snap['keys_configured']} keys")
        _print(f"\n[dim]API Pool: {', '.join(_parts)}[/dim]")

    # -- Output --------------------------------------------------------------
    fmt = args.format
    if fmt == "terminal":
        report_body = format_terminal(results)
    elif fmt == "json":
        report_body = format_json(results)
    else:
        report_body = format_markdown(results)

    if args.output:
        try:
            write_text_no_follow(args.output, report_body)
        except (OSError, ValueError) as exc:
            _print(f"Error: {exc}", markup=False, file=sys.stderr)
            sys.exit(2)
        _print(f"\n[green]Batch report saved to:[/green] {display(args.output)}")
    else:
        if fmt == "terminal":
            _print(report_body, markup=False, highlight=False)
        else:
            sys.stdout.write(report_body + "\n")

    formatters = {
        "terminal": format_terminal,
        "json": format_json,
        "markdown": format_markdown,
    }
    report_counts = Counter(name for name, _ in reports)
    rendered_reports = {fmt: report_body}
    for report_format, destination in reports:
        try:
            body = rendered_reports.get(report_format)
            if body is None:
                body = formatters[report_format](results)
                if report_counts[report_format] > 1:
                    rendered_reports[report_format] = body
            write_text_no_follow(destination, body)
        except (OSError, ValueError) as exc:
            _print(f"Error: {exc}", markup=False, file=sys.stderr)
            sys.exit(2)
        _print(f"Batch report saved to: {display(destination)}", file=sys.stderr)

    # -- Exit codes ----------------------------------------------------------
    if errors:
        sys.exit(2)
    if has_high_risk:
        sys.exit(1)
    # else: exit 0


if __name__ == "__main__":
    main()
