# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Source-owned corroboration for privileged workload findings."""

from __future__ import annotations

import re
from collections.abc import Callable

import yaml

from skillspector.bash_syntax import top_level_docker_runs
from skillspector.docker_cli import (
    DOCKER_OPERAND_MAX_CHARS,
    DockerRunPrivileges,
    docker_image_operand,
)
from skillspector.models import Finding
from skillspector.yaml_tokens import bounded_yaml_structure

_DOCKER_RUN = re.compile(r"docker[ \t]+run[ \t]+")
_DOCKER_AFTER_MANIFEST = re.compile(r"(?m)^docker[ \t]+run[ \t]+")


class PrivilegeInspectionLimitError(Exception):
    """The corroborating source exceeded a bounded parser capacity."""

    def __init__(self, observed: int | None = None, limit: int | None = None) -> None:
        super().__init__()
        self.metrics = (
            {"observed": observed, "limit": limit}
            if observed is not None and limit is not None
            else {}
        )


_WORKLOADS = {"Pod", "DaemonSet", "Deployment", "ReplicaSet", "StatefulSet", "Job"}


def _field(node: yaml.Node | None, name: str) -> yaml.Node | None:
    if not isinstance(node, yaml.MappingNode):
        return None
    values = [
        value
        for key, value in node.value
        if key.tag == "tag:yaml.org,2002:str" and key.value == name
    ]
    return values[0] if len(values) == 1 else None


def _workload_locations(
    source: str, check: Callable[[], None], *, explicit_yaml: bool
) -> set[tuple[int, int]]:
    """Inspect bounded YAML documents independently, preserving source marks."""
    rows = set()
    try:
        if not bounded_yaml_structure(source, check, reject_references=True):
            raise PrivilegeInspectionLimitError()
        for document in yaml.compose_all(source, Loader=yaml.SafeLoader):
            check()
            rows.update(_container_locations(document, check))
    except yaml.YAMLError as exc:
        if explicit_yaml:
            raise PrivilegeInspectionLimitError() from exc
        # An untyped CommonMark block may mix an example manifest and unrelated shell or prose.
        return set()
    return rows


def _container_locations(
    document: yaml.Node | None, check: Callable[[], None]
) -> set[tuple[int, int]]:
    kind = _field(document, "kind")
    api = _field(document, "apiVersion")
    if (
        not isinstance(kind, yaml.ScalarNode)
        or kind.value not in _WORKLOADS
        or not isinstance(api, yaml.ScalarNode)
    ):
        return set()
    expected_api = "v1" if kind.value == "Pod" else "batch/v1" if kind.value == "Job" else "apps/v1"
    if api.value != expected_api:
        return set()
    spec = _field(document, "spec")
    if kind.value != "Pod":
        spec = _field(_field(spec, "template"), "spec")
    rows = set()
    for name in ("containers", "initContainers", "ephemeralContainers"):
        records = _field(spec, name)
        if not isinstance(records, yaml.SequenceNode):
            continue
        for record in records.value:
            check()
            context = _field(record, "securityContext")
            enabled = _field(context, "privileged")
            if (
                isinstance(enabled, yaml.ScalarNode)
                and enabled.tag == "tag:yaml.org,2002:bool"
                and enabled.value.lower() == "true"
            ):
                key = next(key for key, value in context.value if value is enabled)
                rows.add((key.start_mark.line, key.start_mark.column))
    return rows


def _docker_locations(source: str, deadline: float | None) -> set[tuple[int, int]]:
    rows = set()
    for line, column, command in top_level_docker_runs(source, deadline):
        start = _DOCKER_RUN.match(command)
        if start is None:
            continue
        text = command[start.end() :]
        privileges = DockerRunPrivileges()
        image, _ = docker_image_operand(
            "run",
            text[:DOCKER_OPERAND_MAX_CHARS],
            len(text) > DOCKER_OPERAND_MAX_CHARS,
            closing_backtick=False,
            privileges=privileges,
        )
        if (
            image is not None
            and not image.has_expansion
            and image.literal
            and privileges.privileged
            and privileges.host_pid
            and not privileges.help_requested
        ):
            for option_offset in privileges.privileged_offsets | privileges.coalesced_offsets:
                offset = start.end() + option_offset
                row = command.count("\n", 0, offset)
                col = offset - command.rfind("\n", 0, offset) - 1
                rows.add((line + row, col if row else column + col))
    return rows


def _source_locations(
    locations: set[tuple[int, int]], original: list[str], first: int, source: str
) -> set[tuple[int, int]]:
    # CommonMark strips code indentation. Only a literal original line can
    # certify a finding; generated/normalized views cannot supply a proof.
    rendered = source.splitlines()
    return {
        (first + row, col + len(original[first + row - 1]) - len(rendered[row]))
        for row, col in locations
        if row < len(rendered)
        and first + row <= len(original)
        and original[first + row - 1].endswith(rendered[row])
    }


def _privilege_locations(
    content: str, check: Callable[[], None], max_chars: int, deadline: float | None = None
) -> tuple[set[tuple[int, int]], set[tuple[int, int]]]:
    """Locate independent, effective Docker and Kubernetes evidence in code blocks."""
    docker, workloads = set(), set()
    if len(content) > max_chars:
        raise PrivilegeInspectionLimitError(len(content), max_chars)
    from markdown_it import MarkdownIt

    check()
    parser = MarkdownIt("commonmark", {"maxNesting": 32})
    parser.core.ruler.disable(["inline"])
    blocks = parser.parse(content)
    if len(blocks) > 16_384:
        raise PrivilegeInspectionLimitError(len(blocks), 16_384)
    original = content.splitlines()
    list_depth = 0
    for block in blocks:
        check()
        if block.tag in {"ol", "ul", "li"}:
            list_depth += block.nesting
        # Lists can contain deployment steps. A quote or another container
        # increases the block level without adding an executable list ancestor.
        if block.type not in {"code_block", "fence"} or block.level != list_depth or not block.map:
            continue
        info = block.info.split(maxsplit=1)
        language = info[0].lower() if info else ""
        first = block.map[0] + (2 if block.type == "fence" else 1)
        source = block.content
        if language in {"", "yaml", "yml"} and "securityContext" in source:
            # A CommonMark indented block can contain a manifest followed by
            # a shell invocation. Accept the split only after parsing the YAML.
            boundary = _DOCKER_AFTER_MANIFEST.search(source) if not language else None
            manifest = source[: boundary.start()] if boundary else source
            proven = _workload_locations(manifest, check, explicit_yaml=bool(language))
            workloads.update(_source_locations(proven, original, first, manifest))
            if not proven or not boundary:
                continue
            first += manifest.count("\n")
            source = source[boundary.start() :]
        if language in {"", "sh", "bash", "shell"} and "--privileged" in source:
            docker.update(
                _source_locations(_docker_locations(source, deadline), original, first, source)
            )
    return docker, workloads


def mark_privilege_evidence(
    content: str,
    findings: list[Finding],
    check: Callable[[], None],
    max_chars: int,
    deadline: float,
) -> dict[str, int]:
    docker, workloads = _privilege_locations(content, check, max_chars, deadline)
    replacements = {}
    lines = content.splitlines() if docker and workloads else []
    # One PE5 wins each physical line. An unrelated stronger lexical match can
    # displace the true flag; retain that flag with its own suppression identity.
    privileged_by_line = {
        row: column
        for row, column in sorted(docker, reverse=True)
        if lines and lines[row - 1].startswith("--privileged", column)
    }
    for finding in findings:
        if finding.rule_id == "PE5" and (finding.start_line, finding.start_column) in docker:
            finding.evidence["privileged_docker_host_pid"] = True
        elif finding.rule_id == "PE5" and finding.start_line in privileged_by_line:
            replacements[finding.finding_id] = privileged_by_line[finding.start_line]
        elif (
            finding.rule_id == "TM4"
            and (finding.start_line, finding.start_column) in workloads
            and re.fullmatch(r"privileged\s*:\s*true", finding.matched_text or "", re.I)
        ):
            finding.evidence["privileged_workload_container"] = True
    return replacements
