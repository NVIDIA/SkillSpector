# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Bounded, in-memory import context for the optional Python string-value proof.

This does not execute imports or infer arbitrary data flow. A caller cannot
discard existing shell-operand uncertainty when a selected bundled helper can
execute its input. Unmatched external imports retain the scanner's existing
interprocedural limits; missing or ambiguous bundled evidence grants no proof.
"""

from __future__ import annotations

import ast
import warnings
from collections import deque
from collections.abc import Callable, Mapping, Sequence
from pathlib import PurePosixPath

from skillspector.python_tokens import (
    _PYTHON_OWNERSHIP_PARSE_LOCK,
    _PYTHON_SHEBANG_RE,
    python_literal_spans,
    python_module_has_dynamic_import_or_exec,
    python_module_no_docstring_readback,
    python_string_value_bounds_allowed,
)

_MAX_IMPORT_FILES = 64
_MAX_IMPORT_DEPTH = 16
_MAX_IMPORT_CHARS = 2_000_000
_MAX_IMPORT_NODES = 40_000
_INITIALIZATION = "<module-initialization>"


class PythonImportBounds:
    """A per-scan summary using only the scanner's already materialized files."""

    def __init__(self, components: Sequence[str], file_cache: Mapping[str, str]) -> None:
        self._components = tuple(dict.fromkeys(components))
        self._paths = tuple(
            path for path in self._components if path.lower().endswith((".py", ".pyw"))
        )
        self._contents = file_cache
        self._cache: dict[str, tuple[str, bool]] = {}
        self._docstring_cache: dict[str, tuple[str, bool]] = {}
        self._stdlib_cache: dict[str, bool] = {}

    def allows_stdlib(self, module: str, check_runtime: Callable[[], None]) -> bool:
        """Refuse native-library assumptions when bundled files could shadow them."""
        check_runtime()
        root = module.split(".", 1)[0].casefold()
        if root not in self._stdlib_cache:
            allowed = True
            for path in self._components:
                check_runtime()
                # Include package directories and opaque extension modules;
                # a missing readable Python body does not prove stdlib origin.
                parts = path.replace("\\", "/").casefold().split("/")
                if any(part == root or part.startswith(root + ".") for part in parts):
                    allowed = False
                    break
            self._stdlib_cache[root] = allowed
        return self._stdlib_cache[root]

    def allows(self, path: str, content: str, check_runtime: Callable[[], None]) -> bool:
        """Return a completed import proof; interrupted work is never cached."""
        check_runtime()
        cached = self._cache.get(path)
        if cached is not None and cached[0] == content:
            return cached[1]
        active: set[tuple[str, str | None]] = set()
        complete: dict[tuple[str, str | None], bool] = {}
        files: set[str] = set()
        characters = 0
        nodes_seen = 0

        def unreadable(stems: tuple[str, ...]) -> bool:
            for candidate in self._components:
                check_runtime()
                normalized = ("/" + candidate.replace("\\", "/")).casefold()
                if not normalized.endswith((".pyc", ".pyo", ".so", ".pyd", ".dll")):
                    continue
                normalized = normalized.replace("/__pycache__/", "/")
                for stem in stems:
                    _, separator, extension = normalized.rpartition("/" + stem.casefold() + ".")
                    if separator and "/" not in extension:
                        return True
            return False

        def resolve(module: str, caller: str, level: int) -> list[str] | None:
            check_runtime()
            suffix = module.replace(".", "/")
            if level:
                parent = PurePosixPath(caller.replace("\\", "/")).parent
                for _ in range(level - 1):
                    parent = parent.parent
                suffix = str(parent / suffix)
            # Native and bytecode members can supply or replace this module;
            # a readable sibling cannot establish which body is imported.
            requested = PurePosixPath(suffix)
            while True:
                if unreadable((str(requested), str(requested / "__init__"))):
                    return None
                if requested.parent == requested:
                    break
                requested = requested.parent
            matches = []
            for candidate in self._paths:
                check_runtime()
                normalized = candidate.replace("\\", "/")
                targets = (suffix + ".py", suffix + ".pyw", suffix + "/__init__.py")
                if any(
                    normalized == target or normalized.endswith("/" + target) for target in targets
                ):
                    matches.append(candidate)
            if matches:
                return matches
            # An absent relative module or a visible package with no resolvable
            # entry is missing bundled evidence, rather than an external import.
            if level or any(
                ("/" + suffix.casefold() + "/") in ("/" + p.replace("\\", "/").casefold())
                for p in self._components
            ):
                return None
            return []

        def inspect(module_path: str, symbol: str | None, depth: int) -> bool:
            nonlocal characters, nodes_seen
            check_runtime()
            key = (module_path, symbol)
            if key in complete:
                return complete[key]
            if key in active or depth > _MAX_IMPORT_DEPTH:
                return False
            source = content if module_path == path else self._contents.get(module_path)
            if source is None:
                return False
            if module_path not in files:
                files.add(module_path)
                characters += len(source)
            if len(files) > _MAX_IMPORT_FILES or characters > _MAX_IMPORT_CHARS:
                return False
            if python_literal_spans(source, check_runtime) is None:
                return False
            # The ownership helper has already bounded and validated this parse.
            with _PYTHON_OWNERSHIP_PARSE_LOCK, warnings.catch_warnings():
                warnings.simplefilter("ignore")
                try:
                    tree = ast.parse(source)
                except RecursionError:
                    return False
            check_runtime()
            active.add(key)
            # Importing pkg.helper also initializes each bundled ancestor
            # package. A namespace package with no initializer adds no code.
            for parent in PurePosixPath(module_path.replace("\\", "/")).parents:
                check_runtime()
                if unreadable((str(parent), str(parent / "__init__"))):
                    return False
                initializer = str(parent / "__init__.py")
                matches = [p for p in self._paths if p.replace("\\", "/") == initializer]
                if len(matches) > 1:
                    return False
                if matches and matches[0] != module_path:
                    if not inspect(matches[0], _INITIALIZATION, depth + 1):
                        return False
            if depth and symbol != _INITIALIZATION:
                if not inspect(module_path, _INITIALIZATION, depth):
                    return False
            declarations: dict[str, list[ast.stmt]] = {}
            for statement in tree.body:
                if isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    declarations.setdefault(statement.name, []).append(statement)
                elif isinstance(statement, (ast.Assign, ast.AnnAssign)):
                    targets = (
                        statement.targets
                        if isinstance(statement, ast.Assign)
                        else [statement.target]
                    )
                    for target in targets:
                        if isinstance(target, ast.Name):
                            declarations.setdefault(target.id, []).append(statement)

            def transparent_decorators(declaration: ast.stmt) -> bool:
                decorators = getattr(declaration, "decorator_list", [])
                if not decorators:
                    return True
                # The standard cache decorators preserve the wrapped callable's
                # body. Other decorators can replace it with an execution sink.
                if resolve("functools", module_path, 0) != []:
                    return False
                cache_names: set[str] = set()
                module_names: set[str] = set()
                for statement in tree.body:
                    if isinstance(statement, ast.ImportFrom) and statement.module == "functools":
                        cache_names.update(
                            alias.asname or alias.name
                            for alias in statement.names
                            if alias.name in {"cache", "lru_cache"}
                        )
                    elif isinstance(statement, ast.Import):
                        module_names.update(
                            alias.asname or alias.name
                            for alias in statement.names
                            if alias.name == "functools"
                        )
                for node in ast.walk(tree):
                    check_runtime()
                    if isinstance(node, (ast.Import, ast.ImportFrom)):
                        for alias in node.names:
                            bound = alias.asname or alias.name.split(".")[0]
                            if not (
                                isinstance(node, ast.ImportFrom)
                                and node.module == "functools"
                                and not node.level
                                and alias.name in {"cache", "lru_cache"}
                            ):
                                cache_names.discard(bound)
                            if not (isinstance(node, ast.Import) and alias.name == "functools"):
                                module_names.discard(bound)
                    if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store):
                        cache_names.discard(node.id)
                        module_names.discard(node.id)
                    elif isinstance(
                        node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.arg)
                    ):
                        name = node.arg if isinstance(node, ast.arg) else node.name
                        cache_names.discard(name)
                        module_names.discard(name)
                for decorator in decorators:
                    target = decorator.func if isinstance(decorator, ast.Call) else decorator
                    if not (
                        isinstance(target, ast.Name)
                        and target.id in cache_names
                        or isinstance(target, ast.Attribute)
                        and isinstance(target.value, ast.Name)
                        and target.value.id in module_names
                        and target.attr in {"cache", "lru_cache"}
                    ):
                        return False
                    if isinstance(decorator, ast.Call) and (
                        any(not isinstance(arg, ast.Constant) for arg in decorator.args)
                        or any(
                            keyword.arg not in {"maxsize", "typed"}
                            or not isinstance(keyword.value, ast.Constant)
                            for keyword in decorator.keywords
                        )
                    ):
                        return False
                return True

            selected = list(tree.body)
            if symbol == _INITIALIZATION:
                selected = []
                for statement in tree.body:
                    if isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        # Defining a function evaluates defaults, annotations and
                        # decorators, but does not execute its body.
                        stub = ast.FunctionDef(
                            name=statement.name,
                            args=statement.args,
                            body=[ast.Pass()],
                            decorator_list=statement.decorator_list,
                            returns=statement.returns,
                            type_comment=statement.type_comment,
                            type_params=getattr(statement, "type_params", []),
                        )
                        try:
                            selected.append(ast.fix_missing_locations(stub))
                        except RecursionError:
                            # Defaults and annotations can be valid, deeply
                            # nested expressions. Exhausting this optional AST
                            # traversal grants no import proof.
                            return False
                    else:
                        selected.append(statement)
                # A top-level call or escaped callback can initialize an
                # executor through global mutation. The stub proof does not
                # model executing local definitions, so retain fallback.
                for statement in selected:
                    for node in ast.walk(statement):
                        check_runtime()
                        if (
                            isinstance(node, ast.Call)
                            and isinstance(node.func, ast.Name)
                            and node.func.id in declarations
                        ):
                            return False
                        if (
                            isinstance(node, ast.Name)
                            and isinstance(node.ctx, ast.Load)
                            and any(
                                isinstance(
                                    declaration,
                                    (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef),
                                )
                                for declaration in declarations.get(node.id, [])
                            )
                        ):
                            return False
            elif symbol is not None:
                if len(declarations.get(symbol, [])) != 1:
                    return False
                selected = [
                    statement
                    for statement in tree.body
                    if not isinstance(
                        statement, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)
                    )
                ]
                pending = [symbol]
                included: set[str] = set()
                while pending:
                    check_runtime()
                    name = pending.pop()
                    if name in included:
                        continue
                    if len(declarations.get(name, [])) != 1:
                        return False
                    declaration = declarations[name][0]
                    if isinstance(declaration, ast.ClassDef) or not transparent_decorators(
                        declaration
                    ):
                        return False
                    if any(isinstance(node, ast.Lambda) for node in ast.walk(declaration)):
                        return False
                    included.add(name)
                    if declaration not in selected:
                        selected.append(declaration)
                    for node in ast.walk(declaration):
                        check_runtime()
                        nodes_seen += 1
                        if nodes_seen > _MAX_IMPORT_NODES:
                            return False
                        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
                            if node.id in declarations:
                                pending.append(node.id)
                # Importing an unrelated function must not inherit every other
                # function in its module. Keep only imports used by the selected
                # scope, while preserving all non-import module initialization.
                used = {
                    node.id
                    for statement in selected
                    if not isinstance(statement, (ast.Import, ast.ImportFrom))
                    for node in ast.walk(statement)
                    if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load)
                }
                trimmed: list[ast.stmt] = []
                for statement in selected:
                    if isinstance(statement, (ast.Import, ast.ImportFrom)):
                        aliases = [
                            alias
                            for alias in statement.names
                            if alias.name == "*"
                            or (alias.asname or alias.name.split(".")[0]) in used
                        ]
                        if aliases:
                            if isinstance(statement, ast.Import):
                                trimmed.append(ast.Import(names=aliases))
                            else:
                                trimmed.append(
                                    ast.ImportFrom(
                                        module=statement.module,
                                        names=aliases,
                                        level=statement.level,
                                    )
                                )
                    else:
                        trimmed.append(statement)
                selected = trimmed
            scope = ast.Module(body=selected, type_ignores=[])
            scope_nodes = []
            loaded_names: set[str] = set()
            for node in ast.walk(scope):
                check_runtime()
                nodes_seen += 1
                if nodes_seen > _MAX_IMPORT_NODES:
                    return False
                scope_nodes.append(node)
                if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
                    loaded_names.add(node.id)
            if depth:
                try:
                    scope_source = ast.unparse(scope)
                except RecursionError:
                    # A small, valid module can still exceed the unparser's
                    # recursion limit. This optional proof must retain the
                    # conservative shell bounds instead of failing analysis.
                    return False
                if not python_string_value_bounds_allowed(
                    scope_source, check_runtime, allow_dynamic_subprocess=False
                ):
                    return False
            for node in scope_nodes:
                check_runtime()
                if isinstance(node, ast.Import):
                    requests = [
                        (alias.name, None, 0, alias.asname or alias.name.split(".")[0])
                        for alias in node.names
                    ]
                elif isinstance(node, ast.ImportFrom):
                    requests = [
                        (node.module or "", alias.name, node.level, alias.asname or alias.name)
                        for alias in node.names
                    ]
                else:
                    continue
                for module, imported_symbol, level, binding in requests:
                    matches = resolve(module, module_path, level)
                    if matches is None or len(matches) > 1:
                        return False
                    # Initialization can call or expose an imported callable
                    # through defaults, decorators or callback arguments. Only
                    # unused imports can omit their selected callable bodies.
                    initialization_only = symbol == _INITIALIZATION and binding not in loaded_names
                    if matches and (
                        imported_symbol == "*"
                        or not inspect(
                            matches[0],
                            _INITIALIZATION if initialization_only else imported_symbol,
                            depth + 1,
                        )
                    ):
                        return False
            active.remove(key)
            complete[key] = True
            return True

        result = inspect(path, None, 0)
        self._cache[path] = (content, result)
        return result

    def allows_isolated_docstrings(
        self, path: str, content: str, check_runtime: Callable[[], None]
    ) -> bool:
        """Prove conservatively that no bundled module can read or escape *path*'s docstrings."""
        check_runtime()
        cached = self._docstring_cache.get(path)
        if cached is not None and cached[0] == content:
            return cached[1]

        def finish(allowed: bool) -> bool:
            self._docstring_cache[path] = (content, allowed)
            return allowed

        for candidate in self._components:
            check_runtime()
            normalized = candidate.replace("\\", "/").casefold()
            if normalized.endswith((".pyc", ".pyo", ".so", ".pyd", ".dll")):
                return finish(False)
            if (
                normalized.endswith((".py", ".pyw"))
                and candidate != path
                and candidate not in self._contents
            ):
                return finish(False)

        python_paths = list(self._paths)
        seen_paths = set(python_paths)
        for candidate in self._components:
            check_runtime()
            if candidate in seen_paths:
                continue
            source = content if candidate == path else self._contents.get(candidate)
            if (
                source is not None
                and source.startswith("#!")
                and _PYTHON_SHEBANG_RE.match(source) is not None
            ):
                python_paths.append(candidate)
                seen_paths.add(candidate)

        if len(python_paths) > _MAX_IMPORT_FILES:
            return finish(False)

        parsed_trees: dict[str, ast.Module] = {}
        characters = 0
        nodes_seen = 0
        for module_path in python_paths:
            check_runtime()
            source = content if module_path == path else self._contents.get(module_path)
            if source is None:
                return finish(False)
            characters += len(source)
            if characters > _MAX_IMPORT_CHARS:
                return finish(False)
            if python_literal_spans(source, check_runtime) is None:
                return finish(False)
            with _PYTHON_OWNERSHIP_PARSE_LOCK, warnings.catch_warnings():
                warnings.simplefilter("ignore")
                try:
                    tree = ast.parse(source)
                except (SyntaxError, ValueError, RecursionError):
                    return finish(False)
            check_runtime()
            node_count = 0
            for node_count, _ in enumerate(ast.walk(tree), 1):
                if node_count % 256 == 0:
                    check_runtime()
                if nodes_seen + node_count > _MAX_IMPORT_NODES:
                    return finish(False)
            nodes_seen += node_count
            parsed_trees[module_path] = tree

        target_tree = parsed_trees.get(path)
        if target_tree is None:
            return finish(False)

        for other_path, other_tree in parsed_trees.items():
            check_runtime()
            if other_path == path:
                continue
            if python_module_has_dynamic_import_or_exec(
                other_tree,
                check_runtime,
                stdlib_check=self.allows_stdlib,
                max_nodes=_MAX_IMPORT_NODES,
            ):
                return finish(False)

        if _collect_target_import_bindings(target_tree, path, path):
            return finish(False)

        plain_functions = _plain_top_level_functions(target_tree)
        readback_checked: set[str] = set()
        queue: deque[str] = deque([path])
        seen: set[str] = {path}

        while queue:
            check_runtime()
            current_path = queue.popleft()
            for other_path, other_tree in parsed_trees.items():
                check_runtime()
                if other_path == current_path:
                    continue
                bindings = _collect_target_import_bindings(other_tree, other_path, current_path)
                if not bindings:
                    continue
                if other_path not in readback_checked:
                    if not python_module_no_docstring_readback(
                        other_tree,
                        check_runtime,
                        stdlib_check=self.allows_stdlib,
                        max_nodes=_MAX_IMPORT_NODES,
                    ):
                        return finish(False)
                    readback_checked.add(other_path)
                allowed_symbols = plain_functions if current_path == path else None
                if not _importer_bindings_safe(
                    other_tree, bindings, allowed_symbols, check_runtime
                ):
                    return finish(False)
                if other_path not in seen:
                    seen.add(other_path)
                    queue.append(other_path)

        return finish(True)


def _has_yield_in_body(fn: ast.FunctionDef) -> bool:
    stack: list[ast.AST] = list(fn.body)
    while stack:
        node = stack.pop()
        if isinstance(node, (ast.Yield, ast.YieldFrom)):
            return True
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
            continue
        stack.extend(ast.iter_child_nodes(node))
    return False


def _plain_top_level_functions(tree: ast.Module) -> frozenset[str]:
    counts: dict[str, int] = {}
    plain: set[str] = set()
    for stmt in tree.body:
        if isinstance(stmt, ast.FunctionDef):
            counts[stmt.name] = counts.get(stmt.name, 0) + 1
            if not stmt.decorator_list and not _has_yield_in_body(stmt):
                plain.add(stmt.name)
            else:
                plain.discard(stmt.name)
        elif isinstance(stmt, (ast.AsyncFunctionDef, ast.ClassDef)):
            counts[stmt.name] = counts.get(stmt.name, 0) + 1
            plain.discard(stmt.name)
        elif isinstance(stmt, ast.Assign):
            for target in stmt.targets:
                if isinstance(target, ast.Name):
                    counts[target.id] = counts.get(target.id, 0) + 1
                    plain.discard(target.id)
        elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name):
            counts[stmt.target.id] = counts.get(stmt.target.id, 0) + 1
            plain.discard(stmt.target.id)
    return frozenset(name for name in plain if counts.get(name, 0) == 1)


def _target_module_identity(target_path: str) -> tuple[bool, str, PurePosixPath]:
    target = PurePosixPath(target_path.replace("\\", "/"))
    is_init = target.name.casefold() in {"__init__.py", "__init__.pyw"}
    if is_init:
        return True, target.parent.name, target.parent
    return False, target.stem, target.parent / target.stem


def _collect_target_import_bindings(
    tree: ast.Module, importer_path: str, target_path: str
) -> list[tuple[str, str, tuple[str, ...]]]:
    """Return matched import bindings in *tree* targeting *target_path*.

    Each entry is ``("wildcard", "", ())``, ``("module", bound_name, attr_chain)``,
    or ``("symbol", bound_name, (orig_name,))``.
    """
    is_init, target_leaf, target_mod = _target_module_identity(target_path)
    target_leaf_cf = target_leaf.casefold()
    target_mod_cf = target_mod.as_posix().casefold()
    importer_dir = PurePosixPath(importer_path.replace("\\", "/")).parent
    matches: list[tuple[str, str, tuple[str, ...]]] = []

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                parts = alias.name.split(".")
                parts_cf = [part.casefold() for part in parts]
                if not target_leaf_cf:
                    matches.append(("wildcard", "", ()))
                    continue
                if target_leaf_cf not in parts_cf:
                    continue
                idx = parts_cf.index(target_leaf_cf)
                if alias.asname:
                    matches.append(("module", alias.asname, ()))
                else:
                    matches.append(("module", parts[0], tuple(parts[1 : idx + 1])))
        elif isinstance(node, ast.ImportFrom):
            if not target_leaf_cf:
                matches.append(("wildcard", "", ()))
                continue
            mod_parts = [part for part in (node.module or "").split(".") if part]
            mod_parts_cf = [part.casefold() for part in mod_parts]

            if node.level > 0:
                base = importer_dir
                escaped_root = False
                for _ in range(node.level - 1):
                    if base == PurePosixPath(".") or base == base.parent:
                        escaped_root = True
                        break
                    base = base.parent
                if escaped_root:
                    matches.append(("wildcard", "", ()))
                    continue
                resolved_mod = base / "/".join(mod_parts) if mod_parts else base
                resolved_mod_cf = resolved_mod.as_posix().casefold()
                from_target = (
                    resolved_mod_cf == target_mod_cf
                    or target_leaf_cf in mod_parts_cf
                    or (
                        is_init
                        and target_mod_cf not in {"", "."}
                        and resolved_mod_cf.startswith(target_mod_cf + "/")
                    )
                )
                for alias in node.names:
                    if alias.name == "*":
                        matches.append(("wildcard", "", ()))
                        continue
                    bound = alias.asname or alias.name
                    alias_mod_cf = (resolved_mod / alias.name).as_posix().casefold()
                    if alias_mod_cf == target_mod_cf or alias.name.casefold() == target_leaf_cf:
                        matches.append(("module", bound, ()))
                    elif from_target:
                        matches.append(("symbol", bound, (alias.name,)))
            else:
                from_target = target_leaf_cf in mod_parts_cf
                for alias in node.names:
                    if alias.name == "*":
                        if from_target:
                            matches.append(("wildcard", "", ()))
                        continue
                    bound = alias.asname or alias.name
                    if alias.name.casefold() == target_leaf_cf and not from_target:
                        matches.append(("module", bound, ()))
                    elif from_target:
                        matches.append(("symbol", bound, (alias.name,)))
    return matches


def _importer_bindings_safe(
    tree: ast.Module,
    bindings: Sequence[tuple[str, str, tuple[str, ...]]],
    allowed_symbols: frozenset[str] | None,
    check_runtime: Callable[[], None],
) -> bool:
    parents: dict[ast.AST, ast.AST] = {}
    load_names: dict[str, list[ast.Name]] = {}
    for index, node in enumerate(ast.walk(tree)):
        if index % 256 == 0:
            check_runtime()
        for child in ast.iter_child_nodes(node):
            parents[child] = node
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
            load_names.setdefault(node.id, []).append(node)

    for kind, bound_name, extra in bindings:
        check_runtime()
        if kind == "wildcard":
            return False
        if kind == "symbol":
            orig_name = extra[0]
            if allowed_symbols is not None and orig_name not in allowed_symbols:
                return False
            for name_node in load_names.get(bound_name, ()):
                parent = parents.get(name_node)
                if not isinstance(parent, ast.Call) or parent.func is not name_node:
                    return False
        elif kind == "module":
            attr_chain = extra
            for name_node in load_names.get(bound_name, ()):
                cur: ast.AST = name_node
                diverged = False
                for step in attr_chain:
                    parent = parents.get(cur)
                    if not isinstance(parent, ast.Attribute) or parent.value is not cur:
                        return False
                    if parent.attr != step:
                        diverged = True
                        break
                    cur = parent
                if diverged:
                    continue
                member_attr = parents.get(cur)
                if not isinstance(member_attr, ast.Attribute) or member_attr.value is not cur:
                    return False
                if member_attr.attr.startswith("__") and member_attr.attr.endswith("__"):
                    return False
                if allowed_symbols is not None and member_attr.attr not in allowed_symbols:
                    return False
                member_call = parents.get(member_attr)
                if not isinstance(member_call, ast.Call) or member_call.func is not member_attr:
                    return False
    return True
