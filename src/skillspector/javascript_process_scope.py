# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Release a child_process import whose calls cannot receive a template value.

A template literal elsewhere in a module does not become a command string
because the module imports ``spawn``, ``spawnSync``, ``execFile`` or
``execFileSync``. The import is released only when every use of each binding is
a direct call and no call argument can hold a template value. The value check
is name based over the whole file: every binding and mutation of a name counts,
so it over-approximates scopes rather than resolving them. Anything it cannot
follow, such as call results, constructors, escaping containers or unnamed
functions, keeps the existing runtime diagnostic.
"""

from __future__ import annotations

from collections.abc import Callable

from tree_sitter import Node

from skillspector.javascript_ast import JavaScriptProgram
from skillspector.javascript_callables import _pattern_binding_names

_PROCESS_MODULES = frozenset({"child_process", "node:child_process"})
# exec and execSync take a command line, so they keep the existing diagnostic.
_ARGV_FUNCTIONS = frozenset({"spawn", "spawnSync", "execFile", "execFileSync"})
_FUNCTIONS = frozenset(
    {
        "arrow_function",
        "function_expression",
        "function_declaration",
        "generator_function",
        "generator_function_declaration",
        "method_definition",
    }
)
_NAMED_FUNCTIONS = frozenset({"function_declaration", "generator_function_declaration"})
_GLOBAL_OBJECTS = frozenset({"globalThis", "global", "window", "self"})
_PLAIN_VALUES = frozenset(
    {"string", "number", "true", "false", "null", "undefined", "regex", "comment"}
)
_TRANSPARENT = frozenset(
    {
        "array",
        "spread_element",
        "binary_expression",
        "unary_expression",
        "parenthesized_expression",
        "await_expression",
        "ternary_expression",
        "sequence_expression",
        "as_expression",
        "satisfies_expression",
        "non_null_expression",
        "subscript_expression",
    }
)
# Calls whose result holds a template only if the receiver or an argument does.
# Callbacks of these methods are predicates or comparators, never the result.
_DERIVED_METHODS = frozenset(
    {
        "at",
        "concat",
        "filter",
        "find",
        "findLast",
        "flat",
        "join",
        "slice",
        "split",
        "toLowerCase",
        "toUpperCase",
        "trim",
        "trimEnd",
        "trimStart",
    }
)
# Methods that read a value, and methods that only add their own arguments to it.
_READ_METHODS = _DERIVED_METHODS | frozenset(
    {"endsWith", "every", "forEach", "includes", "indexOf", "lastIndexOf", "some", "startsWith"}
)
_FILL_METHODS = frozenset({"fill", "push", "reverse", "sort", "splice", "unshift"})
_PASS_THROUGH = frozenset(
    {
        "parenthesized_expression",
        "await_expression",
        "non_null_expression",
        "as_expression",
        "satisfies_expression",
    }
)
_BINDING_PARENTS = frozenset(
    {
        "formal_parameters",
        "required_parameter",
        "optional_parameter",
        "object_pattern",
        "array_pattern",
        "rest_pattern",
        "pair_pattern",
        "catch_clause",
        "import_specifier",
        "import_clause",
        "namespace_import",
        "class_declaration",
        "function_declaration",
        "generator_function_declaration",
        "export_specifier",
    }
)
_DERIVED_GLOBALS = frozenset({"Boolean", "Number", "String", "parseFloat", "parseInt"})
_DERIVED_GLOBAL_MEMBERS = {
    "JSON": frozenset({"parse", "stringify"}),
    "Object": frozenset({"entries", "fromEntries", "keys", "values"}),
    "process": frozenset({"cwd"}),
}
_DERIVED_IMPORTS = {
    "path": frozenset(
        {"basename", "dirname", "extname", "join", "normalize", "relative", "resolve"}
    ),
    "url": frozenset({"fileURLToPath"}),
    "os": frozenset({"homedir", "tmpdir"}),
    "fs": frozenset({"mkdtempSync", "realpathSync"}),
}
_KNOWN_GLOBALS = frozenset(
    {
        "Infinity",
        "JSON",
        "Math",
        "NaN",
        "Number",
        "Object",
        "String",
        "console",
        "process",
        "undefined",
    }
)
_MAX_DEPTH = 64
_REFERENCE_TYPES = frozenset(
    {"identifier", "shorthand_property_identifier", "shorthand_property_identifier_pattern"}
)


def released_process_imports(
    program: JavaScriptProgram, check_runtime: Callable[[], None]
) -> tuple[set[int], set[int]]:
    """Return the released child_process import statements and the node ids they own."""
    statements: set[int] = set()
    owned: set[int] = set()
    if "child_process" not in program.content:
        return statements, owned
    for node in program.nodes:
        check_runtime()
        if node.type == "import_statement":
            released = template_free_process_import(program, node, check_runtime)
            if released is not None:
                statements.add(node.id)
                owned.update(released)
    return statements, owned


def template_free_process_import(
    program: JavaScriptProgram, statement: Node, check_runtime: Callable[[], None]
) -> set[int] | None:
    """Return the node ids to release for a child_process import, or None to keep it."""
    imported = _argv_import_bindings(program, statement, check_runtime)
    if imported is None:
        return None
    names, released = imported
    values = _TemplateFreeValues(program, check_runtime, names)
    if values.unresolved:
        return None
    calls = 0
    for node in program.nodes:
        check_runtime()
        if node.id in released or node.type not in _REFERENCE_TYPES:
            continue
        if program.text(node) not in names or _imported_name_before_alias(node):
            continue
        if not _template_free_call(program, values, node):
            return None
        released.add(node.id)
        calls += 1
    # An unused import keeps the existing fallback, which attributes the
    # diagnostic to a forwarded stage call.
    return released if calls else None


def _argv_import_bindings(
    program: JavaScriptProgram, statement: Node, check_runtime: Callable[[], None]
) -> tuple[set[str], set[int]] | None:
    """Return the local names and node ids of a named argv-function import."""
    source = statement.child_by_field_name("source")
    if source is None or program.text(source)[1:-1] not in _PROCESS_MODULES:
        return None
    released = {statement.id}
    names: set[str] = set()
    for clause in statement.named_children:
        if clause == source or clause.type == "comment":
            continue
        if clause.type != "import_clause":
            return None
        for selector in clause.named_children:
            # Default and namespace imports expose exec and execSync.
            if selector.type != "named_imports":
                return None
            for specifier in selector.named_children:
                check_runtime()
                if specifier.type == "comment":
                    continue
                original = specifier.child_by_field_name("name")
                binding = specifier.child_by_field_name("alias") or original
                if (
                    specifier.type != "import_specifier"
                    or original is None
                    or binding is None
                    or binding.type != "identifier"
                    or program.text(original) not in _ARGV_FUNCTIONS
                    or "\\" in program.text(binding)
                ):
                    return None
                names.add(program.text(binding))
                released.update({original.id, binding.id})
    return (names, released) if names else None


def _imported_name_before_alias(node: Node) -> bool:
    """The imported name before an alias binds nothing in this module."""
    parent = node.parent
    return (
        parent is not None
        and parent.type == "import_specifier"
        and parent.child_by_field_name("alias") is not None
        and parent.child_by_field_name("name") == node
    )


def _template_free_call(
    program: JavaScriptProgram, values: _TemplateFreeValues, node: Node
) -> bool:
    """A reference is a direct call with a literal executable and template-free arguments."""
    call = node.parent
    arguments = None if call is None else call.child_by_field_name("arguments")
    if (
        call is None
        or call.type != "call_expression"
        or call.child_by_field_name("function") != node
        or arguments is None
        or arguments.type != "arguments"
    ):
        # Aliases, shadowing bindings, exports and callbacks escape the proof.
        return False
    args = [arg for arg in arguments.named_children if arg.type != "comment"]
    if not args or args[0].type != "string":
        # A runtime-selected executable keeps the existing diagnostic.
        return False
    return all(
        not (argument.type == "object" and not _plain_shell_option(program, argument))
        and not values.may_set_shell(argument)
        and values.holds_no_template(argument)
        for argument in args
    )


def _plain_shell_option(program: JavaScriptProgram, options: Node) -> bool:
    """An options literal may only set ``shell`` to ``false``, with no computed keys."""
    for member in options.named_children:
        if member.type == "comment":
            continue
        if member.type == "shorthand_property_identifier":
            if program.text(member) == "shell":
                return False
            continue
        if member.type != "pair":
            return False
        key = member.child_by_field_name("key")
        value = member.child_by_field_name("value")
        if key is None or value is None or key.type == "computed_property_name":
            return False
        if program.text(key).strip("\"'") == "shell" and value.type != "false":
            return False
    return True


class _TemplateFreeValues:
    """File-wide check that a value cannot hold a template literal.

    Declarations and assignments are matched by name across the whole file, so
    shadowed names over-approximate. A parameter resolves to the nearest
    enclosing function that binds it, and holds what each direct call of that
    function passes. Calls are followed only where the result is derived from
    the receiver and arguments alone.
    """

    def __init__(
        self,
        program: JavaScriptProgram,
        check_runtime: Callable[[], None],
        process_names: set[str],
    ) -> None:
        self.program = program
        self.process_names = process_names
        self.check_runtime = check_runtime
        self.unresolved = False
        self.global_writes = False
        self.bindings: dict[str, list[Node]] = {}
        self.imports: dict[str, tuple[str, str]] = {}
        self.references: dict[str, list[Node]] = {}
        self.shell_names: set[str] = set()
        self.memo: dict[object, bool] = {}
        self.visiting: set[object] = set()
        self.cycle_hits = 0
        self.provisional: list[object] = []
        self.depth = 0
        for node in program.nodes:
            check_runtime()
            self._index(node)

    def _index(self, node: Node) -> None:
        kind = node.type
        if kind == "with_statement":
            self.unresolved = True
        elif kind in {"identifier", "shorthand_property_identifier"}:
            self.references.setdefault(self.program.text(node), []).append(node)
        elif kind == "variable_declarator":
            self._index_declarator(node)
        elif kind in {"assignment_expression", "augmented_assignment_expression"}:
            self._index_assignment(node)
        elif kind in _NAMED_FUNCTIONS or kind == "class_declaration":
            name_node = node.child_by_field_name("name")
            if name_node is not None:
                self._bind(self.program.text(name_node), node)
        elif kind in {"for_in_statement", "catch_clause"}:
            target = node.child_by_field_name("left" if kind == "for_in_statement" else "parameter")
            if target is not None:
                for name in self._bound(target):
                    self._bind(name, node)
        elif kind == "import_statement":
            self._record_import(node)

    def _bind(self, name: str, site: Node) -> None:
        self.bindings.setdefault(name, []).append(site)

    def _index_declarator(self, node: Node) -> None:
        target = node.child_by_field_name("name")
        value = node.child_by_field_name("value")
        if target is None:
            return
        shell = (
            value is not None
            and value.type == "object"
            and not _plain_shell_option(self.program, value)
        )
        for name in self._bound(target):
            self._bind(name, node)
            if shell:
                self.shell_names.add(name)

    def _index_assignment(self, node: Node) -> None:
        target = node.child_by_field_name("left")
        owner: Node | None = target
        while owner is not None and owner.type in {"member_expression", "subscript_expression"}:
            owner = owner.child_by_field_name("object")
        if owner is not None and owner.type == "identifier":
            name = self.program.text(owner)
            if name in _GLOBAL_OBJECTS:
                self.global_writes = True
            if target is not None and target.type != "identifier" and self._may_write_shell(target):
                self.shell_names.add(name)
            # A member write changes what the base name holds.
            self._bind(name, node)
        elif target is not None and target.type != "identifier":
            for name in self._bound(target):
                self._bind(name, node)

    def _may_write_shell(self, target: Node) -> bool:
        """o.shell = true, o['shell'] = true or a computed key."""
        key = target.child_by_field_name("property") or target.child_by_field_name("index")
        return (
            key is None
            or key.type not in {"property_identifier", "string", "number"}
            or self.program.text(key).strip("\"'") == "shell"
        )

    def _bound(self, target: Node) -> set[str]:
        if target.type == "identifier":
            return {self.program.text(target)}
        return _pattern_binding_names(self.program, target, self.check_runtime)

    def _record_import(self, statement: Node) -> None:
        source = statement.child_by_field_name("source")
        module = "" if source is None else self.program.text(source)[1:-1].removeprefix("node:")
        pending = [c for c in statement.named_children if c.type == "import_clause"]
        while pending:
            self.check_runtime()
            part = pending.pop()
            if part.type == "import_specifier":
                original = part.child_by_field_name("name")
                bound = part.child_by_field_name("alias") or original
                if original is not None and bound is not None:
                    name = self.program.text(bound)
                    self.bindings.setdefault(name, []).append(statement)
                    self.imports[name] = (module, self.program.text(original))
                continue
            if part.type == "identifier":
                # A default or namespace binding of the whole module.
                name = self.program.text(part)
                self.bindings.setdefault(name, []).append(statement)
                self.imports[name] = (module, "*")
                continue
            pending.extend(part.named_children)

    def may_set_shell(self, node: Node) -> bool:
        """Whether a name bound to an options object with ``shell`` reaches the argument."""
        pending = [node]
        while pending:
            self.check_runtime()
            part = pending.pop()
            if part.type in {"identifier", "shorthand_property_identifier"}:
                if self.program.text(part) in self.shell_names:
                    return True
            pending.extend(part.named_children)
        return False

    def holds_no_template(self, node: Node) -> bool:
        self.check_runtime()
        if self.depth > _MAX_DEPTH:
            return False
        self.depth += 1
        try:
            return self._value(node)
        finally:
            self.depth -= 1

    def _value(self, node: Node) -> bool:
        kind = node.type
        if kind in _PLAIN_VALUES or kind == "meta_property":
            return True
        if kind in {"identifier", "shorthand_property_identifier"}:
            return self._identifier(node)
        if kind in {"arrow_function", "function_expression"}:
            # A callback argument is code, not data. A result built by a
            # callback is rejected where the call result is read.
            return True
        if kind == "member_expression":
            owner = node.child_by_field_name("object")
            return owner is not None and self.holds_no_template(owner)
        if kind == "call_expression":
            return self._call(node)
        if kind == "object":
            for member in node.named_children:
                if member.type == "comment":
                    continue
                if member.type in {"shorthand_property_identifier", "spread_element"}:
                    if not self.holds_no_template(member):
                        return False
                elif member.type == "pair":
                    key = member.child_by_field_name("key")
                    value = member.child_by_field_name("value")
                    if (
                        value is None
                        or value.type in {"arrow_function", "function_expression"}
                        or not self.holds_no_template(value)
                    ):
                        # A function-valued member could supply a method later.
                        return False
                    if key is not None and key.type == "computed_property_name":
                        if not all(self.holds_no_template(c) for c in key.named_children):
                            return False
                else:
                    # Getters and methods run code when the option is read.
                    return False
            return True
        if kind in _TRANSPARENT:
            return all(self.holds_no_template(child) for child in node.named_children)
        # Template literals, constructors and anything else unknown.
        return False

    def _call(self, call: Node) -> bool:
        """A call result counts only when derived from its receiver and arguments."""
        callee = call.child_by_field_name("function")
        arguments = call.child_by_field_name("arguments")
        if callee is None or arguments is None or arguments.type != "arguments":
            return False
        if not all(self.holds_no_template(arg) for arg in arguments.named_children):
            return False
        if callee.type == "identifier":
            name = self.program.text(callee)
            if name in self.bindings:
                module, original = self.imports.get(name, ("", ""))
                return len(self.bindings[name]) == 1 and original in _DERIVED_IMPORTS.get(
                    module, ()
                )
            return name in _DERIVED_GLOBALS and not self.global_writes
        if callee.type != "member_expression":
            return False
        owner = callee.child_by_field_name("object")
        method = self.program.text(callee.child_by_field_name("property") or callee)
        if owner is None:
            return False
        if owner.type == "identifier":
            base = self.program.text(owner)
            if base not in self.bindings and not self.global_writes:
                if method in _DERIVED_GLOBAL_MEMBERS.get(base, ()):
                    return True
            module, original = self.imports.get(base, ("", ""))
            if (
                original == "*"
                and len(self.bindings.get(base, ())) == 1
                and method in _DERIVED_IMPORTS.get(module, ())
            ):
                return True
        return method in _DERIVED_METHODS and self.holds_no_template(owner)

    def _identifier(self, node: Node) -> bool:
        name = self.program.text(node)
        function = self._binding_function(node, name)
        if function is not None and not self._parameter(function):
            return False
        return self._name(name, parameter=function is not None)

    def _binding_function(self, node: Node, name: str) -> Node | None:
        scope = node.parent
        while scope is not None:
            self.check_runtime()
            if scope.type in _FUNCTIONS:
                for field in ("parameters", "parameter"):
                    params = scope.child_by_field_name(field)
                    if params is not None and name in self._bound(params):
                        return scope
            scope = scope.parent
        return None

    def _name(self, name: str, *, parameter: bool = False) -> bool:
        """Every declaration, assignment and member write of the name."""
        sites = self.bindings.get(name, [])
        if self.global_writes:
            return False
        if not sites and not parameter:
            # Only a known global is unbound by design. Any other free name may
            # be selected at runtime, as a dynamically chosen executable is.
            # The global's own members are not followed.
            return name in _KNOWN_GLOBALS
        return self._settle(
            ("name", name), lambda: all(self._site(s) for s in sites) and self._uses(name)
        )

    def _settle(self, key: object, check: Callable[[], bool]) -> bool:
        if key in self.memo:
            return self.memo[key]
        if key in self.visiting or key in self.provisional:
            # Optimistic for cycles: a template must still enter at some site.
            self.cycle_hits += 1
            return True
        before = self.cycle_hits
        mark = len(self.provisional)
        self.visiting.add(key)
        try:
            result = check()
        finally:
            self.visiting.discard(key)
        if not result:
            # Anything settled since this key opened may have assumed it was clean.
            del self.provisional[mark:]
            self.memo[key] = False
        elif self.cycle_hits == before:
            self.memo[key] = True
        else:
            self.provisional.append(key)
        if not self.visiting:
            self.memo.update(dict.fromkeys(self.provisional, True))
            self.provisional.clear()
        return result

    def _site(self, site: Node) -> bool:
        kind = site.type
        if kind == "variable_declarator":
            value = site.child_by_field_name("value")
            return value is None or self.holds_no_template(value)
        if kind in {"assignment_expression", "augmented_assignment_expression"}:
            value = site.child_by_field_name("right")
            return value is not None and self.holds_no_template(value)
        if kind in _NAMED_FUNCTIONS or kind == "class_declaration":
            return True
        if kind == "for_in_statement":
            right = site.child_by_field_name("right")
            return right is not None and self.holds_no_template(right)
        # Imports, catch parameters and unknown binding forms.
        return False

    def _parameter(self, function: Node) -> bool:
        """A parameter holds what every direct call of its named function passes."""
        return self._settle(("parameter", function.id), lambda: self._calls_of(function))

    def _calls_of(self, function: Node) -> bool:
        for field in ("parameters", "parameter"):
            params = function.child_by_field_name(field)
            if params is not None and not self._defaults(params):
                return False
        callee = function.child_by_field_name("name") if function.type in _NAMED_FUNCTIONS else None
        if callee is None and function.parent is not None:
            declarator = function.parent
            if (
                declarator.type == "variable_declarator"
                and declarator.child_by_field_name("value") == function
            ):
                callee = declarator.child_by_field_name("name")
        if callee is None or callee.type != "identifier":
            # Callbacks, methods and immediately invoked functions.
            return False
        name = self.program.text(callee)
        if len(self.bindings.get(name, ())) != 1:
            return False
        for reference in self.references.get(name, ()):
            self.check_runtime()
            if reference == callee:
                continue
            call = reference.parent
            arguments = None if call is None else call.child_by_field_name("arguments")
            if (
                call is None
                or call.type != "call_expression"
                or call.child_by_field_name("function") != reference
                or arguments is None
                or arguments.type != "arguments"
            ):
                return False
            if not all(self.holds_no_template(arg) for arg in arguments.named_children):
                return False
        return True

    def _defaults(self, params: Node) -> bool:
        pending = [params]
        while pending:
            self.check_runtime()
            part = pending.pop()
            if part.type in {"assignment_pattern", "object_assignment_pattern"}:
                value = part.child_by_field_name("right")
                if value is not None and not self.holds_no_template(value):
                    return False
            pending.extend(part.named_children)
        return True

    def _uses(self, name: str) -> bool:
        """Every use of the name only reads it, or adds values that hold no template."""
        for reference in self.references.get(name, ()):
            self.check_runtime()
            if not self._binding_position(reference) and not self._plain_use(reference):
                return False
        return True

    def _binding_position(self, reference: Node) -> bool:
        parent = reference.parent
        if parent is None:
            return False
        if parent.type in _BINDING_PARENTS:
            return True
        if parent.type in {"variable_declarator", "for_in_statement"}:
            return (
                parent.child_by_field_name(
                    "name" if parent.type == "variable_declarator" else "left"
                )
                == reference
            )
        if parent.type in {
            "assignment_expression",
            "augmented_assignment_expression",
            "assignment_pattern",
            "object_assignment_pattern",
        }:
            return parent.child_by_field_name("left") == reference
        if parent.type == "arrow_function":
            return parent.child_by_field_name("parameter") == reference
        return False

    def _plain_use(self, reference: Node) -> bool:
        """A read, a fill with template-free values, or a hand-off that cannot add one."""
        node = reference
        while node.parent is not None and node.parent.type in _PASS_THROUGH:
            node = node.parent
        parent = node.parent
        if parent is None:
            return True
        kind = parent.type
        if kind in {"member_expression", "subscript_expression"}:
            if parent.child_by_field_name("object") != node:
                # The name is a computed index, which is only read.
                return True
            return self._member_use(parent)
        if kind == "spread_element":
            # Spreading copies the elements; it cannot fill the original.
            return True
        if kind == "arguments":
            return self._read_by_call(parent.parent)
        if kind == "variable_declarator" and parent.child_by_field_name("value") == node:
            target = parent.child_by_field_name("name")
            if target is not None and target.type == "identifier":
                alias = self.program.text(target)
                return self._settle(("uses", alias), lambda: self._uses(alias))
            # Destructuring copies the selected values.
            return True
        if kind == "assignment_expression" and parent.child_by_field_name("right") == node:
            target = parent.child_by_field_name("left")
            if target is not None and target.type == "identifier":
                alias = self.program.text(target)
                return self._settle(("uses", alias), lambda: self._uses(alias))
            return False
        if kind == "ternary_expression" and parent.child_by_field_name("condition") != node:
            return self._plain_use(parent)
        if kind == "binary_expression":
            operator = parent.child_by_field_name("operator")
            if operator is not None and self.program.text(operator) in {"&&", "||", "??"}:
                return self._plain_use(parent)
            return True
        if kind in {"object", "pair", "array"}:
            return self._literal_argument(parent)
        return kind in {
            "unary_expression",
            "ternary_expression",
            "template_substitution",
            "expression_statement",
            "if_statement",
            "while_statement",
            "do_statement",
            "switch_statement",
            "for_statement",
            "update_expression",
        }

    def _member_use(self, member: Node) -> bool:
        top = member
        while (
            top.parent is not None
            and top.parent.type in {"member_expression", "subscript_expression"}
            and top.parent.child_by_field_name("object") == top
        ):
            top = top.parent
        outer = top.parent
        if outer is None:
            return True
        if outer.type == "call_expression" and outer.child_by_field_name("function") == top:
            if top != member or member.type != "member_expression":
                # A method on a nested member, or a computed method name.
                return False
            method = self.program.text(member.child_by_field_name("property") or member)
            arguments = outer.child_by_field_name("arguments")
            return (
                method in _READ_METHODS | _FILL_METHODS
                and arguments is not None
                and all(self.holds_no_template(arg) for arg in arguments.named_children)
            )
        # Member writes are binding sites of the base name and checked there.
        return True

    def _read_by_call(self, call: Node | None) -> bool:
        """A process call, console, JSON or a derived helper only reads its arguments."""
        callee = None if call is None else call.child_by_field_name("function")
        if callee is None:
            return False
        if callee.type == "identifier":
            name = self.program.text(callee)
            if name in self.process_names:
                return True
            module, original = self.imports.get(name, ("", ""))
            if name in self.bindings:
                return len(self.bindings[name]) == 1 and original in _DERIVED_IMPORTS.get(
                    module, ()
                )
            return name in _DERIVED_GLOBALS
        if callee.type != "member_expression":
            return False
        owner = callee.child_by_field_name("object")
        method = self.program.text(callee.child_by_field_name("property") or callee)
        if owner is None or owner.type != "identifier":
            return method in _READ_METHODS
        base = self.program.text(owner)
        if base not in self.bindings:
            return base == "console" or method in _DERIVED_GLOBAL_MEMBERS.get(base, ())
        module, original = self.imports.get(base, ("", ""))
        if original == "*":
            return method in _DERIVED_IMPORTS.get(module, ())
        return method in _READ_METHODS

    def _literal_argument(self, part: Node) -> bool:
        """A literal built around the value must go straight into a process call."""
        top = part
        while top.parent is not None and top.parent.type in {"object", "pair", "array"}:
            top = top.parent
        arguments = top.parent
        if arguments is None or arguments.type != "arguments" or arguments.parent is None:
            return False
        callee = arguments.parent.child_by_field_name("function")
        return (
            callee is not None
            and callee.type == "identifier"
            and self.program.text(callee) in self.process_names
        )
