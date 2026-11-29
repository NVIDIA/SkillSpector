# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""ruby yaml unsafe load."""

import pytest

from skillspector.nodes.analyzers import static_patterns_deserialization as analyzer

_CASES = {
    "positive": [
        ("run.rb", "ruby", "data = YAML.unsafe_load(request.body.read)"),
        ("run.rb", "ruby", "config = Psych.unsafe_load_file(path)"),
        ("run.rb", "ruby", "YAML . unsafe_load ( File.read(path) )"),
        ("run.rb", "ruby", "data = YAML.unsafe_load request.body.read"),
        ("run.rb", "ruby", "data = YAML.unsafe_load File.read(path)"),
        ("run.rb", "ruby", "data = YAML.unsafe_load text"),
        ("run.rb", "ruby", "data = Psych.unsafe_load_file path"),
        ("run.rb", "ruby", "data = YAML::unsafe_load(text)"),
        ("run.rb", "ruby", "data = ::YAML.unsafe_load(text)"),
        ("run.rb", "ruby", "data = YAML.public_send(:unsafe_load, text)"),
        ("run.rb", "ruby", "data = Psych.send :unsafe_load_file, path"),
        ("run.rb", "ruby", "x = 1 # parse\ndata = YAML.unsafe_load(text) # unsafe"),
        ("run.rb", "ruby", "puts 'ok' # it's\ndata = YAML.unsafe_load(text)"),
        ("run.rb", "ruby", 'puts "v: #{YAML.unsafe_load(text)}"'),
        ("run.rb", "ruby", "=begin\nnotes\n=end\ndata = YAML.unsafe_load(text)"),
        ("run.rb", "ruby", "puts 'a'; YAML.unsafe_load(text)"),
        # a `#` inside a regex literal does not start a comment
        ("run.rb", "ruby", "ok = s =~ /a#b/ && YAML.unsafe_load(text)"),
        ("run.rb", "ruby", "x = s.match(/a#b/); YAML.unsafe_load(text)"),
        ("run.rb", "ruby", "if s =~ %r{a#b} then YAML.unsafe_load(text) end"),
        ("run.rb", "ruby", "x = s.sub(%r!a#b!, ''); YAML.unsafe_load(text)"),
        ("run.rb", "ruby", "x = [/a#b/, 1]; YAML.unsafe_load(text)"),
        ("run.rb", "ruby", "case s\nwhen /a#b/ then YAML.unsafe_load(text)\nend"),
        ("run.rb", "ruby", "/x#y/.match(s) and YAML.unsafe_load(text)"),
        ("run.rb", "ruby", "x = %r{a{1}#b}; YAML.unsafe_load(text)"),
        ("run.rb", "ruby", "x = %w[a#b c]; YAML.unsafe_load(text)"),
        ("run.rb", "ruby", "x = %q(a#b); YAML.unsafe_load(text)"),
        ("run.rb", "ruby", "x = %i[a b]\ndata = YAML.unsafe_load(text)"),
        ("run.rb", "ruby", "x = %r{\n  a # c\n}x\ndata = YAML.unsafe_load(text)"),
        # division and modulo are not literals
        ("run.rb", "ruby", "x = a / b; YAML.unsafe_load(text) # c / d"),
        ("run.rb", "ruby", "x = (a) / 2 # one\nYAML.unsafe_load(text)"),
        ("run.rb", "ruby", "x = n % 3; y = YAML.unsafe_load(text) # 100 % done"),
        ("run.rb", "ruby", "x = a / b # c\ny = YAML.unsafe_load(text) / 2"),
        ("run.rb", "ruby", "x = 10 / 2 # q'\nYAML.unsafe_load(text)"),
        # the method name as a string
        ("run.rb", "ruby", 'data = YAML.send("unsafe_load", text)'),
        ("run.rb", "ruby", "data = YAML.public_send('unsafe_load', text)"),
        ("run.rb", "ruby", 'data = Psych.__send__("unsafe_load_file", path)'),
        ("run.rb", "ruby", 'data = YAML.send "unsafe_load", text'),
        ("run.rb", "ruby", "data = YAML::send(:unsafe_load, text)"),
    ],
    "negative": [
        ("run.rb", "ruby", "data = YAML.safe_load(text)"),
        ("run.rb", "ruby", "data = YAML.dump(value)"),
        ("run.rb", "ruby", "# prefer YAML.safe_load over dangerous loading"),
        ("run.py", "python", "data = unsafe_loader(text)"),
        ("run.rb", "ruby", "ok = defined?(YAML.unsafe_load)"),
        ("run.rb", "ruby", "ok = defined? YAML.unsafe_load"),
        ("run.rb", "ruby", "ok = defined?(::Psych.unsafe_load_file)"),
        ("run.rb", "ruby", "ok = YAML.respond_to?(:unsafe_load)"),
        ("run.rb", "ruby", "m = YAML.method(:unsafe_load)"),
        ("run.rb", "ruby", "# Avoid YAML.unsafe_load(input)"),
        ("run.rb", "ruby", "data = 1 # Avoid YAML.unsafe_load(input)"),
        ("run.rb", "ruby", "# Psych.unsafe_load_file path"),
        ("run.rb", "ruby", "=begin\nAvoid YAML.unsafe_load(input)\n=end"),
        ("run.rb", "ruby", "puts 'Avoid YAML.unsafe_load(input)'"),
        ("run.rb", "ruby", 'puts "Avoid YAML.unsafe_load(input)"'),
        ("run.rb", "ruby", "x = 1\n__END__\nYAML.unsafe_load(input)"),
        ("run.rb", "ruby", "YAML.unsafe_load"),
        ("run.rb", "ruby", "x = cond ? YAML.unsafe_load : nil"),
        ("run.rb", "ruby", "alias_method :old, :unsafe_load"),
        ("run.rb", "ruby", "YAML.unsafe_load_stream_helper"),
        ("run.rb", "ruby", "x = s =~ /Avoid YAML.unsafe_load(input)/"),
        ("run.rb", "ruby", "x = s =~ %r{YAML.unsafe_load(input)}"),
        ("run.rb", "ruby", "x = %w[YAML.unsafe_load(input)]"),
        ("run.rb", "ruby", "x = %q(YAML.unsafe_load(input))"),
        ("run.rb", "ruby", "x = %Q(YAML.unsafe_load(input))"),
        ("run.rb", "ruby", "x = %(YAML.unsafe_load(input))"),
        ("run.rb", "ruby", "x = %r{a\n  YAML.unsafe_load(input)\n}x"),
        ("run.rb", "ruby", "case s\nwhen /YAML.unsafe_load(x)/ then 1\nend"),
        ("run.rb", "ruby", 'x = YAML.send("safe_load", text)'),
        ("run.rb", "ruby", 'x = YAML.send("unsafe_loader", text)'),
        ("run.rb", "ruby", 'x = YAML.send("my_unsafe_load", text)'),
        ("run.rb", "ruby", "puts \"YAML.send('unsafe_load', text)\""),
        ("run.rb", "ruby", "# YAML.send('unsafe_load', text)"),
        ("run.rb", "ruby", 'x = Other.send("unsafe_load", text)'),
        ("run.rb", "ruby", "x = \"#{YAML.send('safe_load', t)} unsafe_load\""),
    ],
}


def _count(content: str, file_name: str, file_type: str) -> int:
    findings = analyzer.analyze(content + "\n", file_name, file_type)
    return sum(1 for finding in findings if finding.rule_id in ("DS3",))


@pytest.mark.parametrize(("file_name", "file_type", "line"), _CASES["positive"])
def test_ruby_yaml_unsafe_load_is_reported_once(file_name: str, file_type: str, line: str) -> None:
    assert _count(line, file_name, file_type) == 1, line


@pytest.mark.parametrize(("file_name", "file_type", "line"), _CASES["negative"])
def test_ruby_yaml_unsafe_load_lookalike_is_not_reported(
    file_name: str, file_type: str, line: str
) -> None:
    assert _count(line, file_name, file_type) == 0, line


def test_ruby_unsafe_load_pathological_input_is_fast() -> None:
    import time

    for text in (
        "'" * 100000,
        "YAML.unsafe_load" + " " * 100000,
        '"#{' * 20000,
        "=begin\n" * 20000,
        "%w(" * 20000,
        "%r{" * 20000,
        "/a" * 50000,
        "x /y " * 20000,
        "x = a / b " * 10000,
        "%w[" + "a" * 100000,
        "%q(\n" * 20000,
        "when /" * 20000,
    ):
        start = time.perf_counter()
        _count(text, "run.rb", "ruby")
        assert time.perf_counter() - start < 5
