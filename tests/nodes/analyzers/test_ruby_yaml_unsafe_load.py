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
    ):
        start = time.perf_counter()
        _count(text, "run.rb", "ruby")
        assert time.perf_counter() - start < 5
