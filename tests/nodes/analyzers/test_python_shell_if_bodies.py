# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Truthy ``shell=`` bindings are tracked into ``if`` bodies and past inert ``if`` blocks."""

from __future__ import annotations

import pytest

from skillspector.nodes.analyzers import static_python_shell_truthiness as truthiness

_HEAD = "import subprocess\nuse_shell = not False\n"


@pytest.mark.parametrize(
    "source",
    [
        _HEAD + "subprocess.run('echo hello', shell=use_shell)\n",
        _HEAD + "if __name__ == '__main__':\n    subprocess.run('echo hello', shell=use_shell)\n",
        _HEAD + "if True:\n    pass\nsubprocess.run('echo hello', shell=use_shell)\n",
        _HEAD
        + "if __name__ == '__main__':\n    pass\nelse:\n    subprocess.run('echo hello', shell=use_shell)\n",
    ],
)
def test_truthy_shell_is_flagged(source: str) -> None:
    assert len(truthiness.analyze(source, "run.py", "python")) == 1


@pytest.mark.parametrize(
    "source",
    [
        _HEAD + "if True:\n    use_shell = False\n    subprocess.run('x', shell=use_shell)\n",
        _HEAD + "if True:\n    use_shell = False\nsubprocess.run('x', shell=use_shell)\n",
        _HEAD
        + "__name__ = Proxy()\nif __name__ == 'x':\n    subprocess.run('x', shell=use_shell)\n",
        _HEAD + "if condition:\n    subprocess.run('x', shell=use_shell)\n",
    ],
)
def test_unsafe_state_is_not_flagged(source: str) -> None:
    assert truthiness.analyze(source, "run.py", "python") == []
