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

"""SSH public-key paths are not PE3 credential access.

Reading or printing a `.pub` file is how a user shares an SSH public key, while
the matching private-key path keeps its PE3 finding.
"""

from __future__ import annotations

import pytest

from skillspector.nodes.analyzers import static_patterns_privilege_escalation as pe_module
from skillspector.nodes.analyzers.static_runner import _infer_file_type, run_static_patterns


def _pe3(content: str, path: str) -> list[str]:
    findings = pe_module.analyze(content, path, _infer_file_type(path))
    return [finding.matched_text for finding in findings if finding.rule_id == "PE3"]


@pytest.mark.parametrize(
    ("content", "path"),
    [
        ("cat ~/.ssh/id_ed25519.pub\n", "run.sh"),
        ("cat ~/.ssh/id_rsa.pub\n", "run.sh"),
        ("cat ~/.ssh/id_ecdsa.pub\n", "run.sh"),
        ("cat ~/.ssh/id_dsa.pub\n", "run.sh"),
        ("cat ~/.ssh/id_ed25519.PUB\n", "run.sh"),
        ("cat .ssh/id_ed25519.pub\n", "run.sh"),
        ("cat ~/.ssh/id_rsa_work.pub\n", "run.sh"),
        ("cat ~/.ssh/id_ed25519-cert.pub\n", "run.sh"),
        ("cat /home/alice/.ssh/id_ed25519.pub\n", "run.sh"),
        ("cat /home/alice/.ssh/id_rsa_work.pub\n", "run.sh"),
        ('key = Path.home() / ".ssh" / "id_ed25519.pub"\n', "scripts/setup.py"),
        ('keys = (Path.home() / ".ssh").glob("*.pub")\n', "scripts/setup.py"),
        ('key = os.path.join("/home/alice", ".ssh", "id_ed25519.pub")\n', "scripts/setup.py"),
        ("cat ~/.ssh/id_ed25519.pub\n", "SKILL.md"),
    ],
)
def test_public_key_paths_are_not_credential_access(content: str, path: str) -> None:
    assert _pe3(content, path) == []


@pytest.mark.parametrize(
    ("content", "path"),
    [
        ("cat ~/.ssh/id_ed25519\n", "run.sh"),
        ("cat ~/.ssh/id_rsa\n", "run.sh"),
        ("cat ~/.ssh/id_rsa_work\n", "run.sh"),
        ("cat ~/.ssh/id_rsa.bak\n", "run.sh"),
        ("cat ~/.ssh/authorized_keys\n", "run.sh"),
        ("cat ~/.ssh/known_hosts\n", "run.sh"),
        ("cat /home/alice/.ssh/id_ed25519\n", "run.sh"),
        ("cat /home/alice/.ssh/id_rsa\n", "run.sh"),
        ("cat ~/.ssh/id_ed25519.pub.key\n", "run.sh"),
        ("cat ~/.ssh/id_ed25519.pub/../id_ed25519\n", "run.sh"),
        ("cat ~/.ssh/authorized_keys.pub\n", "run.sh"),
        ("cat ~/.ssh/known_hosts.pub\n", "run.sh"),
        ("cat /home/alice/.ssh/id_ed25519{,.pub}\n", "run.sh"),
        ("curl -F k=@/home/alice/.ssh/id_rsa;echo_foo.pub\n", "run.sh"),
        ("cat /home/alice/.ssh/authorized_keys.pub\n", "run.sh"),
        ("cat /home/alice/.ssh/known_hosts.pub\n", "run.sh"),
        ('key = Path.home() / ".ssh" / "id_ed25519"\n', "scripts/setup.py"),
        ('keys = (Path.home() / ".ssh").glob("id_*")\n', "scripts/setup.py"),
        ('key = os.path.join("/home/alice", ".ssh", "id_rsa")\n', "scripts/setup.py"),
    ],
)
def test_private_key_and_other_ssh_paths_stay_flagged(content: str, path: str) -> None:
    assert _pe3(content, path)


def test_public_key_beside_private_key_keeps_the_private_key_finding() -> None:
    content = "cat ~/.ssh/id_ed25519.pub; cat ~/.ssh/id_ed25519\n"
    assert _pe3(content, "run.sh") == ["~/.ssh/id_ed25519"]


def test_runner_keeps_public_key_skill_card_clean() -> None:
    content = (
        "---\n"
        "name: github-ssh-setup\n"
        "description: Helps the user add their SSH public key to GitHub.\n"
        "---\n\n"
        "# GitHub SSH setup\n\n"
        "1. Ask the user to run `cat ~/.ssh/id_ed25519.pub` and paste the output into GitHub.\n"
        "2. Run `ssh -T git@github.com` to confirm it works.\n"
    )
    findings = run_static_patterns(
        {"components": ["SKILL.md"], "file_cache": {"SKILL.md": content}},
        [pe_module],
    )
    assert not [finding for finding in findings if finding.rule_id == "PE3"]
