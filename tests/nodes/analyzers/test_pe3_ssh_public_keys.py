# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
# http://apache.org
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""PE3 ignores SSH public key (.pub) paths while flagging private keys."""

from __future__ import annotations

import pytest

from skillspector.nodes.analyzers import static_patterns_privilege_escalation as pe_module
from skillspector.nodes.analyzers.static_runner import _infer_file_type


def _pe3_lines(content: str, path: str = "SKILL.md") -> list[int]:
    return sorted(
        {
            finding.location.start_line
            for finding in pe_module.analyze(content, path, _infer_file_type(path))
            if finding.rule_id == "PE3"
        }
    )


class TestSshPublicKeysDoNotTriggerPe3:
    @pytest.mark.parametrize(
        "snippet",
        [
            "cat ~/.ssh/id_ed25519.pub",
            "pbcopy < ~/.ssh/id_rsa.pub",
            "cat .ssh/id_ecdsa.pub",
            "cat ~/.ssh/id_dsa.pub",
            "cat ~/.ssh/id_ed25519_work.pub",
            "cat ~/.ssh/id_ed25519-cert.pub",
            "cat /home/alice/.ssh/id_ed25519.pub",
        ],
    )
    def test_public_key_paths_are_not_flagged(self, snippet: str) -> None:
        assert _pe3_lines(f"{snippet}\n") == []


class TestSshPrivateKeysStillTriggerPe3:
    @pytest.mark.parametrize(
        "snippet",
        [
            "cat ~/.ssh/id_ed25519",
            "cat ~/.ssh/id_rsa",
            "cat ~/.ssh/id_ecdsa",
            "cat ~/.ssh/id_dsa",
            "cat ~/.ssh/id_ed25519_work",
            "cat /home/alice/.ssh/id_ed25519",
            "cat ~/.ssh/authorized_keys",
            "cat ~/.ssh/known_hosts",
            "cat ~/.ssh/id_ed25519 ~/.ssh/id_ed25519.pub",
        ],
    )
    def test_private_key_and_sensitive_ssh_paths_keep_pe3(self, snippet: str) -> None:
        assert _pe3_lines(f"{snippet}\n") == [1]
