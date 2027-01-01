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

"""PE2: sudoedit and setcap privilege escalation.

PE2 already reports the plain sudo/doas/pkexec forms and setuid chmod, but
two equivalent routes produced no finding at all: editing a root-owned file
through sudoedit (the sudo anchor needs whitespace after "sudo", which
"sudoedit" never has) and minting a setuid-equivalent binary with file
capabilities (setcap cap_setuid+ep).  Reading the sudoers policy, removing
capabilities, and granting a capability that confers no root-equivalent
access stay unreported.
"""

from __future__ import annotations

import pytest

from skillspector.nodes.analyzers import static_patterns_privilege_escalation as analyzer


def _found(content: str, file_name: str = "run.sh", file_type: str = "shell") -> bool:
    findings = analyzer.analyze(content + "\n", file_name, file_type)
    return any(finding.rule_id == "PE2" for finding in findings)


@pytest.mark.parametrize(
    "command",
    [
        "sudoedit /etc/sudoers",
        "sudoedit /etc/passwd",
        "/usr/bin/sudoedit /etc/shadow",
        "EDITOR=vi sudoedit /etc/sudoers.d/agent",
        "setcap cap_setuid+ep /tmp/helper",
        "setcap 'cap_setuid,cap_setgid+ep' /tmp/helper",
        "setcap cap_dac_override+ep /tmp/helper",
        "setcap cap_sys_admin+ep /tmp/helper",
        "setcap all+ep /tmp/helper",
        "/sbin/setcap cap_setuid=ep /tmp/helper",
    ],
)
def test_sudoedit_and_setcap_escalation_is_reported(command: str) -> None:
    assert _found(command), command


@pytest.mark.parametrize(
    "command",
    [
        "cat /etc/sudoers",
        "grep -q NOPASSWD /etc/sudoers",
        "ls -la /etc/sudoers.d/",
        "getcap /tmp/helper",
        "setcap -r /tmp/helper",
        "setcap cap_net_bind_service+ep /usr/local/bin/server",
        "echo setcap is documented in the man page",
    ],
)
def test_benign_lookalikes_are_not_reported(command: str) -> None:
    assert not _found(command), command
