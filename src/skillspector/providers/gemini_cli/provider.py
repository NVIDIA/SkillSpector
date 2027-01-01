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

"""Gemini CLI provider — registered but disabled for untrusted skill analysis.

Plan mode is an approval setting, not a removal of the model's tools. Inference
remains disabled until SkillSpector can verify a complete no-tools policy for
the Gemini CLI; the shared registry reports this provider unavailable and
rejects direct completion calls before spawning. Use the ``gemini`` API
provider for Gemini models.
"""

from __future__ import annotations

from skillspector.providers._agent_cli_base import AgentCLIProviderBase

BINARY_NAME = "gemini"


class GeminiCLIProvider(AgentCLIProviderBase):
    """Registered provider that fails closed until tool denial is verified."""

    BINARY_NAME = "gemini"
