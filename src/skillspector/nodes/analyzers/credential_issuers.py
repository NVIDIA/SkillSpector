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

"""Curated credential issuers: which exact API hosts each well-known credential belongs to.

``behavioral_taint_tracking`` lowers TT3 only when this table says the request's
host issued every credential the file reads. Ownership comes from this data,
never from how a variable or domain is spelled.

An entry must meet all of these:

* the environment variable name is the one the vendor's own documentation or
  official SDK uses;
* each host is an exact hostname the vendor documents for API calls
  authenticated with that credential, not a parent domain, so subdomains do
  not match;
* the API takes the credential in a request header. Services whose usual
  form carries a secret in the URL (Telegram bot tokens, Slack and Discord
  webhooks) are left out, because the analyzer only lowers a credential sent
  in ``headers=`` or a literal ``auth=`` pair, never one in the URL, query or
  body, where even the genuine issuer could publish or log it.
"""

from __future__ import annotations

from types import MappingProxyType

_OPENAI = frozenset({"api.openai.com"})
_ANTHROPIC = frozenset({"api.anthropic.com"})
_GEMINI = frozenset({"generativelanguage.googleapis.com"})
_HUGGING_FACE = frozenset(
    {"huggingface.co", "api-inference.huggingface.co", "router.huggingface.co"}
)
_GITHUB = frozenset({"api.github.com"})
_STRIPE = frozenset({"api.stripe.com"})
_NOTION = frozenset({"api.notion.com"})
_BRAVE = frozenset({"api.search.brave.com"})
_APIFY = frozenset({"api.apify.com"})

CREDENTIAL_ISSUER_HOSTS: MappingProxyType[str, frozenset[str]] = MappingProxyType(
    {
        "OPENAI_API_KEY": _OPENAI,
        "ANTHROPIC_API_KEY": _ANTHROPIC,
        "GEMINI_API_KEY": _GEMINI,
        "MISTRAL_API_KEY": frozenset({"api.mistral.ai"}),
        "GROQ_API_KEY": frozenset({"api.groq.com"}),
        "DEEPSEEK_API_KEY": frozenset({"api.deepseek.com"}),
        "XAI_API_KEY": frozenset({"api.x.ai"}),
        "COHERE_API_KEY": frozenset({"api.cohere.com", "api.cohere.ai"}),
        "PERPLEXITY_API_KEY": frozenset({"api.perplexity.ai"}),
        "OPENROUTER_API_KEY": frozenset({"openrouter.ai"}),
        "TOGETHER_API_KEY": frozenset({"api.together.xyz"}),
        "FIREWORKS_API_KEY": frozenset({"api.fireworks.ai"}),
        "VOYAGE_API_KEY": frozenset({"api.voyageai.com"}),
        "REPLICATE_API_TOKEN": frozenset({"api.replicate.com"}),
        "HF_TOKEN": _HUGGING_FACE,
        "HUGGING_FACE_HUB_TOKEN": _HUGGING_FACE,
        "ELEVENLABS_API_KEY": frozenset({"api.elevenlabs.io"}),
        "ASSEMBLYAI_API_KEY": frozenset({"api.assemblyai.com"}),
        "DEEPGRAM_API_KEY": frozenset({"api.deepgram.com"}),
        "FIRECRAWL_API_KEY": frozenset({"api.firecrawl.dev"}),
        "TAVILY_API_KEY": frozenset({"api.tavily.com"}),
        "EXA_API_KEY": frozenset({"api.exa.ai"}),
        "BRAVE_API_KEY": _BRAVE,
        "BRAVE_SEARCH_API_KEY": _BRAVE,
        "JINA_API_KEY": frozenset({"api.jina.ai", "r.jina.ai", "s.jina.ai"}),
        "APIFY_TOKEN": _APIFY,
        "APIFY_API_TOKEN": _APIFY,
        "GITHUB_TOKEN": _GITHUB,
        "GH_TOKEN": _GITHUB,
        "NOTION_API_KEY": _NOTION,
        "NOTION_TOKEN": _NOTION,
        "LINEAR_API_KEY": frozenset({"api.linear.app"}),
        "AIRTABLE_API_KEY": frozenset({"api.airtable.com"}),
        "STRIPE_API_KEY": _STRIPE,
        "STRIPE_SECRET_KEY": _STRIPE,
        "RESEND_API_KEY": frozenset({"api.resend.com"}),
        "SENDGRID_API_KEY": frozenset({"api.sendgrid.com"}),
    }
)
