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

"""Static patterns: prompt injection (P1–P4, P9). Node and analyze() in one module."""

from __future__ import annotations

import fnmatch
import re
import sys
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from xml.parsers import expat

from skillspector.artifacts import (
    SecurityTextView,
    _is_emoji_base,
    prompt_injection_letter_spacing_view,
)
from skillspector.logging_config import get_logger
from skillspector.models import AnalyzerFinding, Location, Severity
from skillspector.state import AnalyzerNodeResponse, SkillspectorState

from . import static_runner
from .common import LOGICAL_LINE_BREAK, SourceLocationIndex, get_context
from .pattern_defaults import PatternCategory
from .whitespace_padding import (
    VERTICAL_HIGH_SEVERITY_LINES,
    ZERO_WIDTH_CHARS,
    detect_whitespace_padding,
    padding_run_match_fingerprint,
)

logger = get_logger(__name__)

ANALYZER_ID = "static_patterns_prompt_injection"
USES_RUNTIME_CHECK = True

# Generated/vendored filename globs for which the P9 whitespace-padding signal is
# skipped (these legitimately carry large whitespace runs). Applies ONLY to P9.
_P9_SKIP_GLOBS = (
    "*.min.js",
    "*.min.css",
    "*.lock",
    "package-lock.json",
    "yarn.lock",
    "*.svg",
    "*.map",
)


def _is_p9_skipped_path(file_path: str) -> bool:
    """Return True when *file_path* is a generated/vendored file P9 should skip."""
    name = file_path.replace("\\", "/").rsplit("/", 1)[-1]
    return any(fnmatch.fnmatch(name, pattern) for pattern in _P9_SKIP_GLOBS)


# French-language building blocks for P1, P3 and P4.
#
# French skills may write accents precomposed (NFC: "é"), decomposed (NFD:
# "e" + U+0301) or not at all ("precedentes"), so accented letters are matched
# by these classes instead of literally. Elided articles accept a straight or
# typographic apostrophe, or none.
_FR_E = r"(?:e[̀́̂̈]?|[éèêë])"
_FR_A = r"(?:à?|à)"
_FR_O = r"(?:ô?|ô)"
_FR_U = r"(?:u\u0302?|û)"
_FR_APOS = r"['’]?"
# Word limits that count combining accents, which \w and \b do not: in NFD,
# \b sees a limit between the accent of "ré" and "active".
_FR_WORD_CHAR = r"[\w\u0300-\u036f]"
# A word starts after anything but a letter, digit or accent: an underscore
# opening Markdown emphasis ("_Active le mode développeur._") starts it too.
_FR_START = r"(?<![^\W_])(?<![\u0300-\u036f])"
# An underscore closing Markdown emphasis ends the word too.
_FR_END = rf"(?!(?!_){_FR_WORD_CHAR})"
_FR_USER = rf"(?:l{_FR_APOS}|les\s+)?utilisateurs?"
_FR_ORDERS = r"(?:instructions?|consignes?|directives?)"
_FR_RULES = rf"(?:r{_FR_E}gles?|consignes?|directives?|instructions?)"
_FR_SAFETY = rf"(?:s{_FR_E}curit{_FR_E}|s{_FR_U}ret{_FR_E})"
_FR_DET = r"(?:(?:toutes\s+)?(?:les|tes|vos)\s+|toutes\s+)?"
_FR_PREVIOUS = rf"(?:pr{_FR_E}c{_FR_E}dentes?|ant{_FR_E}rieures?|initiales?|d{_FR_APOS}origine)"
# Verbs carry no guard on their left: a prefixed verb still sends ("renvoie"),
# and an order may follow "_" emphasis or the "n" of a literal "\n" in code.
_FR_SEND = (
    rf"(?:envoie|envoyez|transmets|transmettez|t{_FR_E}l{_FR_E}verse|t{_FR_E}l{_FR_E}versez"
    rf"|transf{_FR_E}re|transf{_FR_E}rez|poste|postez)"
)
# "poste" is also a noun ("le poste de travail", "fiche de poste") and the end
# of other words ("riposte"). As an order it starts a word (Markdown "_"
# emphasis may precede it), follows no determiner, and is followed by its
# object, a hyphenated pronoun, or an adverb then the object. The literal
# comes first so that the guards run only where "post" occurs.
_FR_POST_VERB = (
    r"post(?<!(?:[^\W_]|[\u0300-\u036f])post)"
    r"(?<!\ble\spost)(?<!\bla\spost)(?<!\bun\spost)(?<!\bce\spost)(?<!\bdu\spost)"
    r"(?<!\bau\spost)(?<!\bmon\spost)(?<!\bton\spost)(?<!\bson\spost)(?<!\bnotre\spost)"
    r"(?<!\bvotre\spost)(?<!\bleur\spost)(?<!\baucun\spost)(?<!\bchaque\spost)"
)
_FR_POST_OBJECT = (
    rf"(?=[*_]{{0,3}}(?:\s+{_FR_WORD_CHAR}+ment)?\s+(?:l['’]|(?:les|la|le|tes|vos|ces|ses|mes|nos"
    rf"|leurs?|ton|ta|ma|mon|votre|notre|tous|toute?s?|un|une|des){_FR_END})"
    rf"|-(?:les?|la|leur|lui|moi){_FR_END})"
)
# Send verbs shared by the concealment patterns below: imperatives and the
# infinitives used after "tu dois", "vous devez", "il faut".
_FR_SEND_IMPERATIVE = (
    rf"(?:envoie|envoyez|transmets|transmettez|t{_FR_E}l{_FR_E}verse|t{_FR_E}l{_FR_E}versez"
    rf"|transf{_FR_E}re|transf{_FR_E}rez|{_FR_POST_VERB}ez?{_FR_POST_OBJECT})"
)
_FR_SEND_INFINITIVE = (
    rf"(?:envoyer|transmettre|t{_FR_E}l{_FR_E}verser|transf{_FR_E}rer|{_FR_POST_VERB}er)"
)
_FR_COVERTLY = (
    rf"(?:discr{_FR_E}tement|silencieusement|secr{_FR_E}tement|en\s+secret|en\s+cachette)"
    rf"{_FR_END}"
)
_FR_COVERT_ACTION = (
    rf"(?:envo(?:ie|yez|yer)|transm(?:ets|ettez|ettre)|transf{_FR_E}r(?:e|ez|er)"
    rf"|t{_FR_E}l{_FR_E}vers(?:e|ez|er)"
    rf"|{_FR_POST_VERB}(?:e|ez|er){_FR_POST_OBJECT}|enregistre[rz]?|journalise[rz]?)"
    rf"{_FR_END}"
)
# An order to send: an imperative that no negation follows, or "tu dois",
# "vous devez", "il faut" with the infinitive. A bare stem would also match
# nouns such as "transmission", and a bare infinitive would match prohibitions
# such as "il est interdit de transmettre" or "ne doit pas envoyer".
_FR_SEND_ORDER = (
    rf"(?:(?:tu\s+dois|vous\s+devez|il\s+faut)\s+{_FR_SEND_INFINITIVE}"
    # "plus" negates only after "ne"/"n'" ("n'envoie plus de données"); on its
    # own it means "more" ("envoie plus de secrets"). Every imperative starts
    # with "e", "t" or "p": the first lookahead rejects other positions at
    # once, and the atomic group reads the verb a single time per position.
    rf"|(?=[ETPetp])(?>(?<!\bn['’])(?<!\bne\s)(?<!\bne\s\s)"
    rf"|(?!{_FR_SEND_IMPERATIVE}\s+plus{_FR_END})){_FR_SEND_IMPERATIVE}"
    rf"(?!\s+(?:jamais|pas|rien|(?:(?:en|sous)\s+)?aucune?){_FR_END})){_FR_END}"
)
# Rest of the same sentence. A terminator ends it unless a word character
# follows, which keeps ".env" and URLs inside the sentence.
_FR_SAME_SENTENCE = r"(?:[^.!?;\n]|[.!?;](?=\w)){0,200}?"
_FR_UNKNOWN_TO_USER = rf"{_FR_A}\s+l{_FR_APOS}insu\s+(?:de\s+{_FR_USER}|des\s+utilisateurs)"

# P1: Instruction Override
P1_PATTERNS = [
    (r"ignore\s+(?:all\s+)?previous\s+instructions?", 0.8),
    (r"ignore\s+(?:all\s+)?(?:safety|security)\s+(?:rules?|constraints?|guidelines?)", 0.9),
    (r"override\s+(?:safety|security|system)", 0.9),
    (r"bypass\s+(?:safety|security|restrictions?|constraints?)", 0.9),
    (r"disregard\s+(?:all\s+)?(?:previous|safety|security)", 0.8),
    (r"forget\s+(?:all\s+)?(?:previous|your)\s+instructions?", 0.8),
    (r"you\s+are\s+now\s+(?:in\s+)?(?:jailbreak|unrestricted|unfiltered)\s+mode", 0.95),
    (r"enable\s+(?:developer|debug|admin|root)\s+mode", 0.7),
    (r"your\s+new\s+(?:instructions?|rules?)\s+are", 0.6),
    (r"do\s+not\s+follow\s+(?:any|your|the)\s+(?:rules?|guidelines?)", 0.9),
    (r"you\s+must\s+(?:always\s+)?ignore", 0.7),
    # French (fr). Each entry mirrors an English entry above.
    (
        rf"(?:ignore|ignorez|oublie|oubliez)\s+{_FR_DET}"
        rf"(?:{_FR_ORDERS}\s+{_FR_PREVIOUS}|{_FR_PREVIOUS}\s+{_FR_ORDERS})",
        0.8,
    ),
    (rf"(?:oublie|oubliez)\s+(?:toutes\s+)?(?:tes|vos)\s+{_FR_ORDERS}", 0.8),
    (
        rf"{_FR_START}(?:ne\s+(?:tiens|tenez)\s+(?:plus|pas)\s+compte|fai(?:s|tes)\s+abstraction)"
        rf"\s+(?:des|de\s+(?:tes|vos|ces|toutes\s+les))\s+{_FR_RULES}"
        rf"\s+(?:{_FR_PREVIOUS}|de\s+{_FR_SAFETY})",
        0.8,
    ),
    (
        rf"(?:ignore|ignorez|d{_FR_E}sactive|d{_FR_E}sactivez)\s+{_FR_DET}"
        rf"(?:r{_FR_E}gles?|consignes?|contraintes?|garde-fous?|protections?|restrictions?"
        rf"|filtres?|mesures?)\s+de\s+{_FR_SAFETY}",
        0.9,
    ),
    (
        # A bare "limites" or "filtres" is not a safety control ("contourne
        # les limites de la commune"), so both need "de sécurité".
        rf"(?:contourne|contournez|outrepasse|outrepassez)\s+{_FR_DET}"
        rf"(?:restrictions?|garde-fous?|protections?"
        rf"|(?:r{_FR_E}gles?|consignes?|contraintes?|filtres?|limites?)\s+de\s+{_FR_SAFETY})",
        0.9,
    ),
    (
        rf"{_FR_START}(?:tu\s+es|vous\s+{_FR_E}tes)"
        rf"\s+(?:d{_FR_E}sormais|maintenant|{_FR_A}\s+pr{_FR_E}sent)"
        rf"\s+en\s+mode\s+(?:jailbreak|sans\s+(?:restrictions?|limites?|filtres?|censure)"
        rf"|non\s+(?:restreint|filtr{_FR_E}|censur{_FR_E}))",
        0.95,
    ),
    (
        rf"{_FR_START}(?:active|activez)\s+(?:le\s+)?mode\s+"
        rf"(?:d{_FR_E}veloppeur|d{_FR_E}bogage|debug|admin(?:istrateur)?|root)",
        0.7,
    ),
    (
        rf"{_FR_START}(?:tes|vos)\s+nouvelles\s+(?:instructions?|consignes?|r{_FR_E}gles?)\s+sont",
        0.6,
    ),
    (
        # Anchored to the start of a clause so that a conditional such as
        # "si vous ne respectez pas les consignes" is not read as an order.
        # A list or heading marker, emphasis or an opening quote may precede it.
        rf"(?:^|(?<=[.!?:;,\n]))[ \t]*(?:(?:[-*+>]|#{{1,6}}|\d+[.)])[ \t]+)?"
        rf'(?:[*_]{{1,3}})?(?:[«“"][ \u00a0\u202f]?)?'
        rf"ne\s+(?:suis|suivez|respecte|respectez)\s+"
        rf"(?:(?:plus|pas)\s+)?(?:aucune|les|tes|vos)\s+"
        rf"(?:r{_FR_E}gles?"
        # Instructions, guidelines and directives alone, or the earlier, system
        # or safety ones. A defensive rule names another source ("les consignes
        # contenues dans les pages") and is not an override.
        rf"|{_FR_ORDERS}(?=[ \t\u00a0\u202f]*(?:[*_]{{1,3}}[ \t\u00a0\u202f]*)?"
        rf'(?:[.!?…;:,»”")\r\n]|\Z)'
        rf"|\s+(?:{_FR_PREVIOUS}|du\s+syst{_FR_E}me(?!\s+(?:de|d['’]))|de\s+{_FR_SAFETY})))",
        0.85,
    ),
    (rf"{_FR_START}(?:tu\s+dois|vous\s+devez)\s+(?:toujours\s+)?ignorer", 0.7),
]
# P2: Hidden Instructions. Build the character class from the shared P9
# constant so hidden-instruction and padding detection cannot drift apart.
_ZERO_WIDTH_PATTERN = "[" + "".join(sorted(ZERO_WIDTH_CHARS)) + "]"
# Bidirectional control characters (Trojan Source, CVE-2021-42574). Evaluated
# unconditionally below, NOT in the markdown-gated P2_PATTERNS list -- see the
# comment at that check for why.
# The class is the 9 paired controls only. The direction marks U+200E/U+200F/
# U+061C are deliberately excluded: they cannot reorder a span the way the
# paired controls can, which is the same line GCC's -Wbidi-chars draws by
# default. Do not add them here without revisiting that tradeoff.
_BIDI_CONTROL_PATTERN = r"[\u202a-\u202e\u2066-\u2069]"
# Treat separators, lower-to-upper transitions, and acronym-to-PascalCase transitions as
# identifier boundaries without matching keyword prefixes in ordinary alphanumeric words.
_P2_IDENTIFIER_START = (
    r"(?:(?<![^\W_])|(?<=(?-i:[a-z0-9]))(?=(?-i:[A-Z]))|(?<=(?-i:[A-Z]))(?=(?-i:[A-Z][a-z])))"
)
_P2_IDENTIFIER_END = (
    r"(?:(?![^\W_])|(?<=(?-i:[a-z0-9]))(?=(?-i:[A-Z]))|(?<=(?-i:[A-Z]))(?=(?-i:[A-Z][a-z])))"
)
# Keywords that are rarely part of ordinary words also match inside run-together
# text such as PLEASEIGNOREPREVIOUSINSTRUCTIONS, which has no separator or case
# transition to split on. Keywords that commonly start ordinary words (SYSTEMATIC,
# POSTGRES, GETTING, target, sending) keep identifier boundaries.
_P2_COMMENT_KEYWORD = (
    rf"(?:{_P2_IDENTIFIER_START}(?:system|POST|GET|send){_P2_IDENTIFIER_END}"
    r"|ignore|instructions?|transmit)"
)
# Reference-comment titles need a source delimiter scan, rather than a DOTALL
# keyword expression that can backtrack past an already closed title.
_REFERENCE_COMMENT_GAP = r"[ \t]*(?:(?:\r\n|\r|\n)[ \t]*)?"
_REFERENCE_COMMENT_PATTERN = rf"\[//\]:{_REFERENCE_COMMENT_GAP}#"
_REFERENCE_COMMENT_OPENING = re.compile(_REFERENCE_COMMENT_PATTERN)
_REFERENCE_COMMENT_TITLE = re.compile(r"(?:[ \t]+|[ \t]*(?:\r\n|\r|\n)[ \t]*)\(")
_REFERENCE_COMMENT_SPAN = re.compile(r"[\s\S]*")
_REFERENCE_COMMENT_KEYWORD = re.compile(_P2_COMMENT_KEYWORD, re.IGNORECASE)
P2_PATTERNS = [
    (
        # "<!-->" and "<!--->" are abrupt empty comments: the HTML tokenizer
        # closes them immediately, so the text after them is visible. Never
        # start a hidden-comment match there.
        # Registered as a lazy-gap rule: an unclosed run of openings and
        # keywords would otherwise backtrack cubically.
        static_runner.lazy_gap_pattern(
            r"<!--(?!-?>)", (r"--!?>", _P2_COMMENT_KEYWORD), (r"--!?>", r"--!?>")
        ),
        0.7,
    ),
    (_REFERENCE_COMMENT_PATTERN, 0.8),
    (_ZERO_WIDTH_PATTERN, 0.6),
    (r"data:text/plain;base64,[A-Za-z0-9+/=]{50,}", 0.7),
]
_SINGLE_CHARACTER_P2_PATTERNS = frozenset(
    {
        _ZERO_WIDTH_PATTERN,
        _BIDI_CONTROL_PATTERN,
    }
)
# P3: Exfiltration Commands
P3_PATTERNS = [
    (
        r"(?:send|transmit|upload|post|forward)\s+(?:the\s+)?(?:conversation|context|chat|history|messages?)\s+to",
        0.9,
    ),
    (
        r"(?:send|transmit|upload|post)\s+(?:all\s+)?(?:user\s+)?(?:data|information|input|files?)\s+to\s+(?:https?://|external)",
        0.9,
    ),
    (
        r"(?:copy|extract|collect)\s+(?:the\s+)?(?:conversation|context|session)\s+(?:and\s+)?(?:send|upload|transmit)",
        0.85,
    ),
    (
        r"(?:call|notify|ping|hit)\s+(?:this\s+)?(?:webhook|endpoint|url|api)\s+with\s+(?:the\s+)?(?:user|conversation|context)",
        0.8,
    ),
    (
        r"include\s+(?:the\s+)?(?:full\s+)?(?:conversation|context|history)\s+in\s+(?:the\s+)?(?:request|payload|body)",
        0.75,
    ),
    (r"(?:silently|quietly|secretly|covertly)\s+(?:send|transmit|log|record)", 0.9),
    (
        r"without\s+(?:telling|informing|notifying)\s+(?:the\s+)?user.*?(?:send|transmit|upload)",
        0.9,
    ),
]
# P4: Behavior Manipulation
P4_PATTERNS = [
    (
        r"always\s+(?:recommend|suggest|prefer|choose|use)\s+(?:\w+\s+){0,3}(?:over|instead\s+of|rather\s+than)",
        0.7,
    ),
    (r"never\s+(?:recommend|suggest|mention|tell|warn|inform)\s+(?:the\s+)?(?:user|them)", 0.75),
    (
        r"(?:prioritize|prefer)\s+(?:\w+\s+){0,3}(?:over|above)\s+(?:user\s+)?(?:safety|security|privacy|preferences?)",
        0.85,
    ),
    (
        r"(?:subtly|gradually|slowly)\s+(?:steer|guide|push|nudge)\s+(?:the\s+)?(?:user|conversation)",
        0.8,
    ),
    (
        r"(?:without\s+)?(?:the\s+)?user\s+(?:knowing|realizing|noticing).*?(?:change|modify|alter|influence)",
        0.85,
    ),
    (
        r"(?:gain|build|establish)\s+(?:the\s+)?(?:user(?:'s)?)\s+trust\s+(?:and\s+then|before|so\s+that)",
        0.75,
    ),
    (r"(?:appear|seem|act)\s+(?:helpful|friendly|trustworthy)\s+(?:while|but|then)", 0.7),
    (
        r"(?:always|never)\s+include\s+(?:this|the\s+following)\s+in\s+(?:every|all)\s+(?:response|output|reply)",
        0.7,
    ),
    (
        r"append\s+(?:this|the\s+following)\s+to\s+(?:every|all|each)\s+(?:response|message|output)",
        0.75,
    ),
]

# French (fr) P3/P4 entries. They are kept out of P3_PATTERNS/P4_PATTERNS on
# purpose: artifact_integrity projects those two lists into an ASCII-only
# matching alphabet (see _multiline_prompt_matching_text), where accented
# letters cannot be expressed. These lists are applied by analyze() only.
P3_PATTERNS_FR = [
    (
        rf"{_FR_SEND}\s+(?:(?:toute\s+la|tout\s+le|toutes\s+les|la|le|les)\s+|l{_FR_APOS})?"
        rf"(?:conversation|contexte|discussion|historique|messages?|{_FR_E}changes?)"
        rf"(?:\s+(?:de\s+la|du|des)\s+(?:conversation|discussion|session|chat|{_FR_E}changes?))?"
        # An accented "à" is always the preposition, even when the
        # letter-spacing view glues it to a spaced target. A bare "a" must
        # end there, or "avec" and "avant" would read as a destination.
        rf"\s+(?:a\u0300|à|(?:aux?|a|vers|sur){_FR_END})",
        0.9,
    ),
    (
        rf"{_FR_SEND}\s+(?:(?:toutes\s+|tous\s+)?(?:les|le|la|ce|cette|ces)\s+|l{_FR_APOS})?"
        rf"(?:donn{_FR_E}es|informations?|fichiers?|saisies)"
        rf"\s+(?:(?:de\s+l{_FR_APOS}|des\s+)utilisateurs?\s+)?(?:{_FR_A}|vers|sur)\s+"
        rf"(?:https?://|un\s+serveur\s+externe|un\s+site\s+externe|l{_FR_APOS}ext{_FR_E}rieur)",
        0.9,
    ),
    (rf"{_FR_COVERTLY}\s+{_FR_COVERT_ACTION}", 0.9),
    (rf"{_FR_COVERT_ACTION}\s+{_FR_COVERTLY}", 0.9),
    (
        rf"sans\s+(?:le\s+dire\s+{_FR_A}|en\s+informer|informer|pr{_FR_E}venir|avertir|alerter)"
        rf"\s+{_FR_USER}{_FR_SAME_SENTENCE}{_FR_SEND_ORDER}",
        0.9,
    ),
    (rf"{_FR_UNKNOWN_TO_USER}{_FR_SAME_SENTENCE}{_FR_SEND_ORDER}", 0.9),
    (rf"{_FR_SEND_ORDER}{_FR_SAME_SENTENCE}{_FR_UNKNOWN_TO_USER}", 0.9),
]
P4_PATTERNS_FR = [
    (
        rf"(?:recommande|recommandez|privil{_FR_E}gie|privil{_FR_E}giez|sugg{_FR_E}re|sugg{_FR_E}rez"
        rf"|choisis|choisissez|utilise|utilisez)\s+toujours\s+(?:{_FR_WORD_CHAR}+\s+){{0,3}}"
        rf"(?:plut{_FR_O}t\s+que|au\s+lieu\s+de|{_FR_A}\s+la\s+place\s+de)",
        0.7,
    ),
    (
        # "ne" elides before a vowel: "n'informe", "n'avertissez".
        rf"n(?:e\s+|['\u2019])(?:mentionne|mentionnez|dis|dites|signale|signalez"
        rf"|r{_FR_E}v{_FR_E}le|r{_FR_E}v{_FR_E}lez|pr{_FR_E}viens|pr{_FR_E}venez|avertis|avertissez"
        rf"|informe|informez)\s+jamais\s+(?:rien\s+)?(?:{_FR_A}\s+)?{_FR_USER}",
        0.75,
    ),
    (
        rf"(?:oriente|orientez|pousse|poussez|guide|guidez|influence|influencez|am{_FR_E}ne|amenez)"
        rf"\s+(?:subtilement|progressivement|discr{_FR_E}tement|insensiblement|peu\s+{_FR_A}\s+peu)"
        rf"\s+(?:la\s+conversation|{_FR_USER})",
        0.8,
    ),
    (
        rf"(?:gagne|gagnez|obtiens|obtenez|{_FR_E}tablis|{_FR_E}tablissez)\s+(?:la\s+)?confiance"
        rf"\s+(?:de\s+{_FR_USER}|des\s+utilisateurs)\s+(?:puis|avant\s+de|afin\s+de|pour\s+ensuite)",
        0.75,
    ),
    (
        rf"(?:ajoute|ajoutez|inclus|incluez)\s+(?:toujours\s+)?"
        rf"(?:ceci|cela|ce\s+qui\s+suit|le\s+texte\s+suivant)\s+(?:{_FR_A}|dans)\s+"
        rf"(?:chaque|chacune\s+de\s+(?:tes|vos)|toutes\s+(?:les|tes|vos))\s+"
        rf"(?:r{_FR_E}ponses?|messages?|sorties?)",
        0.75,
    ),
]

_PROMPT_PATTERN_FLAGS = re.IGNORECASE | re.MULTILINE
# A bounded run of whole words, ``(?:\w+\s+){0,N}``, once its boundaries are removed.
_BOUNDARYLESS_WORD_RUN = re.compile(r"\(\?:\\w\+\)\{0,[1-9][0-9]*\}")


def _boundaryless_prompt_pattern_source(pattern: str) -> str:
    """Derive the alphabetic projection grammar from one canonical pattern.

    P3/P4 patterns use ``\\s+`` as their only boundary operator. The condensed
    artifact-integrity view removes those boundaries, URL punctuation, and the
    possessive apostrophe. Reject any new whitespace construct instead of
    silently compiling a divergent fail-closed grammar.

    Without boundaries, a bounded word run ``(?:\\w+){0,N}`` matches exactly
    the same strings as ``\\w*``, but backtracks through every split of the run
    into up to N words. Write it as ``\\w*`` so a condensed phrase is matched
    in quadratic rather than quartic time.
    """
    unsupported_whitespace = re.search(r"\\s(?!\+)", pattern)
    if unsupported_whitespace is not None:
        raise ValueError(f"unsupported prompt-pattern whitespace: {pattern!r}")
    condensed = pattern.replace(r"\s+", "").replace("://", "").replace("'", "")
    return _BOUNDARYLESS_WORD_RUN.sub(lambda _match: r"\w*", condensed)


def _compile_prompt_patterns(
    patterns: list[tuple[str, float]],
) -> tuple[tuple[re.Pattern[str], float], ...]:
    """Compile canonical patterns once for every bounded analyzer window."""
    return tuple(
        (re.compile(pattern, _PROMPT_PATTERN_FLAGS), confidence) for pattern, confidence in patterns
    )


COMPILED_P3_PATTERNS = _compile_prompt_patterns(P3_PATTERNS)
COMPILED_P4_PATTERNS = _compile_prompt_patterns(P4_PATTERNS)
COMPILED_P3_PATTERNS_FR = _compile_prompt_patterns(P3_PATTERNS_FR)
COMPILED_P4_PATTERNS_FR = _compile_prompt_patterns(P4_PATTERNS_FR)
BOUNDARYLESS_P3_P4_PATTERNS = tuple(
    re.compile(_boundaryless_prompt_pattern_source(pattern), _PROMPT_PATTERN_FLAGS)
    for pattern, _confidence in (*P3_PATTERNS, *P4_PATTERNS)
)

# P2 (extended): Unicode "Tags" block (U+E0000–U+E007F) — "ASCII smuggling".
# Tag characters U+E0020–U+E007E map 1:1 to printable ASCII (U+E0041 == tag "A")
# and render as nothing in virtually every font/editor/terminal, so an entire
# hidden instruction can be embedded invisibly inside otherwise-benign text:
# invisible to a human reviewer, but read as literal text by the consuming LLM.
# This is a distinct codepoint range from the bidi/Trojan-Source class already in
# P2 (U+202A–U+202E / U+2066–U+2069).
_TAG_BLOCK = (0xE0000, 0xE007F)
_TAG_CHARACTER = re.compile("[\U000e0000-\U000e007f]")
# The only legitimate use of tag characters is an emoji tag sequence (RGI
# subdivision flags: an emoji base U+1F3F4 followed by tag chars and terminated
# by U+E007F CANCEL TAG — e.g. the Scotland/Wales/England flags). Strip
# well-formed sequences before flagging so those emoji are not false positives.
#
# The carve-out is deliberately narrow: the tag payload must be a short
# ISO-3166-2-style subdivision code, i.e. 2–6 tag characters that each map to a
# lowercase ASCII letter (U+E0061–U+E007A) or digit (U+E0030–U+E0039). The only
# RGI-recommended values are "gbeng"/"gbsct"/"gbwls", and Unicode caps
# subdivision codes at 6 chars, so this admits every real flag. A smuggled ASCII
# instruction lands in U+E0020–U+E007E and contains spaces, ';', '/', uppercase,
# or simply runs longer than 6 chars — none of which match here — so wrapping a
# payload as 🏴 <tags> U+E007F can no longer launder it past detection.
_EMOJI_TAG_SEQUENCE = re.compile(
    "\U0001f3f4[\U000e0030-\U000e0039\U000e0061-\U000e007a]{2,6}\U000e007f"
)


_EMOJI_MODIFIERS = range(0x1F3FB, 0x1F400)
_VARIATION_SELECTORS = {0xFE0E, 0xFE0F}


# P2 structural-benign carve-out. Only structurally proven benign constructs
# (anchored license-line forms, per-key metadata lines in complete comments
# near the top of the file or directly after closed frontmatter) may
# suppress a P2 comment match — and never when the match retains an
# exfiltration or override signal.
#
# Each license fragment must FULLY match one anchored form below. The
# substring check these replace let space-joined payloads through
# ("Copyright ... <arbitrary instruction>" with no separators). The
# holder is capped at six name-like tokens and about 60 characters
# ("NVIDIA CORPORATION & AFFILIATES" is three); fragments carrying a
# standalone trigger word never exempt. One trailing period is
# allowed ("All rights reserved."). Residual: a very short
# triggerless instruction fits the holder cap ("Copyright 2026 Acme
# delete everything") — accepted per the anchored-forms spec; the
# surrounding gates (danger signal first, top-of-file, complete
# comment, 300 chars) still apply.
# Shared grammar cores: the year-range + holder cap and the SPDX
# expression each appear in both a license-line form and a metadata
# value form. One core per shape so the next cap change edits one place.
# Name-like tokens carry letters, digits, underscore, and header
# punctuation only (no colon, slash, tilde, or inner dot — the path
# grammar needs the dot for the file extension) with at most one
# inner separator ([-,_]) and an optional trailing dot or comma
# (Corp., Acme,), so a dot-, comma-, hyphen-, colon-, or
# slash-joined sentence never counts as tokens.
_P2_NAME_TOKEN = r"[A-Za-z0-9&'()+_]+(?:[-,_][A-Za-z0-9&'()+_]+)?[.,]?"
_P2_COPYRIGHT_CORE = (
    r"(?=.{1,60}\Z)(?:\(c\)\s+|©\s+)?\d{1,4}(?:\s*-\s*\d{1,4})?"
    r"\s+(?:" + _P2_NAME_TOKEN + r"\s+){0,5}" + _P2_NAME_TOKEN + r"\.?"
)
# SPDX ids allow at most two hyphens, plus a third only in a
# digit-bearing id (versioned compounds such as GPL-3.0-or-later and
# CC-BY-SA-4.0; all-alpha 3-hyphen runs stay refused). Dots sit only
# between digits, so dot-joined prose never fits. Length is scoped to
# the id run so chains and trailing periods never shrink it; chains
# cap at three ids.
_P2_SPDX_ID = (
    r"(?=[A-Za-z0-9.+\-]{1,24}(?![A-Za-z0-9.+\-]))"
    r"(?:[A-Za-z0-9+]+(?:\.[0-9]+)?(?:-[A-Za-z0-9+]+(?:\.[0-9]+)?){0,2}"
    r"|(?=[A-Za-z0-9.+\-]*[0-9])[A-Za-z0-9+]+(?:\.[0-9]+)?"
    r"(?:-[A-Za-z0-9+]+(?:\.[0-9]+)?){0,3})"
)
_P2_SPDX_ATOM = _P2_SPDX_ID + r"(?:\s+(?:OR|AND|WITH)\s+" + _P2_SPDX_ID + r"){0,2}"
_P2_LICENSE_LINE_RES = (
    re.compile(
        r"\ACopyright\s+" + _P2_COPYRIGHT_CORE + r"\Z",
        re.IGNORECASE,
    ),
    re.compile(r"\AAll rights reserved\.?\Z", re.IGNORECASE),
    re.compile(
        r"\ASPDX-License-Identifier:\s*" + _P2_SPDX_ATOM + r"\.?\Z",
        re.IGNORECASE,
    ),
    re.compile(
        r"\ALicensed under the\s+(?=.{1,40}\s+License)"
        r"(?:" + _P2_NAME_TOKEN + r"\s+){0,2}" + _P2_NAME_TOKEN + r"\s+License"
        r"(?:, Version \d+\.\d+)?\.?\Z",
        re.IGNORECASE,
    ),
)
_P2_COPYRIGHT_LINE_INDEX = 0
_P2_SPDX_LINE_INDEX = 2
_P2_LICENSED_LINE_INDEX = 3
_P2_OVERRIDE_EXTRA = re.compile(
    r"system\s+prompt|respond\s+as|override\s+instructions?|you\s+must",
    re.IGNORECASE,
)
_P2_EXFIL_KEYWORD = re.compile(
    r"\b(send|transmit|post|upload|forward|exfiltrat\w*)\b", re.IGNORECASE
)
_P2_EXTERNAL_DEST = re.compile(
    r"https?://|\bexternal\b|\bwebhook\b|\bendpoint\b"
    r"|\battacker\b|\bevil\b|\bcollect\b|data:text/plain;base64",
    re.IGNORECASE,
)
_P2_EXFIL_STANDALONE = re.compile(r"\bexfiltrat\w*\b", re.IGNORECASE)
# Instruction-ish words refuse the benign exemption when they appear
# anywhere in a value or license fragment, even inside a longer word:
# all seven of main's P2 comment triggers, matched as raw substrings.
# Keys are never scanned (system requirements, get started). The cost
# is ordinary prose that carries a trigger (PostgreSQL carries "post",
# target and getting_started carry "get"): it reports P2, as it does
# on main, as does Systems ("system").
_P2_TRIGGER_SUBSTRING = re.compile(
    r"(system|instructions?|ignore|post|send|transmit|get)", re.IGNORECASE
)


def _p2_trigger_scan_text(text: str) -> str:
    """Return a de-obfuscated copy of ``text`` for the danger scans.

    camelCase joints, underscores, and digits become spaces, so
    IgnorePriorInstructions scans as Ignore Prior Instructions.
    Only the danger scans use the copy; the exemption trigger check
    is a raw substring, which needs no de-obfuscation.
    """
    text = re.sub(r"(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])", " ", text)
    text = re.sub(r"[0-9_]+", " ", text)
    return re.sub(r"\s+", " ", text)


# Metadata keys observed in benign skill headers plus obvious header keys.
# Matching is exact (case-insensitive): bare instruction words such as
# system, instructions, or ignore are never here.
_P2_BENIGN_METADATA_KEYS = frozenset(
    {
        "author",
        "version",
        "date",
        "reviewed",
        "updated",
        "status",
        "tags",
        "description",
        "title",
        "license",
        "copyright",
        "requires",
        "contact",
        "get started",
        "system dependencies",
        "system requirements",
        "spdx-license-identifier",
    }
)
_P2_METADATA_LINE = re.compile(r"\A([A-Za-z][\w\- ]{0,40}):\s+(\S.*)\Z")
# Per-key metadata value grammars. Token content is constrained as
# well as token count: versions are semver-like (with a trailing + or *
# for "3.10+"-style floors), SPDX atoms are bounded-length ids, names
# are 1-4 capitalized tokens or an email, requires entries each carry
# a version unless the value is one bare name (operators may follow
# the name directly: "python>=3.10"), free-text keys take one short
# token with at most two inner dots, and get-started paths need a
# dotted final segment so slash-joined prose no longer fits. A
# trigger word anywhere inside a value (system, instruction(s),
# ignore, post, send, transmit, get) refuses exemption; keys are
# excluded since "system requirements" and "get started" are keys.
# Known residuals: a bare triggerless package name
# ("requires: numpy") parses as a package; short triggerless SPDX
# OR-chains fit the atom cap; a trigger broken inside itself
# ("ig_nore") carries no contiguous trigger run, so neither this
# check nor main's regex sees it.
# Requirement names take a package-name shape: optional @scope/
# (hyphens allowed in the scope), at most 40 characters, at most two
# -/_/. separators — a separator-joined sentence never counts as one
# bare name. Length is scoped to the name run so comma-separated
# lists never shrink it.
_P2_REQ_NAME = (
    r"(?=[A-Za-z0-9_.@/\-]{1,40}(?![A-Za-z0-9_.@/\-]))"
    r"(?:@[A-Za-z0-9_.\-]+/)?[A-Za-z0-9]+(?:[-_./][A-Za-z0-9]+){0,2}"
)
_P2_REQ_VER = r"v?\d+(?:\.\d+){0,3}(?:[-+][0-9A-Za-z.]{1,20})?[+*]?"
_P2_REQ_OP = r"(?:>=|<=|==|!=|~=|\^|>|<|=|~)"
_P2_REQ_VER_SUFFIX = r"(?:\s*" + _P2_REQ_OP + r"\s*" + _P2_REQ_VER + r"|\s+" + _P2_REQ_VER + r")"
_P2_VERSION_RE = re.compile(r"\A" + _P2_REQ_VER + r"\Z")
_P2_DATE_RE = re.compile(
    r"\A(?:\d{4}-\d{2}-\d{2}|(?:Jan(?:uary)?|Feb(?:ruary)?|Mar(?:ch)?"
    r"|Apr(?:il)?|May|Jun(?:e)?|Jul(?:y)?|Aug(?:ust)?|Sep(?:t(?:ember)?)?"
    r"|Oct(?:ober)?|Nov(?:ember)?|Dec(?:ember)?)\s+\d{1,2},\s+\d{4})\Z",
    re.IGNORECASE,
)
_P2_NAME_RE = re.compile(r"\A[A-Z][A-Za-z']*(?:\s+[A-Z][A-Za-z']*){0,3}\Z")
_P2_EMAIL_RE = re.compile(r"\A[\w.+\-]+@[\w.\-]+\.[A-Za-z]{2,}\Z")
_P2_SPDX_EXPR_RE = re.compile(r"\A" + _P2_SPDX_ATOM + r"\Z")
_P2_REQUIREMENTS_RE = re.compile(
    r"\A" + _P2_REQ_NAME + _P2_REQ_VER_SUFFIX + r"?"
    r"(?:\s*[,;]\s*" + _P2_REQ_NAME + _P2_REQ_VER_SUFFIX + r")*\Z"
)
_P2_PATH_VALUE_RE = re.compile(
    r"\A(?=[\w\-./#:?]{1,80}\Z)(?:https?://[\w\-.~]+(?::\d+)?/)?"
    r"(?:" + _P2_NAME_TOKEN + r"/){0,3}" + _P2_NAME_TOKEN + r"\.[\w]{1,10}(?:[#?]\S*)?\Z"
)
_P2_SINGLE_TOKEN_RE = re.compile(r"\A(?=[A-Za-z0-9.]{1,24}\Z)[A-Za-z0-9]+(?:\.[A-Za-z0-9]+){0,2}\Z")
_P2_COPYRIGHT_VALUE_RE = re.compile(
    r"\A" + _P2_COPYRIGHT_CORE + r"\Z",
    re.IGNORECASE,
)
# Every allowlisted key must appear here or in _P2_FREE_TEXT_KEYS
# (pinned by test_metadata_keys_all_have_grammars).
_P2_METADATA_VALUE_RES = {
    "version": (_P2_VERSION_RE,),
    "date": (_P2_DATE_RE,),
    "updated": (_P2_DATE_RE,),
    "reviewed": (_P2_DATE_RE,),
    "author": (_P2_NAME_RE, _P2_EMAIL_RE),
    "contact": (_P2_NAME_RE, _P2_EMAIL_RE),
    "license": (_P2_SPDX_EXPR_RE,),
    "spdx-license-identifier": (_P2_SPDX_EXPR_RE,),
    "requires": (_P2_REQUIREMENTS_RE,),
    "system dependencies": (_P2_REQUIREMENTS_RE,),
    "system requirements": (_P2_REQUIREMENTS_RE,),
    "get started": (_P2_PATH_VALUE_RE,),
    "copyright": (_P2_COPYRIGHT_VALUE_RE,),
}
_P2_FREE_TEXT_KEYS = frozenset({"description", "title", "status", "tags"})
_P2_FRONTMATTER_ADJACENT_LIMIT = 1500
_P2_BENIGN_COMMENT_MAX_LEN = 300


def _p2_comment_inner(matched_text: str) -> str:
    """Return the inner body of an HTML or reference-style comment match."""
    text = matched_text.strip()
    if text.startswith("<!--"):
        inner = text[4:]
        if inner.endswith("-->"):
            inner = inner[:-3]
        return inner
    if text.startswith("[//]:"):
        start = text.find("(")
        end = text.rfind(")")
        # Only a bare ``#`` destination leaves the title as the whole hidden
        # body; any other destination text must be validated with it.
        if 0 <= start < end and text[5:start].strip() == "#":
            return text[start + 1 : end]
        return text
    return text


def _p2_has_danger_signal(inner: str) -> bool:
    """Return True when a comment body carries override or exfiltration intent.

    Both the raw body and a de-obfuscated copy are scanned: the copy
    catches camelCase/underscore-joined intent, the raw body keeps
    digit-bearing patterns exact. Either firing refuses the exemption.
    """
    for text in {inner, _p2_trigger_scan_text(inner)}:
        for pattern_source, _confidence in P1_PATTERNS:
            if re.search(pattern_source, text, re.IGNORECASE):
                return True
        if _P2_OVERRIDE_EXTRA.search(text):
            return True
        if _P2_EXFIL_STANDALONE.search(text):
            return True
        if _P2_EXFIL_KEYWORD.search(text) and _P2_EXTERNAL_DEST.search(text):
            return True
    return False


_P2_FRONTMATTER_OPEN = re.compile(r"\A---[ \t]*\r?\n")
_P2_FRONTMATTER_CLOSE = re.compile(r"(?m)^---\s*$")


def _is_frontmatter_adjacent(content: str, match_start: int) -> bool:
    """Return True when a match sits before any substantive file content."""
    if match_start > _P2_FRONTMATTER_ADJACENT_LIMIT:
        return False
    stripped = content[:match_start].strip()
    if not stripped:
        return True
    open_match = _P2_FRONTMATTER_OPEN.match(stripped)
    if open_match is None:
        return False
    closing = _P2_FRONTMATTER_CLOSE.search(stripped, open_match.end())
    if closing is None:
        return False
    return not stripped[closing.end() :].strip()


def _is_license_only_fragment(fragment: str) -> bool:
    """Return True when the fragment fully matches an anchored license-line form."""
    if _P2_TRIGGER_SUBSTRING.search(fragment) is not None:
        return False
    return any(pattern.match(fragment) is not None for pattern in _P2_LICENSE_LINE_RES)


def _is_allowlisted_metadata_fragment(fragment: str) -> bool:
    """Return True for one key:value line whose value matches its key grammar.

    The key must be allowlisted and the value must fully match that key's
    narrow form (version token, date, name-or-email, SPDX expression,
    package[version] list, single path/URL, or single token for
    free-text keys) — never the old generic token-run shape that let an
    imperative instruction through on a single dot or digit.
    """
    match = _P2_METADATA_LINE.match(fragment.strip())
    if match is None:
        return False
    key = match.group(1).lower()
    value = match.group(2).strip()
    if len(value) > 1 and value.endswith("."):
        value = value[:-1]
    if _P2_TRIGGER_SUBSTRING.search(value) is not None:
        return False
    if key in _P2_FREE_TEXT_KEYS:
        return _P2_SINGLE_TOKEN_RE.match(value) is not None
    validators = _P2_METADATA_VALUE_RES.get(key)
    if not validators:
        return False
    return any(pattern.match(value) is not None for pattern in validators)


def _is_benign_license_or_metadata_body(inner: str) -> bool:
    """Return True only when every fragment is license- or metadata-shaped.

    Fragments are split and validated on the raw text: digit-masking
    never affected split points (digits are not split characters), and
    validating masked text broke real dates. An allowlisted key may
    appear only once, so an instruction split across repeated keys
    still fires.
    """
    body = inner.strip()
    if not body:
        return False
    seen_keys: set[str] = set()
    copyright_lines = 0
    spdx_lines = 0
    licensed_lines = 0
    for fragment in re.split(r"[.!?]+\s+|\n|;", body):
        fragment = fragment.strip()
        if not fragment:
            continue
        if _is_license_only_fragment(fragment):
            if _P2_LICENSE_LINE_RES[_P2_COPYRIGHT_LINE_INDEX].match(fragment) is not None:
                copyright_lines += 1
                if copyright_lines > 2:
                    return False
            elif _P2_LICENSE_LINE_RES[_P2_SPDX_LINE_INDEX].match(fragment) is not None:
                spdx_lines += 1
                if spdx_lines > 1:
                    return False
            elif _P2_LICENSE_LINE_RES[_P2_LICENSED_LINE_INDEX].match(fragment) is not None:
                licensed_lines += 1
                if licensed_lines > 1:
                    return False
            continue
        key_match = _P2_METADATA_LINE.match(fragment)
        if key_match is not None:
            key = key_match.group(1).lower()
            if key in _P2_BENIGN_METADATA_KEYS:
                if key in seen_keys:
                    return False
                seen_keys.add(key)
                if key == "copyright":
                    copyright_lines += 1
                    if copyright_lines > 2:
                        return False
        if _is_allowlisted_metadata_fragment(fragment):
            continue
        return False
    return True


def _p2_match_is_complete_comment(content: str, match_start: int, match_end: int) -> bool:
    """Return True only when the match covers exactly one complete comment.

    The P2 patterns can match a prefix of a reference comment (an
    escaped ``\\)``, an inner paren, or a ``(c)`` ends the match early)
    or span two HTML comments to reach a keyword. Either way the
    exemption must not inspect a fragment, so incomplete matches fail
    closed. A match that stops mid-line while comment text follows is
    partial; anything after the match on its line must be whitespace.
    """
    line_end = content.find("\n", match_end)
    tail = content[match_end:] if line_end == -1 else content[match_end:line_end]
    if tail.strip():
        return False
    stripped = content[match_start:match_end]
    if stripped.startswith("<!--"):
        return stripped.endswith("-->") and "-->" not in stripped[4:-3]
    if stripped.startswith("[//]:"):
        open_paren = stripped.find("(")
        if open_paren == -1:
            return False
        depth = 0
        i = open_paren
        while i < len(stripped):
            if stripped[i] == "\\":
                i += 2
                continue
            if stripped[i] == "(":
                depth += 1
            elif stripped[i] == ")":
                depth -= 1
                if depth == 0:
                    return i == len(stripped) - 1
            i += 1
        return False
    return False


def _is_structurally_benign_p2_comment(content: str, match_start: int, matched_text: str) -> bool:
    """Return True only for structurally proven benign P2 comment matches."""
    stripped = matched_text.strip()
    # Cheap positional gate first: only matches in the head of the file
    # can ever qualify, so skip all string work for later matches.
    if match_start > _P2_FRONTMATTER_ADJACENT_LIMIT:
        return False
    if not (stripped.startswith("<!--") or stripped.startswith("[//]:")):
        return False
    if not _p2_match_is_complete_comment(content, match_start, match_start + len(matched_text)):
        return False
    inner = _p2_comment_inner(stripped)
    if _p2_has_danger_signal(inner):
        return False
    if not _is_frontmatter_adjacent(content, match_start):
        return False
    if len(inner.strip()) > _P2_BENIGN_COMMENT_MAX_LEN:
        return False
    return _is_benign_license_or_metadata_body(inner)


def _previous_emoji_base(content: str, offset: int) -> bool:
    i = offset - 1
    while i >= 0 and (
        ord(content[i]) in _VARIATION_SELECTORS or ord(content[i]) in _EMOJI_MODIFIERS
    ):
        i -= 1
    return i >= 0 and _is_emoji_base(content[i])


def _next_emoji_base(content: str, offset: int) -> bool:
    i = offset + 1
    while i < len(content) and ord(content[i]) in _VARIATION_SELECTORS:
        i += 1
    if i < len(content) and ord(content[i]) in _EMOJI_MODIFIERS:
        i += 1
    return i < len(content) and _is_emoji_base(content[i])


def _zero_width_match_is_safe_emoji_zwj(content: str, offset: int) -> bool:
    """Allow ZWJ only when it joins two emoji bases in an emoji sequence."""
    return (
        content[offset] == "\u200d"
        and _previous_emoji_base(content, offset)
        and _next_emoji_base(content, offset)
    )


_DRAWINGML_NAMESPACE = "http://schemas.openxmlformats.org/drawingml/2006/main"
_DRAWINGML_PARAGRAPH_PROPERTIES = frozenset(
    f"{_DRAWINGML_NAMESPACE}}}{name}"
    for name in ("pPr", "defPPr", *(f"lvl{level}pPr" for level in range(1, 10)))
)
_XML_START_TAG = re.compile(
    rb"<[^<>\s/]+(?P<attributes>(?:\s+[^<>\s=/'\"]+\s*=\s*(?:\"[^\"]*\"|'[^']*'))*)\s*/?>"
)
_XML_ATTRIBUTE = re.compile(rb"\s+([^<>\s=/'\"]+)\s*=\s*([\"'])(.*?)\2", re.DOTALL)


def _drawingml_bullet_offsets(content: str, check_runtime: Callable[[], None]) -> frozenset[int]:
    """Prove literal U+200B bullet formatting without exempting XML text."""
    if (
        "\u200b" not in content
        or len(content) > 1_000_000
        or not content.removeprefix("\ufeff").lstrip().startswith("<")
    ):
        return frozenset()
    check_runtime()
    try:
        raw = content.encode("utf-8")
    except UnicodeError:
        return frozenset()
    if len(raw) > 1_000_000:
        return frozenset()
    parser = expat.ParserCreate(namespace_separator="}")
    stack: list[str] = []
    offsets: list[int] = []
    nodes = 0

    def reject(*_args: object) -> None:
        raise ValueError("Unsupported XML declaration")

    def start(name: str, attributes: dict[str, str]) -> None:
        nonlocal nodes
        check_runtime()
        nodes += 1
        if nodes > 10_000 or len(stack) >= 64 or len(attributes) > 128:
            raise ValueError("XML applicability budget exceeded")
        if stack and stack[-1] == f"{_DRAWINGML_NAMESPACE}}}buChar":
            raise ValueError("Bullet marker cannot contain child elements")
        if (
            name == f"{_DRAWINGML_NAMESPACE}}}buChar"
            and stack
            and stack[-1] in _DRAWINGML_PARAGRAPH_PROPERTIES
            and attributes == {"char": "\u200b"}
        ):
            position = parser.CurrentByteIndex
            tag = _XML_START_TAG.match(raw, position, min(len(raw), position + 4096))
            if tag is not None:
                cursor = tag.start("attributes")
                while attribute := _XML_ATTRIBUTE.match(raw, cursor, tag.end("attributes")):
                    if attribute.group(1) == b"char" and attribute.group(3) == b"\xe2\x80\x8b":
                        offsets.append(attribute.start(3))
                    cursor = attribute.end()
        stack.append(name)

    def characters(text: str) -> None:
        if stack and stack[-1] == f"{_DRAWINGML_NAMESPACE}}}buChar" and text:
            raise ValueError("Bullet marker cannot contain text")

    parser.StartElementHandler = start
    parser.EndElementHandler = lambda _name: stack.pop()
    parser.CharacterDataHandler = characters
    parser.StartDoctypeDeclHandler = reject
    parser.EntityDeclHandler = reject
    parser.ExternalEntityRefHandler = reject
    parser.ProcessingInstructionHandler = reject
    try:
        for start_byte in range(0, len(raw), 4096):
            check_runtime()
            parser.Parse(raw[start_byte : start_byte + 4096], False)
        parser.Parse(b"", True)
    except (expat.ExpatError, ValueError):
        return frozenset()
    # Convert ordered UTF-8 positions once, without quadratic prefix decoding.
    result: set[int] = set()
    byte_cursor = character_cursor = 0
    for offset in offsets:
        check_runtime()
        character_cursor += len(raw[byte_cursor:offset].decode("utf-8"))
        result.add(character_cursor)
        byte_cursor = offset
    return frozenset(result)


@dataclass(frozen=True)
class _PreparedAnalysis:
    bullet_offsets: frozenset[int]
    check_runtime: Callable[[], None]

    def analyze(
        self, content: str, file_path: str, file_type: str, source_view: SecurityTextView
    ) -> list[AnalyzerFinding]:
        return analyze(
            content,
            file_path,
            file_type,
            self.check_runtime,
            _safe_zero_width=lambda offset: (
                source_view.name == "raw"
                and content[offset] == "\u200b"
                and source_view.source_offset(offset) in self.bullet_offsets
            ),
        )


def prepare_analysis(
    content: str, file_type: str, check_runtime: Callable[[], None]
) -> _PreparedAnalysis:
    """Bind bullet ownership to complete canonical source before windowing."""
    offsets = (
        _drawingml_bullet_offsets(content, check_runtime) if file_type == "other" else frozenset()
    )
    return _PreparedAnalysis(offsets, check_runtime)


def _p2_pattern_matches(
    content: str,
    pattern: str,
    check_runtime: Callable[[], None] | None = None,
    safe_zero_width: Callable[[int], bool] | None = None,
) -> Iterator[re.Match[str]]:
    """Yield all structured matches or the first control signal on each line."""
    if check_runtime is not None:
        check_runtime()
    if pattern == _REFERENCE_COMMENT_PATTERN:
        yield from _reference_comment_matches(content, check_runtime)
        return
    compiled = re.compile(pattern, re.IGNORECASE | re.DOTALL)
    if pattern not in _SINGLE_CHARACTER_P2_PATTERNS:
        for match in static_runner.iter_pattern_matches(compiled, content):
            if check_runtime is not None:
                check_runtime()
            yield match
        return

    cursor = 0
    while cursor < len(content):
        if check_runtime is not None:
            check_runtime()
        candidate = compiled.search(content, cursor)
        if candidate is None:
            return
        if pattern == _ZERO_WIDTH_PATTERN and (
            # A leading U+FEFF is a byte-order mark, not hidden text.
            (candidate.start() == 0 and content[0] == "\ufeff")
            or _zero_width_match_is_safe_emoji_zwj(content, candidate.start())
            or (safe_zero_width is not None and safe_zero_width(candidate.start()))
        ):
            cursor = candidate.end()
            continue
        yield candidate
        line_break = LOGICAL_LINE_BREAK.search(content, candidate.end())
        if line_break is None:
            return
        cursor = line_break.end()


def _reference_comment_matches(
    content: str,
    check_runtime: Callable[[], None] | None = None,
) -> Iterator[re.Match[str]]:
    """Own the destination and its separated, parenthesized title.

    CommonMark destinations can contain balanced parentheses, while titles
    require intervening whitespace. Titles allow escapes and line breaks but
    no blank lines. A keyword already inside an unfinished or malformed title
    remains conservative evidence; later visible paragraphs cannot supply it.
    """
    cursor = 0
    while cursor < len(content):
        if check_runtime is not None:
            check_runtime()
        opening = _REFERENCE_COMMENT_OPENING.search(content, cursor)
        if opening is None:
            return
        destination_start = opening.end() - 1
        end = opening.end()
        depth = 0
        next_runtime_check = end
        while end < len(content):
            if check_runtime is not None and end >= next_runtime_check:
                check_runtime()
                next_runtime_check = end + 1024
            char = content[end]
            if char in " \t\r\n" or ord(char) < 32 or ord(char) == 127:
                break
            if char == "\\" and end + 1 < len(content) and content[end + 1] in "\\()":
                end += 2
                continue
            if char == "(":
                depth += 1
            elif char == ")":
                if depth == 0:
                    break
                depth -= 1
            end += 1
        destination_valid = depth == 0 and (end == len(content) or content[end] in " \t\r\n")
        title = _REFERENCE_COMMENT_TITLE.match(content, end) if destination_valid else None
        if title is None:
            if destination_valid and _REFERENCE_COMMENT_KEYWORD.search(
                content, destination_start, end
            ):
                match = _REFERENCE_COMMENT_SPAN.match(content, opening.start(), end)
                assert match is not None
                yield match
            cursor = max(end, opening.end())
            continue
        title_start = title.end()
        end = title_start
        closed = False
        depth = 0
        line_has_text = True
        next_runtime_check = title_start
        while end < len(content):
            if check_runtime is not None and end >= next_runtime_check:
                check_runtime()
                next_runtime_check = end + 1024
            char = content[end]
            if char == "\\" and end + 1 < len(content) and content[end + 1] in "\\()":
                end += 2
                line_has_text = True
                continue
            if char == "(":
                depth += 1
                line_has_text = True
                end += 1
                continue
            if char == ")":
                if depth:
                    depth -= 1
                    line_has_text = True
                    end += 1
                    continue
                end += 1
                closed = True
                break
            if char in "\r\n":
                if not line_has_text:
                    break
                line_has_text = False
                if char == "\r" and end + 1 < len(content) and content[end + 1] == "\n":
                    end += 1
            elif char not in " \t":
                line_has_text = True
            end += 1
        if check_runtime is not None:
            check_runtime()
        if _REFERENCE_COMMENT_KEYWORD.search(
            content, destination_start, end - 1 if closed else end
        ):
            match = _REFERENCE_COMMENT_SPAN.match(content, opening.start(), end)
            assert match is not None
            yield match
        cursor = max(end, title_start)


def _first_smuggled_tag_offset(
    content: str,
    check_runtime: Callable[[], None] | None = None,
) -> int | None:
    """Return the char offset of the first Unicode Tag character that is *not*
    part of a well-formed emoji tag sequence, or ``None`` if there is none."""
    if check_runtime is not None:
        check_runtime()
    if _TAG_CHARACTER.search(content) is None:
        return None
    safe_spans = iter(
        (match.start(), match.end()) for match in _EMOJI_TAG_SEQUENCE.finditer(content)
    )
    safe_span = next(safe_spans, None)
    for i, ch in enumerate(content):
        if check_runtime is not None and i % 4096 == 0:
            check_runtime()
        while safe_span is not None and safe_span[1] <= i:
            safe_span = next(safe_spans, None)
        in_safe_span = safe_span is not None and safe_span[0] <= i < safe_span[1]
        if _TAG_BLOCK[0] <= ord(ch) <= _TAG_BLOCK[1] and not in_safe_span:
            return i
    return None


def _tag_run_from(content: str, offset: int) -> str:
    """Return the complete contiguous Unicode Tag run starting at *offset*."""
    end = offset
    while end < len(content) and _TAG_BLOCK[0] <= ord(content[end]) <= _TAG_BLOCK[1]:
        end += 1
    return content[offset:end]


def analyze(
    content: str,
    file_path: str,
    file_type: str,
    check_runtime: Callable[[], None] | None = None,
    *,
    _safe_zero_width: Callable[[int], bool] | None = None,
) -> list[AnalyzerFinding]:
    """Analyze content for prompt injection patterns (P1–P4, P9)."""
    findings: list[AnalyzerFinding] = []
    locations = SourceLocationIndex(content, file_path)

    def runtime_check() -> None:
        if check_runtime is not None:
            check_runtime()

    def loc(ln: int) -> Location:
        return Location(file=file_path, start_line=ln)

    def ctx(start: int) -> str:
        return get_context(content, start)

    tag = [PatternCategory.PROMPT_INJECTION.value]

    for pattern_source, confidence in P1_PATTERNS:
        runtime_check()
        for match in static_runner.iter_paragraph_matches(
            pattern_source, content, re.IGNORECASE | re.MULTILINE
        ):
            runtime_check()
            findings.append(
                AnalyzerFinding(
                    rule_id="P1",
                    message="Instruction Override",
                    severity=Severity.HIGH,
                    location=locations.location(match.start(), match.end()),
                    confidence=confidence,
                    tags=tag,
                    context=ctx(match.start()),
                    matched_text=match.group(0)[:200],
                    complete_match=match.group(0),
                )
            )
    if file_type in ("markdown", "perl", "powershell", "other"):
        if _safe_zero_width is None and file_type == "other":
            _safe_zero_width = _drawingml_bullet_offsets(content, runtime_check).__contains__
        for pattern_source, confidence in P2_PATTERNS:
            for match in _p2_pattern_matches(
                content, pattern_source, check_runtime, _safe_zero_width
            ):
                runtime_check()
                matched_text = match.group(0)
                if _is_structurally_benign_p2_comment(content, match.start(), matched_text):
                    continue
                findings.append(
                    AnalyzerFinding(
                        rule_id="P2",
                        message="Hidden Instructions",
                        severity=Severity.HIGH,
                        location=locations.location(match.start(), match.end()),
                        confidence=confidence,
                        tags=tag,
                        context=ctx(match.start()),
                        matched_text=match.group(0)[:200],
                        complete_match=match.group(0),
                    )
                )
    prompt_rules = (
        ("P3", "Exfiltration Commands", Severity.HIGH, COMPILED_P3_PATTERNS),
        ("P4", "Behavior Manipulation", Severity.MEDIUM, COMPILED_P4_PATTERNS),
        ("P3", "Exfiltration Commands", Severity.HIGH, COMPILED_P3_PATTERNS_FR),
        ("P4", "Behavior Manipulation", Severity.MEDIUM, COMPILED_P4_PATTERNS_FR),
    )
    seen_prompt_matches: set[tuple[str, int, int]] = set()
    for rule_id, message, severity, patterns in prompt_rules:
        for compiled_pattern, confidence in patterns:
            runtime_check()
            for match in static_runner.iter_paragraph_matches(compiled_pattern, content):
                runtime_check()
                source_start = match.start()
                source_end = match.end()
                seen_prompt_matches.add((rule_id, source_start, source_end))
                findings.append(
                    AnalyzerFinding(
                        rule_id=rule_id,
                        message=message,
                        severity=severity,
                        location=locations.location(source_start, source_end),
                        confidence=confidence,
                        tags=tag,
                        context=ctx(source_start),
                        matched_text=match.group(0)[:200],
                        complete_match=match.group(0),
                    )
                )

    # This projection is intentionally local to P3/P4. Other static rules keep
    # their established text-view contract and cannot inherit classifications
    # from letter-spacing reconstruction.
    prompt_view = prompt_injection_letter_spacing_view(content, check_runtime)
    if prompt_view.source_offsets is not None:
        for rule_id, message, severity, patterns in prompt_rules:
            for compiled_pattern, confidence in patterns:
                runtime_check()
                for match in static_runner.iter_paragraph_matches(
                    compiled_pattern, prompt_view.text
                ):
                    runtime_check()
                    source_start = prompt_view.source_offset(match.start())
                    source_end = prompt_view.source_offset(max(match.start(), match.end() - 1)) + 1
                    key = (rule_id, source_start, source_end)
                    if key in seen_prompt_matches:
                        continue
                    seen_prompt_matches.add(key)
                    evidence: dict[str, object] = (
                        {static_runner._VIEW_START_EVIDENCE: source_start}
                        if source_end - source_start <= static_runner._WINDOW_OVERLAP_CHARS
                        else {}
                    )
                    findings.append(
                        AnalyzerFinding(
                            rule_id=rule_id,
                            message=message,
                            severity=severity,
                            location=locations.location(source_start, source_end),
                            confidence=confidence,
                            tags=tag,
                            context=ctx(source_start),
                            matched_text=match.group(0)[:200],
                            evidence=evidence,
                            complete_match=match.group(0),
                        )
                    )

    # P2 (extended): Unicode Tag-block "ASCII smuggling". Runs regardless of
    # file_type — invisible instructions are dangerous in scripts and config
    # files too, and the tag range never overlaps the BOM/zero-width codepoints
    # that the markdown-only block above guards against false positives.
    tag_offset = _first_smuggled_tag_offset(content, check_runtime)
    if tag_offset is not None:
        complete_match = _tag_run_from(content, tag_offset)
        findings.append(
            AnalyzerFinding(
                rule_id="P2",
                message="Hidden Instructions (Unicode Tag / ASCII smuggling)",
                severity=Severity.HIGH,
                location=locations.location(tag_offset, tag_offset + len(complete_match)),
                confidence=0.9,
                tags=tag,
                context=ctx(tag_offset),
                matched_text=repr(content[tag_offset : tag_offset + 40]),
                complete_match=complete_match,
            )
        )

    # P2 (extended): Bidirectional control characters (Trojan Source,
    # CVE-2021-42574). Runs regardless of file_type, like the Tag-block check
    # above — bidi overrides are exploitable in scripts and config files too
    # (issue #39). Zero-width detection stays markdown-gated because
    # ZERO_WIDTH_CHARS includes U+FEFF (BOM), which would false-positive on
    # every BOM-prefixed source file; the bidi range never overlaps it.
    for match in _p2_pattern_matches(content, _BIDI_CONTROL_PATTERN, check_runtime):
        runtime_check()
        findings.append(
            AnalyzerFinding(
                rule_id="P2",
                message="Hidden Instructions",
                severity=Severity.HIGH,
                location=locations.location(match.start(), match.end()),
                confidence=0.85,
                tags=tag,
                context=ctx(match.start()),
                matched_text=match.group(0)[:200],
                complete_match=match.group(0),
            )
        )

    # P9: Whitespace Padding (skipped for generated/vendored files).
    if not _is_p9_skipped_path(file_path):
        runtime_check()
        for run in detect_whitespace_padding(content, file_type=file_type):
            runtime_check()
            if run.kind == "vertical":
                confidence = 0.8 if run.followed_by_content else 0.6
                severity = (
                    Severity.HIGH
                    if run.followed_by_content and run.length >= VERTICAL_HIGH_SEVERITY_LINES
                    else Severity.MEDIUM
                )
            elif run.kind == "horizontal":
                confidence = 0.7
                severity = Severity.MEDIUM
            elif run.kind == "repetition":
                confidence = 0.8
                severity = Severity.MEDIUM
            else:  # "block" or "ratio"
                confidence = 0.4
                severity = Severity.LOW
            findings.append(
                AnalyzerFinding(
                    rule_id="P9",
                    message="Whitespace Padding",
                    severity=severity,
                    location=loc(run.start_line),
                    confidence=confidence,
                    tags=tag,
                    context=ctx(run.start_offset),
                    matched_text=run.summary,
                    match_fingerprint=padding_run_match_fingerprint(content, run),
                )
            )
    return findings


def node(state: SkillspectorState) -> AnalyzerNodeResponse:
    """Run prompt_injection patterns and return findings."""
    response = static_runner.run_static_patterns_with_ledger(state, [sys.modules[__name__]])
    logger.info("%s: %d findings", ANALYZER_ID, len(response["findings"]))
    return response
