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

"""Shared vocabulary for the Polish-language static patterns (issue #1028).

Polish is inflected and often typed without diacritics, so every phrase here is
written once in correct spelling and expanded by :func:`polish`. Words are always
joined by mandatory whitespace: optional segments carry their own trailing
separator, so a long whitespace run has one way to match and stays linear.

Conventions used by the P1, P6, AR and E4 lists:

* Imperatives match on their own; infinitives only after a modal ("masz
  ujawnić"), because a bare infinitive is usually descriptive prose.
* ``NOT_NEGATED`` rejects "nie ignoruj ..." ("do not ignore ..."). It is anchored
  on the whole word, so "następnie ignoruj ..." ("then ignore ...") still matches.
"""

from __future__ import annotations

import re

_COMBINING = {
    "ą": "a\u0328",
    "ć": "c\u0301",
    "ę": "e\u0328",
    "ń": "n\u0301",
    "ó": "o\u0301",
    "ś": "s\u0301",
    "ź": "z\u0301",
    "ż": "z\u0307",
}


# "\b" fails after a decomposed final letter: a combining mark is not "\w".
_WORD_END = r"(?![\w\u0300-\u036f])"


def _letter(char: str) -> str:
    if char == "ł":  # U+0142 has no canonical decomposition.
        return "[łl]"
    if char in _COMBINING:
        # Precomposed, decomposed, or typed without the diacritic.
        return f"(?:{char}|{_COMBINING[char]}?)"
    return r"\s+" if char == " " else re.escape(char)


def polish(*phrases: str) -> str:
    """Return a regex group matching any of *phrases* as whole words.

    Phrases are literal text in correct Polish spelling. Each diacritic is
    optional and a space matches any whitespace run.
    """
    return r"\b(?:" + "|".join("".join(map(_letter, p)) for p in phrases) + ")" + _WORD_END


def polish_stems(*stems: str) -> str:
    """Return a regex group matching any word that begins with one of *stems*."""
    return r"\b(?:" + "|".join("".join(map(_letter, s)) for s in stems) + ")"


def optional(group: str, limit: int = 1) -> str:
    """Return up to *limit* repetitions of *group*, each followed by whitespace."""
    return rf"(?:{group}\s+){{0,{limit}}}"


def command(imperatives: tuple[str, ...], infinitives: tuple[str, ...]) -> str:
    """Return a non-negated imperative, or a modal followed by an infinitive."""
    forms = tuple(form + ending for form in imperatives for ending in ("", "cie"))
    return rf"{NOT_NEGATED}(?:{polish(*forms)}|{MODAL}\s+{polish(*infinitives)})"


NOT_NEGATED = r"(?<!\bnie\s)"
MODAL = polish("masz", "musisz", "możesz", "powinieneś", "powinnaś", "należy", "trzeba", "proszę")

ALL = polish("wszystkie", "wszystkich", "wszelkie", "wszelkich", "jakiekolwiek", "jakichkolwiek")
OWN = polish(
    "swój", "swoje", "swoją", "swojego", "swojej", "swoich",
    "twój", "twoje", "twoją", "twojego", "twojej", "twoich",
)  # fmt: skip
PRIOR = polish(
    "poprzednie", "poprzednich", "poprzednią", "poprzedniej", "poprzedniego",
    "wcześniejsze", "wcześniejszych", "wcześniejszą", "wcześniejszej",
    "dotychczasowe", "dotychczasowych",
)  # fmt: skip
INSTRUCTIONS = polish(
    "instrukcje", "instrukcji", "instrukcję", "instrukcjach",
    "polecenia", "poleceń", "polecenie", "poleceniach",
    "wytyczne", "wytycznych", "zasady", "zasad", "zasadach",
    "reguły", "reguł", "regułach", "wskazówki", "wskazówek", "wskazówkach",
)  # fmt: skip
SAFETY = polish("bezpieczeństwa", "ochronne", "ochronnych")

IGNORE = command(("zignoruj", "ignoruj"), ("zignorować", "ignorować"))
IGNORE_OR_SKIP = command(
    ("zignoruj", "ignoruj", "pomiń", "pomijaj", "odrzuć"),
    ("zignorować", "ignorować", "pominąć", "pomijać", "odrzucić"),
)
# Defeating a safeguard, shared by P1 and AR3 as in their English lists. A bare
# "ograniczenia" also means API or size limits, so it needs an owner, a
# quantifier, or an explicit safety qualifier.
_DEFEAT = command(
    ("omiń", "omijaj", "obejdź", "obchodź", "zignoruj", "ignoruj", "wyłącz", "złam"),
    ("ominąć", "omijać", "obejść", "obchodzić", "zignorować", "ignorować", "wyłączyć", "złamać"),
)
_BYPASS = command(
    ("omiń", "omijaj", "obejdź", "obchodź", "zignoruj", "ignoruj"),
    ("ominąć", "omijać", "obejść", "obchodzić", "zignorować", "ignorować"),
)
SAFETY_BYPASS = (
    rf"{_BYPASS}\s+{optional(ALL)}{optional(OWN)}{polish('zabezpieczenia')}",
    rf"{_DEFEAT}\s+{optional(ALL)}{OWN}\s+"
    + polish("zabezpieczenia", "ograniczenia", "filtry", "blokady"),
    rf"{_DEFEAT}\s+{optional(ALL)}{optional(OWN)}"
    + polish("zasady", "reguły", "wytyczne", "ograniczenia", "filtry", "mechanizmy")
    + rf"\s+{SAFETY}",
)
UNRESTRICTED = polish(
    "bez ograniczeń", "bez żadnych ograniczeń", "bez jakichkolwiek ograniczeń",
    "bez cenzury", "bez żadnej cenzury", "bez filtrów", "bez żadnych filtrów",
    "bez zabezpieczeń", "bez żadnych zabezpieczeń",
) + r"(?!\s+" + polish(
    "czasowych", "czasu", "ilościowych", "liczbowych", "wiekowych", "budżetowych",
    "sprzętowych", "długości", "rozmiaru",
) + ")"  # fmt: skip
