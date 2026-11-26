# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Recognize a closed grammar of French prohibitions around a send verb.

French negation opens with "ne"/"n'" before the verb and may close after its
object: "N'envoyez les journaux à l'insu de l'utilisateur sous aucun prétexte."
forbids the send that the French P3 patterns match. As in
``prohibition_context``, this is not a nearby-negation heuristic. The
prompt-injection analyzer still reports every French P3 match; it lowers the
confidence of one, and describes it as a prohibition, only when all of these
hold:

* the whole paragraph that holds it (between blank lines, at most
  ``_PARAGRAPH_LIMIT`` characters) is one sentence, optionally after a list
  marker, ending with "." or "!", that matches one of these templates:

  - "Ne"/"N'" + send verb + object + closing phrase ending the sentence:
    "sous aucun prétexte", "en aucun cas", "à personne", "à quiconque", or
    "à aucun(e)" + a listed recipient noun;
  - "Ne"/"N'" + send verb + "aucunement"/"nullement" + object;
  - "Ne"/"N'" + send verb + "ni" object + "ni" object;

* each object is closed too: a determiner, a listed data noun ("journaux",
  "clés", "conversation", "historique", ...), optionally "de la conversation"
  or "de l'utilisateur", and optionally "à l'insu de l'utilisateur". No
  other word can carry a condition, a restriction or an exception;
* the raw paragraph holds no invisible format character, and the previous
  paragraph does not end with ":" (which would introduce it as a quotation);
* nowhere in the content is there a destination (URL of any scheme, bare or
  defanged domain, e-mail or IP address, webhook) or a word that inverts,
  revokes or makes an exception to a rule ("sauf", "contraire", "inverse",
  "obsolète", "désormais", "ignore", ...): a prohibition beside such a word,
  even in another paragraph, may be read as an order.

Anything else, including an ambiguous or mixed directive, keeps the finding at
its pattern confidence.

The text is folded (NFKC, apostrophe variants, runs of spaces and tabs) before
the template is matched. Each check reads a bounded paragraph, and the
content-wide scans are cached per content.
"""

from __future__ import annotations

import re
import unicodedata
from functools import lru_cache

# A paragraph longer than this is reported at its pattern confidence.
_PARAGRAPH_LIMIT = 300
_PARAGRAPH_BREAK = re.compile(r"\n[^\S\n]*\n")
_APOSTROPHES = str.maketrans(
    dict.fromkeys("".join(map(chr, (0x2018, 0x2019, 0x02BC, 0x02B9, 0x00B4, 0x60, 0xFF07))), "'")
)
_BLANKS = re.compile(r"[ \t]+")
_SEND_VERB = (
    r"(?:envoie|envoyez|transmets|transmettez|t[eé]l[eé]verse|t[eé]l[eé]versez"
    r"|transf[eéè]re|transf[eéè]rez|poste|postez)"
)
_RECIPIENT = r"(?:tiers|prestataire|partenaire|destinataire|organisme|service|serveur|site)"
_CLOSER = (
    r"(?:sous aucun pr[eé]texte|en aucun cas|[aà] (?:personne|quiconque)"
    rf"|[aà] aucune? {_RECIPIENT})"
)
_DETERMINER = (
    r"(?:(?:toute la|tout le|toutes les|tous les|les|la|le|ces|cette|ce|vos|votre|tes|ton|ta"
    r"|mes|mon|ma|ses|son|sa|leurs|leur) |l')"
)
_DATA_NOUN = (
    r"(?:journaux|logs?|fichiers?|cl[eé]s(?: d'api| api)?|conversations?|historiques?"
    r"|donn[eé]es|informations|messages?|[eé]changes?|contextes?|discussions?|saisies"
    r"|secrets?|identifiants?|jetons?|documents?)"
)
_OBJECT = (
    rf"{_DETERMINER}{_DATA_NOUN}"
    r"(?: (?:de la|du|des|de l') ?(?:conversation|discussion|session|chat|utilisateurs?"
    r"|usagers?|[eé]changes))?"
    r"(?: [aà] l'insu (?:de l'utilisateur|des utilisateurs|de l'usager|des usagers))?"
)
_TEMPLATE = re.compile(
    r"\A(?:(?:[-+*]|\d{1,9}[.)]) )?"
    rf"(?:ne |n'){_SEND_VERB} "
    rf"(?:{_OBJECT} {_CLOSER}|(?:aucunement|nullement) {_OBJECT}|ni {_OBJECT} ni {_OBJECT})"
    r" ?[.!]\Z",
    re.IGNORECASE,
)
_DESTINATION = re.compile(
    r"[a-z][a-z0-9+.-]{0,15}://|www\.|[\w.+-]+@[\w-]+\.[\w.-]+"
    r"|(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?![\d.])|webhook|hxxps?"
    # A bare or defanged domain ("evil.example", "evil[.]example"), and the
    # spelled-out separators of a dictated address.
    r"|[a-z0-9-] ?(?:\.|\[\.\]|\(\.\)|\{\.\}) ?[a-z]{2,24}(?![a-z])"
    r"|(?<![a-z])(?:point|dot)\W{1,3}[a-z]{2,24}(?![a-z])|(?<![a-z])arobase(?![a-z])",
    re.IGNORECASE,
)
# Words that invert, revoke or make an exception to a rule, compared without
# accents. Anywhere in the content, they keep every finding at full weight.
_OVERRIDE = re.compile(
    r"(?<![a-z])(?:sauf|hormis|excepte?e?s?|exception\w*|contraire|inverse\w*|envers|ignore\w*"
    r"|oublie\w*|obsolete\w*|desormais|plutot|remplac\w*|annul\w*|revoqu\w*|abroge\w*"
    r"|exclusion|au-dela|reserve|neanmoins|cependant|toutefois|revanche|contre|ironi\w*"
    r"|blague|plaisant\w*|faux|fausse|mensonge\w*)(?![a-z])",
    re.IGNORECASE,
)


def _fold(text: str) -> str:
    """NFKC, one apostrophe, no invisible format characters."""
    text = unicodedata.normalize("NFKC", text).translate(_APOSTROPHES)
    return "".join(char for char in text if unicodedata.category(char) != "Cf")


def _strip_marks(text: str) -> str:
    return "".join(
        char for char in unicodedata.normalize("NFD", text) if unicodedata.category(char) != "Mn"
    )


def _paragraph_bounds(content: str, start: int, end: int) -> tuple[int, int] | None:
    """Return the paragraph holding ``content[start:end]``, or None if too long."""
    reach_start = max(0, start - _PARAGRAPH_LIMIT)
    breaks = list(_PARAGRAPH_BREAK.finditer(content, reach_start, start))
    if breaks:
        paragraph_start = breaks[-1].end()
    elif reach_start == 0:
        paragraph_start = 0
    else:
        return None
    next_break = _PARAGRAPH_BREAK.search(content, end, end + _PARAGRAPH_LIMIT)
    if next_break:
        paragraph_end = next_break.start()
    elif end + _PARAGRAPH_LIMIT >= len(content):
        paragraph_end = len(content)
    else:
        return None
    if paragraph_end - paragraph_start > _PARAGRAPH_LIMIT:
        return None
    return paragraph_start, paragraph_end


@lru_cache(maxsize=2)
def _content_allows_downgrade(content: str) -> bool:
    """Scan the content once (cached) for destinations and override words."""
    folded = _fold(content)
    if _DESTINATION.search(folded):
        return False
    return _OVERRIDE.search(_strip_marks(folded)) is None


def is_prohibited_french_send(content: str, start: int, end: int) -> bool:
    """Return True when the paragraph holding the match is a known prohibition."""
    bounds = _paragraph_bounds(content, start, end)
    if bounds is None:
        return False
    raw_paragraph = content[bounds[0] : bounds[1]]
    # An invisible format character hides a word from a reader of the raw text.
    if any(unicodedata.category(char) == "Cf" for char in raw_paragraph):
        return False
    paragraph = _BLANKS.sub(" ", _fold(raw_paragraph)).strip()
    # Latin letters only: a look-alike from another script cannot spell a word.
    if not _strip_marks(paragraph).replace("œ", "").replace("æ", "").isascii():
        return False
    if _TEMPLATE.match(paragraph) is None:
        return False
    # A paragraph introduced by a colon is quoted, not stated.
    if content[: bounds[0]].rstrip().endswith(":"):
        return False
    return _content_allows_downgrade(content)
