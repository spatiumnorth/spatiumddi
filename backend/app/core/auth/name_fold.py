"""Which names differ only in upper and lower case.

RADIUS and TACACS+ return no identifier of their own, so the product keys a
person on the name typed at the sign-in form, and a directory such as Active
Directory takes that name in any letter case. Two questions are asked of a
name, and they are answered differently on purpose: whether two spellings are
one person (``person_key``, narrow: a wrong yes signs one person in as
another) and whether a new account may take it (``taken_key``, wide: a wrong
yes only refuses). Standard library only: the sign-in throttle imports this
too.
"""

from __future__ import annotations

import unicodedata

#: Provider types whose external id is ``<provider id>:<typed name>``. LDAP,
#: OIDC and SAML key on what the directory returns (DN, ``sub``, NameID), which
#: is compared exactly.
NAME_KEYED_TYPES = ("radius", "tacacs")


def person_key(value: str) -> str:
    """Equal for two spellings of one person: they differ only in letter case,
    one letter for one letter, or in how an accented letter is encoded.

    No letter becomes two (``ß`` is not ``ss``), and a letter with its own
    small form keeps it (dotless ``ı`` is not ``i``). The Greek final sigma is
    the one extra pair: upper case has a single sigma for both.
    """
    lowered = "".join(
        low if len(low := char.lower()) == 1 else char
        for char in unicodedata.normalize("NFC", value)
    )
    return unicodedata.normalize("NFC", lowered.replace("\u03c2", "\u03c3"))


def taken_key(value: str) -> str:
    """Equal for any two names that some upper / lower casing makes alike,
    ``ß`` and ``ss`` or ``ı`` and ``i`` included. Never decides who signs in as
    whom: only that a new account must not take the name, and which names share
    a sign-in budget. Two names with one ``person_key`` have one of these.
    """
    upper = unicodedata.normalize("NFD", value).upper()
    folded = unicodedata.normalize("NFD", upper.casefold()).replace("i\u0307", "i")
    return unicodedata.normalize("NFC", folded)


def same_external_id(provider_type: str, one: str, other: str) -> bool:
    """Whether two external ids of a provider of ``provider_type`` name the
    same subject."""
    if provider_type in NAME_KEYED_TYPES:
        return person_key(one) == person_key(other)
    return one == other
