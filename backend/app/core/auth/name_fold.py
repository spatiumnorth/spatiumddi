"""One form for a name whose upper and lower case do not matter.

RADIUS and TACACS+ return no identifier of their own, so the product keys a
person on the name typed at the sign-in form, and a directory such as Active
Directory takes that name in any letter case. Standard library only:
the sign-in throttle imports this too.
"""

from __future__ import annotations

import unicodedata

#: Provider types whose external id is ``<provider id>:<typed name>``. LDAP,
#: OIDC and SAML key on what the directory returns (DN, ``sub``, NameID), which
#: is compared exactly.
NAME_KEYED_TYPES = ("radius", "tacacs")


def fold_name(value: str) -> str:
    """Canonical caseless form: two spellings differing only in letter case,
    or in how an accented letter is encoded, give the same result."""
    return unicodedata.normalize("NFC", unicodedata.normalize("NFD", value).casefold())


def same_external_id(provider_type: str, one: str, other: str) -> bool:
    """Whether two external ids of a provider of ``provider_type`` name the
    same subject."""
    if provider_type in NAME_KEYED_TYPES:
        return fold_name(one) == fold_name(other)
    return one == other
