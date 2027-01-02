"""SAML 2.0 Service Provider helpers.

Uses ``python3-saml`` (OneLogin's toolkit) for XML signing + assertion
validation. Only the SP-side of the flow is implemented: AuthnRequest
generation (HTTP-Redirect binding) and ACS assertion consumption
(HTTP-POST binding). There is no single logout: the SP metadata advertises
no ``SingleLogoutService``, because no route serves one (#1420).
"""

from __future__ import annotations

import base64
import hashlib
import re
import time
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

import httpx
import structlog
from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from onelogin.saml2.auth import OneLogin_Saml2_Auth
from onelogin.saml2.constants import OneLogin_Saml2_Constants
from onelogin.saml2.idp_metadata_parser import OneLogin_Saml2_IdPMetadataParser
from onelogin.saml2.settings import OneLogin_Saml2_Settings
from onelogin.saml2.utils import OneLogin_Saml2_Utils
from onelogin.saml2.xml_utils import OneLogin_Saml2_XML

from app.config import settings as app_settings
from app.core.auth.user_sync import ExternalAuthResult
from app.core.crypto import decrypt_dict
from app.core.redis_client import ANSWER_TIMEOUT_SECONDS, make_async_redis
from app.models.auth_provider import AuthProvider

logger = structlog.get_logger(__name__)

# How long a consumed Assertion's ID is remembered (#1335): until the
# NotOnOrAfter of its bearer SubjectConfirmationData, which ends the window
# in which it can be delivered (SAML profiles 4.1.4.5), plus python3-saml's
# allowed clock drift, so a replica whose clock runs behind cannot take it a
# second time. The profile requires that NotOnOrAfter; an Assertion without
# one is remembered for a day.
_REPLAY_DRIFT_SECONDS = 300
_REPLAY_FALLBACK_SECONDS = 24 * 3600


# The NameID formats a provider can ask its IdP for (``config.nameid_format``).
# Anything else stored there reads as ``emailAddress``, which is what every
# provider asked for before the choice existed.
NAMEID_FORMATS = {
    "emailAddress": OneLogin_Saml2_Constants.NAMEID_EMAIL_ADDRESS,
    "persistent": OneLogin_Saml2_Constants.NAMEID_PERSISTENT,
}

_PEM_CERT = re.compile(r"-----BEGIN CERTIFICATE-----(.*?)-----END CERTIFICATE-----", re.S)


class SAMLServiceError(Exception):
    """Raised on SAML configuration / network / validation failures.

    ``login_error`` is the reason code the login page is sent for a refused
    Response: an anonymous visitor gets the code only, never the message.
    ``idp_status`` holds the IdP's status codes (top level, then second
    level) when the Response itself reported a failure."""

    def __init__(
        self,
        message: str,
        *,
        login_error: str = "saml_assertion_rejected",
        idp_status: tuple[str, ...] = (),
    ) -> None:
        super().__init__(message)
        self.login_error = login_error
        self.idp_status = idp_status


class SAMLAutomaticSignInError(SAMLServiceError):
    """A step-up answered by an automatic sign-in (``AUTOMATIC_SIGN_IN_CLASSES``).
    ``authn_context`` is that class."""

    def __init__(self, authn_context: str) -> None:
        super().__init__(
            "SAML response rejected: the identity provider signed the user in "
            f"automatically (authentication context {authn_context})"
        )
        self.authn_context = authn_context


@dataclass
class SAMLConfig:
    # IdP
    idp_entity_id: str
    idp_sso_url: str
    idp_slo_url: str | None
    idp_x509_cert: str
    # SP
    sp_entity_id: str
    sp_acs_url: str
    sp_x509_cert: str | None  # optional — only needed for signed requests
    sp_private_key: str | None
    # Claim mapping (attribute names as sent by IdP)
    attr_username: str
    attr_email: str
    attr_display_name: str
    attr_groups: str
    # Optional metadata URL for auto-refreshing IdP config (not yet used)
    idp_metadata_url: str | None
    # A key of ``NAMEID_FORMATS``: the NameID format asked of the IdP.
    nameid_format: str = "emailAddress"

    @classmethod
    def from_provider(cls, provider: AuthProvider, base_url: str) -> SAMLConfig:
        cfg = provider.config or {}
        secrets_data = (
            decrypt_dict(provider.secrets_encrypted) if provider.secrets_encrypted else {}
        )

        sp_entity_id = (
            str(cfg.get("sp_entity_id") or "").strip()
            or f"{base_url.rstrip('/')}/saml/{provider.id}"
        )
        sp_acs_url = f"{base_url.rstrip('/')}/api/v1/auth/{provider.id}/callback"

        idp_entity_id = str(cfg.get("idp_entity_id") or "").strip()
        idp_sso_url = str(cfg.get("idp_sso_url") or "").strip()
        idp_x509_cert = str(cfg.get("idp_x509_cert") or "").strip()
        if not idp_entity_id or not idp_sso_url or not idp_x509_cert:
            raise SAMLServiceError(
                "config.idp_entity_id, config.idp_sso_url, and config.idp_x509_cert are required"
            )

        return cls(
            idp_entity_id=idp_entity_id,
            idp_sso_url=idp_sso_url,
            idp_slo_url=str(cfg.get("idp_slo_url") or "").strip() or None,
            idp_x509_cert=idp_x509_cert,
            sp_entity_id=sp_entity_id,
            sp_acs_url=sp_acs_url,
            sp_x509_cert=str(cfg.get("sp_x509_cert") or "").strip() or None,
            sp_private_key=str(secrets_data.get("sp_private_key") or "").strip() or None,
            attr_username=str(cfg.get("attr_username") or "NameID"),
            attr_email=str(cfg.get("attr_email") or "email"),
            attr_display_name=str(cfg.get("attr_display_name") or "displayName"),
            attr_groups=str(cfg.get("attr_groups") or "groups"),
            idp_metadata_url=str(cfg.get("idp_metadata_url") or "").strip() or None,
            nameid_format=(
                "persistent" if cfg.get("nameid_format") == "persistent" else "emailAddress"
            ),
        )


def parse_certificates(value: str) -> list[x509.Certificate]:
    """Every certificate in a certificate field: one or more PEM blocks, or
    one bare base64 body. Raises ``SAMLServiceError`` naming the block that
    does not load, and refuses anything around the blocks, so that a damaged
    second block is not silently left untrusted."""
    text = value.strip()
    if "-----" in text:
        bodies = _PEM_CERT.findall(text)
        if not bodies or _PEM_CERT.sub("", text).strip():
            raise SAMLServiceError(
                "expected only complete '-----BEGIN CERTIFICATE-----' ... "
                "'-----END CERTIFICATE-----' blocks"
            )
    else:
        bodies = [text]
    certs = []
    for number, body in enumerate(bodies, 1):
        try:
            der = base64.b64decode("".join(body.split()), validate=True)
            certs.append(x509.load_der_x509_certificate(der))
        except (ValueError, x509.InvalidVersion):
            raise SAMLServiceError(
                f"certificate {number} of {len(bodies)} is not a valid X.509 certificate"
            ) from None
    return certs


def _fingerprint(der: bytes) -> str:
    return hashlib.sha256(der).digest().hex(":").upper()


def _sp_pair_matches(cert: str, key: str) -> bool:
    """True when ``key`` is the RSA private key of ``cert``, in any of the
    forms python3-saml accepts. Only then can we decrypt what an IdP encrypts
    to ``cert``."""
    try:
        public = x509.load_pem_x509_certificate(
            OneLogin_Saml2_Utils.format_cert(cert).encode()
        ).public_key()
        private = serialization.load_pem_private_key(
            OneLogin_Saml2_Utils.format_private_key(key).encode(), password=None
        )
        return (
            isinstance(private, rsa.RSAPrivateKey)
            and isinstance(public, rsa.RSAPublicKey)
            and private.public_key().public_numbers() == public.public_numbers()
        )
    except (ValueError, TypeError, UnsupportedAlgorithm, x509.InvalidVersion):
        return False


def check_saml_settings(
    config: dict[str, Any],
    secrets: dict[str, Any] | None,
    *,
    old_config: dict[str, Any] | None = None,
    old_secrets_encrypted: bytes | None = None,
) -> None:
    """Refuse, at save, settings that could only fail at sign-in.

    Only what this save changes is checked, so a provider saved before these
    checks existed can still be edited. ``secrets`` is None when the save
    leaves the stored ones alone."""
    old = old_config or {}

    def _text(source: dict[str, Any], key: str) -> str:
        return str(source.get(key) or "").strip()

    idp_cert = _text(config, "idp_x509_cert")
    if idp_cert and idp_cert != _text(old, "idp_x509_cert"):
        try:
            parse_certificates(idp_cert)
        except SAMLServiceError as exc:
            raise SAMLServiceError(f"IdP signing certificate: {exc}") from None

    nameid_format = config.get("nameid_format")
    if nameid_format != old.get("nameid_format") and nameid_format not in (
        None,
        "",
        *NAMEID_FORMATS,
    ):
        raise SAMLServiceError(f"nameid_format must be one of {', '.join(NAMEID_FORMATS)}")

    sp_cert = _text(config, "sp_x509_cert")
    if not sp_cert or (sp_cert == _text(old, "sp_x509_cert") and secrets is None):
        return
    try:
        if len(parse_certificates(sp_cert)) != 1:
            raise SAMLServiceError("expected exactly one certificate")
    except SAMLServiceError as exc:
        raise SAMLServiceError(f"SP certificate: {exc}") from None
    if secrets is None:
        try:
            secrets = decrypt_dict(old_secrets_encrypted) if old_secrets_encrypted else {}
        except ValueError:
            return
    key = _text(secrets, "sp_private_key")
    if key and not _sp_pair_matches(sp_cert, key):
        raise SAMLServiceError(
            "SP private key is not the unencrypted RSA private key of the SP certificate"
        )


def _idp_certs(value: str) -> dict[str, Any]:
    """The IdP signing certificate settings. Several PEM blocks are all
    trusted for signatures (an IdP key rollover); a single value is passed
    through as it was entered."""
    blocks = [m.group(0) for m in _PEM_CERT.finditer(value)]
    if len(blocks) < 2:
        return {"x509cert": value}
    return {"x509cert": blocks[0], "x509certMulti": {"signing": blocks}}


def _settings_dict(cfg: SAMLConfig, *, require_password: bool = False) -> dict[str, Any]:
    return {
        "strict": True,
        "debug": False,
        "sp": {
            "entityId": cfg.sp_entity_id,
            "assertionConsumerService": {
                "url": cfg.sp_acs_url,
                "binding": "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST",
            },
            # No ``singleLogoutService`` (#1420): SpatiumDDI serves no single
            # logout endpoint, and the SP metadata is built from these
            # settings, so advertising one sent every IdP's LogoutRequests to
            # a 404 and left the user's SpatiumDDI session standing.
            "NameIDFormat": NAMEID_FORMATS[cfg.nameid_format],
            "x509cert": cfg.sp_x509_cert or "",
            "privateKey": cfg.sp_private_key or "",
        },
        "idp": {
            "entityId": cfg.idp_entity_id,
            "singleSignOnService": {
                "url": cfg.idp_sso_url,
                "binding": "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect",
            },
            "singleLogoutService": {
                "url": cfg.idp_slo_url or "",
                "binding": "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect",
            },
            **_idp_certs(cfg.idp_x509_cert),
        },
        "security": {
            "authnRequestsSigned": False,
            "wantAssertionsSigned": True,
            "wantMessagesSigned": False,
            "wantNameId": True,
            "wantAttributeStatement": False,
            # A sign-in asks for no authentication context. python3-saml's
            # default demands PasswordProtectedTransport exactly, which an IdP
            # that signs the user in with MFA, Kerberos or a certificate
            # refuses. The MFA-enrolment step-up (#1354) still demands it, so
            # that the IdP asks the person for their password again instead of
            # answering from the machine's own sign-in.
            "requestedAuthnContext": require_password,
        },
    }


def _request_data(host: str, path: str, query: str = "", post: dict | None = None) -> dict:
    """Shape the dict python3-saml expects from the request.

    ``host`` should include the scheme prefix (we pass this in explicitly so
    reverse-proxy headers don't break signature validation)."""
    is_https = host.startswith("https://")
    server_name = host.removeprefix("http://").removeprefix("https://").rstrip("/")
    # Strip a trailing port from the "server name" since python3-saml expects
    # it separately; but for our purposes passing it all in server_name is
    # safer because proxy / dev environments vary.
    return {
        "https": "on" if is_https else "off",
        "http_host": server_name,
        "server_port": "443" if is_https else "80",
        "script_name": path,
        "get_data": {},
        "post_data": post or {},
        "query_string": query,
    }


def build_authorize_url(
    cfg: SAMLConfig, base_url: str, relay_state: str, *, force_authn: bool = False
) -> tuple[str, str]:
    """Returns the IdP's SSO URL (HTTP-Redirect binding) with a SAMLRequest
    parameter, and that AuthnRequest's ID. ``relay_state`` is the CSRF-like
    token we round-trip; the ID is what the Response must answer (#1335).
    ``force_authn`` sets ``ForceAuthn="true"`` for the MFA-enrolment step-up
    (#1354): the IdP must authenticate the user again, not reuse its session,
    and is asked to do so with a password."""
    settings = OneLogin_Saml2_Settings(
        _settings_dict(cfg, require_password=force_authn), sp_validation_only=False
    )
    saml_auth = OneLogin_Saml2_Auth(
        _request_data(base_url, "/api/v1/auth/authorize"), old_settings=settings
    )
    url = saml_auth.login(return_to=relay_state, force_authn=force_authn)
    return url, saml_auth.get_last_request_id()


@dataclass
class SAMLConsumeResult:
    result: ExternalAuthResult
    relay_state: str | None
    attributes: dict[str, Any]
    # The Assertion's ID and its bearer SubjectConfirmationData's NotOnOrAfter
    # (epoch seconds), for ``claim_assertion``.
    assertion_id: str = ""
    not_on_or_after: int | None = None
    # When the IdP says the user authenticated (epoch seconds), or None.
    authn_instant: int | None = None

    def replay_window_seconds(self, now: float | None = None) -> int:
        """How long this Assertion's ID must be remembered (see
        ``_REPLAY_DRIFT_SECONDS``)."""
        if self.not_on_or_after is None:
            return _REPLAY_FALLBACK_SECONDS
        remaining = self.not_on_or_after - int(time.time() if now is None else now)
        return max(remaining, 0) + _REPLAY_DRIFT_SECONDS


#: How far before a step-up flow started an ``AuthnInstant`` may fall, for
#: clock skew between this server and the IdP.
AUTHN_INSTANT_LEEWAY_SECONDS = 30


_STATUS_NO_AUTHN_CONTEXT = "urn:oasis:names:tc:SAML:2.0:status:NoAuthnContext"


def is_no_authn_context(exc: SAMLServiceError) -> bool:
    """True when the IdP answered that it cannot authenticate the user the way
    the request asked (``NoAuthnContext``, at either status level)."""
    return _STATUS_NO_AUTHN_CONTEXT in exc.idp_status


#: Authentication context classes that say the user did nothing at this
#: sign-in, so they cannot answer the MFA-enrolment step-up. Compared exactly.
#: A class that does not say (absent, ``unspecified``, an IdP's own URI) and the
#: certificate and smart-card classes (which may take a PIN) are accepted.
AUTOMATIC_SIGN_IN_CLASSES = frozenset(
    {
        # A ticket from signing in to the machine (SAML authn context 3.4.3),
        # and what AD FS and Entra ID name for Windows integrated sign-in.
        OneLogin_Saml2_Constants.AC_KERBEROS,
        "urn:federation:authentication:windows",
        # A session from earlier, and the client's address alone.
        "urn:oasis:names:tc:SAML:2.0:ac:classes:PreviousSession",
        "urn:oasis:names:tc:SAML:2.0:ac:classes:InternetProtocol",
    }
)


def _automatic_class(saml_auth: OneLogin_Saml2_Auth) -> str | None:
    """The first of ``AUTOMATIC_SIGN_IN_CLASSES`` that any AuthnStatement of
    the Assertion names, or None. python3-saml collects these from the Assertion
    it validated as signed, after decrypting it when it was encrypted."""
    for value in saml_auth.get_last_authn_contexts():
        class_ref = str(value or "").strip()
        if class_ref in AUTOMATIC_SIGN_IN_CLASSES:
            return class_ref
    return None


def _authn_instant(saml_auth: OneLogin_Saml2_Auth) -> int | None:
    """The signed Assertion's ``AuthnStatement/@AuthnInstant`` as epoch
    seconds. Read from the Response's own direct-child Assertion, which
    python3-saml has just validated as the only one (and as signed)."""
    xml = saml_auth.get_last_response_xml()
    if not xml:
        return None
    try:
        doc = OneLogin_Saml2_XML.to_etree(xml)
        found = OneLogin_Saml2_XML.query(
            doc, "/samlp:Response/saml:Assertion/saml:AuthnStatement/@AuthnInstant"
        )
        if len(found) != 1:
            return None
        return int(OneLogin_Saml2_Utils.parse_SAML_to_time(str(found[0])))
    except Exception:  # noqa: BLE001 — unreadable means "no instant", which fails closed
        return None


def _idp_failure_status(saml_auth: OneLogin_Saml2_Auth) -> tuple[str, ...]:
    """The Response's StatusCode values, outermost first, when it reports a
    failure; empty for a successful one or one that cannot be read. For the
    log and the audit row only: nothing is decided on these values."""
    xml = saml_auth.get_last_response_xml()
    if not xml:
        return ()
    try:
        doc = OneLogin_Saml2_XML.to_etree(xml)
        path = "/samlp:Response/samlp:Status/samlp:StatusCode"
        codes = [
            str(value)[:200]
            for xpath in (path, f"{path}/samlp:StatusCode")
            for value in OneLogin_Saml2_XML.query(doc, f"{xpath}/@Value")[:1]
        ]
    except Exception:  # noqa: BLE001 — diagnostics only
        return ()
    if not codes or codes[0] == OneLogin_Saml2_Constants.STATUS_SUCCESS:
        return ()
    return tuple(codes)


def consume_assertion(
    cfg: SAMLConfig,
    base_url: str,
    post_data: dict,
    *,
    request_id: str | None = None,
    fresh_since: int | None = None,
) -> SAMLConsumeResult:
    """Validate a signed SAML Response and extract claims.

    ``post_data`` is the form body from the ACS POST (``SAMLResponse`` +
    optional ``RelayState``). ``base_url`` is the one ``cfg`` was built from,
    so ``cfg.sp_acs_url`` already carries it. ``request_id`` is the ID of the
    AuthnRequest this sign-in sent: when given, the Response must answer it
    (#1335). ``fresh_since`` (epoch seconds) makes this the verification half
    of the MFA-enrolment step-up (#1354): the Assertion's ``AuthnInstant`` must
    be no earlier than that instant (less the skew leeway) and not in the
    future, and one with no ``AuthnInstant`` is refused. An IdP that ignored
    ``ForceAuthn`` and vouched for its old session proves nothing new. Nor does
    one that signed the user in without their doing anything: such a class
    raises ``SAMLAutomaticSignInError``.
    """
    # Validate the Response as received at ``cfg.sp_acs_url`` (#1335): the ACS
    # the metadata and every AuthnRequest advertise, and the route the IdP
    # posts to. Strict mode checks the Response's ``Destination`` and its
    # bearer ``Recipient`` against this URL, and a conforming IdP sets both to
    # the advertised ACS, so any other URL here refuses every sign-in. The ACS
    # is split as a whole, so a base URL's path prefix stays in the path.
    acs = urlsplit(cfg.sp_acs_url)
    try:
        settings = OneLogin_Saml2_Settings(_settings_dict(cfg), sp_validation_only=False)
        saml_auth = OneLogin_Saml2_Auth(
            _request_data(f"{acs.scheme}://{acs.netloc}", acs.path, post=post_data),
            old_settings=settings,
        )
        saml_auth.process_response(request_id=request_id)
    except Exception as exc:  # noqa: BLE001 — python3-saml raises plain Exception
        # Not every refusal lands in get_errors(): an Assertion that does not
        # decrypt, or has no NameID, raises instead.
        raise SAMLServiceError(
            f"SAML response rejected: it could not be read: {exc}",
            login_error="saml_response_unreadable",
        ) from exc

    errors = saml_auth.get_errors()
    if errors:
        reason = saml_auth.get_last_error_reason() or ", ".join(errors)
        status = _idp_failure_status(saml_auth)
        if status:
            # python3-saml names the second-level code only when the IdP
            # sends no StatusMessage, and it is the one that says why.
            raise SAMLServiceError(
                f"SAML response rejected: {reason} (IdP status: {' / '.join(status)})",
                login_error="saml_idp_refused",
                idp_status=status,
            )
        raise SAMLServiceError(f"SAML response rejected: {reason}")
    # python3-saml refuses an InResponseTo that names another request, but
    # lets a Response without one through. A Response to this sign-in's
    # AuthnRequest MUST carry it (SAML core 3.2.2), so one without it answers
    # nothing this sign-in asked (#1335).
    if request_id is not None and saml_auth.get_last_response_in_response_to() != request_id:
        raise SAMLServiceError(
            "SAML response rejected: it has no InResponseTo, so it does not answer "
            f"this sign-in's AuthnRequest {request_id}"
        )
    if not saml_auth.is_authenticated():
        raise SAMLServiceError("SAML response did not authenticate the user")

    authn_instant = _authn_instant(saml_auth)
    if fresh_since is not None:
        if authn_instant is None:
            raise SAMLServiceError(
                "SAML response rejected: the assertion has no AuthnInstant, so it "
                "proves no fresh sign-in"
            )
        if authn_instant < fresh_since - AUTHN_INSTANT_LEEWAY_SECONDS:
            raise SAMLServiceError(
                "SAML response rejected: the assertion's AuthnInstant predates this "
                "re-authentication"
            )
        if authn_instant > int(time.time()) + AUTHN_INSTANT_LEEWAY_SECONDS:
            raise SAMLServiceError(
                "SAML response rejected: the assertion's AuthnInstant is in the future"
            )
        automatic = _automatic_class(saml_auth)
        if automatic is not None:
            raise SAMLAutomaticSignInError(automatic)

    attrs = saml_auth.get_attributes() or {}
    name_id = saml_auth.get_nameid() or ""
    # The NameID is the account's key at this provider (#1235), and a
    # transient one is new on every sign-in: the first would create an
    # account that every later sign-in is refused, as its username is taken
    # and an account is never adopted by username. Refuse it up front, with
    # the setting that fixes it.
    if saml_auth.get_nameid_format() == OneLogin_Saml2_Constants.NAMEID_TRANSIENT:
        raise SAMLServiceError(
            "the IdP sent a transient NameID, which changes on every sign-in and "
            "cannot identify an account; configure it to release a persistent or "
            "emailAddress NameID"
        )
    session_index = saml_auth.get_session_index() or ""

    def _first(name: str) -> str | None:
        val = attrs.get(name)
        if val is None:
            return None
        if isinstance(val, list):
            return str(val[0]) if val else None
        return str(val)

    def _all(name: str) -> list[str]:
        val = attrs.get(name)
        if val is None:
            return []
        if isinstance(val, list):
            return [str(v) for v in val]
        return [str(val)]

    # NameID usually acts as username + external_id simultaneously; when the
    # IdP ships an explicit attribute we prefer it for username.
    username = _first(cfg.attr_username) or name_id
    email = _first(cfg.attr_email)
    display_name = _first(cfg.attr_display_name)
    groups = _all(cfg.attr_groups)

    external_id = name_id or username
    return SAMLConsumeResult(
        result=ExternalAuthResult(
            external_id=str(external_id),
            username=str(username).strip(),
            email=email,
            display_name=display_name,
            groups=groups,
        ),
        relay_state=post_data.get("RelayState"),
        attributes={
            "name_id": name_id,
            "session_index": session_index,
            "raw": attrs,
        },
        assertion_id=saml_auth.get_last_assertion_id() or "",
        not_on_or_after=saml_auth.get_last_assertion_not_on_or_after(),
        authn_instant=authn_instant,
    )


async def claim_assertion(consumed: SAMLConsumeResult) -> bool:
    """Spend a validated Assertion (#1335). True on its first use, so the
    sign-in may proceed; False when it has signed someone in before, which
    is a replay the caller must refuse. A bearer Assertion is single-use
    (SAML profiles 4.1.4.5).

    The same Redis claim as ``auth_throttle.mfa_challenge_consume``, which
    makes an MFA challenge single-use: ``SET key 1 EX ttl NX`` is atomic, so
    of two concurrent deliveries exactly one wins, and the key expires by
    itself once the Assertion could not be delivered anyway. Like that guard
    it fails open when Redis is unreachable. The Response is still bound to
    this sign-in's own AuthnRequest by ``consume_assertion``, so replaying it
    then also takes the browser's own HttpOnly flow cookie, and a holder of
    that already holds the sign-in."""
    if not consumed.assertion_id:
        return False  # the schema requires an ID; a strict parse never gets here
    key = f"saml_assertion:{consumed.assertion_id}:used"
    try:
        r = make_async_redis(
            app_settings.redis_url, socket_connect_timeout=2, socket_timeout=ANSWER_TIMEOUT_SECONDS
        )
        try:
            return bool(await r.set(key, "1", ex=consumed.replay_window_seconds(), nx=True))
        finally:
            await r.aclose()
    except Exception as exc:  # noqa: BLE001 — never block sign-in on a Redis blip
        logger.warning("saml_replay_guard_redis_unavailable", error=str(exc))
        return True


def sp_metadata_xml(cfg: SAMLConfig) -> str:
    data = _settings_dict(cfg)
    # No validUntil: python3-saml's default is two days out, and an IdP that
    # loaded a saved copy stops knowing this application after that.
    data["security"]["metadataValidUntil"] = ""
    # Offer the SP certificate for encryption too, when we hold its key. In
    # the metadata only: the ACS settings keep accepting an unencrypted
    # Assertion, from an IdP that does not encrypt.
    if cfg.sp_x509_cert and cfg.sp_private_key:
        if _sp_pair_matches(cfg.sp_x509_cert, cfg.sp_private_key):
            data["security"]["wantAssertionsEncrypted"] = True
        else:
            logger.warning("saml_sp_key_does_not_match_certificate", entity_id=cfg.sp_entity_id)
    try:
        settings = OneLogin_Saml2_Settings(data, sp_validation_only=True)
        metadata = settings.get_sp_metadata()
        errors = settings.validate_metadata(metadata)
    except Exception as exc:  # noqa: BLE001 — python3-saml raises plain Exception
        logger.warning("saml_sp_metadata_build_failed", error=str(exc))
        raise SAMLServiceError(
            "SP metadata could not be built; check the provider's SP settings"
        ) from exc
    if errors:
        raise SAMLServiceError(f"SP metadata invalid: {errors}")
    return metadata.decode() if isinstance(metadata, bytes) else metadata


def _idp_entity(xml: bytes, wanted: str) -> bytes:
    """The one identity provider's EntityDescriptor in ``xml`` that "Test"
    reports: the configured entity ID's, or the only one there is. A
    federation aggregate lists many, and the first is rarely the right one."""
    root = OneLogin_Saml2_XML.to_etree(xml)
    found = OneLogin_Saml2_XML.query(root, "//md:EntityDescriptor[md:IDPSSODescriptor]")
    if not found:
        raise SAMLServiceError("the metadata lists no identity provider")
    if wanted:
        # Compared here, not in the XPath: an entity ID may hold quotes.
        matching = [e for e in found if e.get("entityID") == wanted]
        if not matching:
            raise SAMLServiceError(
                f"the configured IdP entity ID {wanted!r} is not in this metadata "
                f"({len(found)} identity provider(s) listed)"
            )
        return OneLogin_Saml2_XML.to_string(matching[0])
    if len(found) > 1:
        raise SAMLServiceError(
            f"the metadata lists {len(found)} identity providers; set the IdP entity ID "
            "to the one to use"
        )
    return OneLogin_Saml2_XML.to_string(found[0])


async def probe_metadata(provider: AuthProvider, base_url: str) -> dict[str, Any]:
    """Admin "test" probe: fetch and parse the IdP metadata URL (if given)
    and report what we discovered."""
    cfg_src = provider.config or {}
    metadata_url = str(cfg_src.get("idp_metadata_url") or "").strip()

    if metadata_url:
        try:
            async with httpx.AsyncClient(timeout=10) as client:
                r = await client.get(metadata_url)
                r.raise_for_status()
                xml = r.content
        except httpx.HTTPError as exc:
            return {"ok": False, "message": f"metadata fetch failed: {exc}", "details": {}}

        try:
            entity = _idp_entity(xml, str(cfg_src.get("idp_entity_id") or "").strip())
            parsed = OneLogin_Saml2_IdPMetadataParser.parse(entity)
            idp = (parsed or {}).get("idp") or {}
            # One certificate comes back as ``x509cert``, several (or a
            # separate encryption one) as ``x509certMulti``.
            certs = (idp.get("x509certMulti") or {}).get("signing") or (
                [idp["x509cert"]] if idp.get("x509cert") else []
            )
            fingerprints = [_fingerprint(base64.b64decode(c)) for c in certs]
        except SAMLServiceError as exc:
            return {"ok": False, "message": str(exc), "details": {}}
        except Exception as exc:  # noqa: BLE001 — python3-saml raises plain Exception
            return {
                "ok": False,
                "message": f"metadata parse failed: {exc}",
                "details": {},
            }

        sso = idp.get("singleSignOnService") or {}
        slo = idp.get("singleLogoutService") or {}
        return {
            "ok": True,
            "message": "metadata OK",
            "details": {
                "idp_entity_id": idp.get("entityId"),
                "idp_sso_url": sso.get("url") if isinstance(sso, dict) else None,
                "idp_slo_url": slo.get("url") if isinstance(slo, dict) else None,
                "idp_cert_fingerprint_prefix": certs[0][:60] if certs else "",
                "idp_signing_cert_sha256": fingerprints,
            },
        }

    # No metadata URL — validate the manually-entered IdP fields.
    try:
        cfg = SAMLConfig.from_provider(provider, base_url)
    except SAMLServiceError as exc:
        return {"ok": False, "message": str(exc), "details": {}}
    try:
        certs = parse_certificates(cfg.idp_x509_cert)
    except SAMLServiceError as exc:
        return {"ok": False, "message": f"IdP signing certificate: {exc}", "details": {}}
    if (
        cfg.sp_x509_cert
        and cfg.sp_private_key
        and not _sp_pair_matches(cfg.sp_x509_cert, cfg.sp_private_key)
    ):
        return {
            "ok": False,
            "message": "SP private key is not the key of the SP certificate",
            "details": {},
        }
    # Try to instantiate settings — catches malformed URLs etc.
    try:
        OneLogin_Saml2_Settings(_settings_dict(cfg), sp_validation_only=False)
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "message": f"settings invalid: {exc}", "details": {}}
    details = {
        "idp_entity_id": cfg.idp_entity_id,
        "idp_sso_url": cfg.idp_sso_url,
        "idp_signing_cert_sha256": [
            _fingerprint(c.public_bytes(serialization.Encoding.DER)) for c in certs
        ],
    }
    # Our two addresses carry the provider's id, which one that is not saved
    # yet does not have (#6772): name none, apart from an entity ID typed in.
    if provider.id is not None:
        details["sp_acs_url"] = cfg.sp_acs_url
    if provider.id is not None or str(cfg_src.get("sp_entity_id") or "").strip():
        details["sp_entity_id"] = cfg.sp_entity_id
    return {"ok": True, "message": "manual config parses", "details": details}


def decode_saml_response_for_debug(raw: str) -> str:
    """Helper for test scaffolding: decode base64 SAMLResponse form value."""
    return base64.b64decode(raw).decode("utf-8", errors="replace")


def now_ts() -> int:
    return int(time.time())
