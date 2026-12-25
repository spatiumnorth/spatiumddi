"""SAML sign-in with a Shibboleth IdP at its default settings (#6285).

What the IdP does by default, and what it does during a key rollover, against
the real ACS with strict validation on: it encrypts the Assertion to the key
the SP metadata offers, signs with whichever of two keys is current, may only
offer a persistent NameID, and reports why it refuses in a second-level status
code. The Responses here are signed (and encrypted) with throwaway keys, so
python3-saml's checks run for real.

The last section pins what must not change for a provider configured before
this: its AuthnRequest asks for the same NameID format, byte for byte.
"""

from __future__ import annotations

import base64
import re
import uuid
from datetime import UTC, datetime, timedelta
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest
import xmlsec
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from httpx import AsyncClient, Response
from lxml import etree
from onelogin.saml2.utils import OneLogin_Saml2_Utils
from onelogin.saml2.xml_utils import OneLogin_Saml2_XML
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.auth import saml as saml_module
from app.core.crypto import encrypt_dict
from app.core.security import create_access_token, hash_password
from app.models.audit import AuditLog
from app.models.auth import User
from app.models.auth_provider import AuthProvider
from tests.test_mfa_enrol_reauth_1354 import _account, _flow_cookie
from tests.test_saml_acs import (
    _ASSERTION,
    _RESPONSE,
    IDP_CERT,
    IDP_ENTITY_ID,
    IDP_KEY,
    NAME_ID,
    _deliver,
    _idp_signing_pair,
    _rejection,
    _saml_provider,
    _start_sign_in,
)

pytestmark = pytest.mark.asyncio

SP_KEY, SP_CERT = _idp_signing_pair()
OTHER_KEY, OTHER_CERT = _idp_signing_pair()
NEW_KEY, NEW_CERT = _idp_signing_pair()

_EMAIL = "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress"
_PERSISTENT = "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent"
_STAMP = "%Y-%m-%dT%H:%M:%SZ"


def _encrypted(assertion: bytes, cert_pem: str) -> str:
    """``assertion`` as the ``EncryptedAssertion`` an IdP sends: AES-128 with
    the session key wrapped to ``cert_pem`` (RSA-OAEP)."""
    root = etree.fromstring(assertion)
    wrapper = etree.Element(
        "{urn:oasis:names:tc:SAML:2.0:assertion}EncryptedAssertion",
        nsmap={"saml": "urn:oasis:names:tc:SAML:2.0:assertion"},
    )
    wrapper.append(root)
    manager = xmlsec.KeysManager()
    manager.add_key(xmlsec.Key.from_memory(cert_pem, xmlsec.KeyFormat.CERT_PEM))
    data = xmlsec.template.encrypted_data_create(
        wrapper, xmlsec.Transform.AES128, type=xmlsec.EncryptionType.ELEMENT, ns="xenc"
    )
    xmlsec.template.encrypted_data_ensure_cipher_value(data)
    info = xmlsec.template.encrypted_data_ensure_key_info(data, ns="ds")
    key = xmlsec.template.add_encrypted_key(info, xmlsec.Transform.RSA_OAEP)
    xmlsec.template.encrypted_data_ensure_cipher_value(key)
    context = xmlsec.EncryptionContext(manager)
    context.key = xmlsec.Key.generate(xmlsec.KeyData.AES, 128, xmlsec.KeyDataType.SESSION)
    context.encrypt_xml(data, root)
    return etree.tostring(wrapper).decode()


def _response(
    flow: dict[str, str],
    *,
    signing: tuple[str, str] = (IDP_KEY, IDP_CERT),
    sign: bool = True,
    encrypt_to: str | None = None,
    name_id_format: str = _EMAIL,
    name_id: str = NAME_ID,
    drop_name_id: bool = False,
    status: tuple[str, str] | None = None,
) -> str:
    now = datetime.now(UTC)
    fields = {
        "issuer": IDP_ENTITY_ID,
        "name_id": name_id,
        "destination": flow["request_acs"],
        "in_response_to": f' InResponseTo="{flow["request_id"]}"',
        "audience": flow["sp_entity_id"],
        "now": now.strftime(_STAMP),
        "earlier": (now - timedelta(minutes=1)).strftime(_STAMP),
        "later": (now + timedelta(minutes=5)).strftime(_STAMP),
    }
    text = _ASSERTION.replace(_EMAIL, name_id_format)
    if drop_name_id:
        text, count = re.subn(r"<saml:NameID .*?</saml:NameID>", "", text)
        assert count == 1
    assertion = text.format(
        assertion_id=OneLogin_Saml2_Utils.generate_unique_id(),
        session_index=OneLogin_Saml2_Utils.generate_unique_id(),
        **fields,
    ).encode()
    if sign:
        assertion = OneLogin_Saml2_Utils.add_sign(assertion.decode(), *signing)
    body = _encrypted(assertion, encrypt_to) if encrypt_to else assertion.decode()
    response = _RESPONSE.format(
        response_id=OneLogin_Saml2_Utils.generate_unique_id(), assertion=body, **fields
    )
    if status:
        top, second = status
        prefix = "urn:oasis:names:tc:SAML:2.0:status:"
        response = response.replace(body, "").replace(
            f'<samlp:StatusCode Value="{prefix}Success"/>',
            f'<samlp:StatusCode Value="{prefix}{top}">'
            f'<samlp:StatusCode Value="{prefix}{second}"/></samlp:StatusCode>'
            "<samlp:StatusMessage>An error occurred.</samlp:StatusMessage>",
        )
    return base64.b64encode(response.encode()).decode()


async def _configure(
    db: AsyncSession, provider: AuthProvider, *, sp_key: str | None = None, **config: str
) -> None:
    provider.config = {**provider.config, **config}
    if sp_key:
        provider.secrets_encrypted = encrypt_dict({"sp_private_key": sp_key})
    await db.commit()


async def _sign_in(client: AsyncClient, provider: AuthProvider, **response: object) -> Response:
    flow = await _start_sign_in(client, provider)
    return await _deliver(client, provider, flow, _response(flow, **response))  # type: ignore[arg-type]


def _assert_signed_in(resp: Response) -> None:
    assert resp.status_code == 302, resp.text
    assert resp.headers["location"].startswith("/login/callback#access_token="), resp.headers[
        "location"
    ]


def _assert_refused(resp: Response, reason: str) -> None:
    assert resp.status_code == 302, resp.text
    assert resp.headers["location"] == f"/login?error={reason}"


async def _metadata(client: AsyncClient, provider: AuthProvider) -> etree._Element:
    resp = await client.get(f"/api/v1/auth/{provider.id}/metadata")
    assert resp.status_code == 200, resp.text
    return OneLogin_Saml2_XML.to_etree(resp.content)


def _key_uses(descriptor: etree._Element) -> list[str]:
    return sorted(k.get("use") for k in OneLogin_Saml2_XML.query(descriptor, "//md:KeyDescriptor"))


async def _authn_request(client: AsyncClient, provider: AuthProvider) -> etree._Element:
    resp = await client.get(f"/api/v1/auth/{provider.id}/authorize")
    assert resp.status_code == 302, resp.text
    query = parse_qs(urlsplit(resp.headers["location"]).query)
    return OneLogin_Saml2_XML.to_etree(
        OneLogin_Saml2_Utils.decode_base64_and_inflate(query["SAMLRequest"][0])
    )


async def _admin(db: AsyncSession) -> dict[str, str]:
    user = User(
        username=f"a-{uuid.uuid4().hex[:6]}",
        email=f"{uuid.uuid4().hex[:6]}@example.test",
        display_name="admin",
        hashed_password=hash_password("Admin-pw-6285!"),
        auth_source="local",
        is_superadmin=True,
    )
    user.groups = []
    db.add(user)
    await db.commit()
    return {"Authorization": f"Bearer {create_access_token(str(user.id))}"}


# ── SP metadata ────────────────────────────────────────────────────────────


async def test_metadata_has_no_expiry(client: AsyncClient, db_session: AsyncSession) -> None:
    provider, _ = await _saml_provider(db_session)
    assert (await _metadata(client, provider)).get("validUntil") is None


@pytest.mark.parametrize(
    ("cert", "key", "uses"),
    [
        pytest.param(SP_CERT, SP_KEY, ["encryption", "signing"], id="pair"),
        pytest.param(SP_CERT, None, ["signing"], id="no-key"),
        pytest.param(None, SP_KEY, [], id="no-cert"),
        pytest.param(SP_CERT, OTHER_KEY, ["signing"], id="key-of-another-cert"),
    ],
)
async def test_metadata_offers_an_encryption_key_only_when_it_can_be_used(
    client: AsyncClient,
    db_session: AsyncSession,
    cert: str | None,
    key: str | None,
    uses: list[str],
) -> None:
    provider, _ = await _saml_provider(db_session)
    await _configure(db_session, provider, sp_key=key, sp_x509_cert=cert or "")
    assert _key_uses(await _metadata(client, provider)) == uses


# ── Encrypted assertions ───────────────────────────────────────────────────


async def test_an_encrypted_and_an_unencrypted_assertion_both_sign_in(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    provider, _ = await _saml_provider(db_session)
    await _configure(db_session, provider, sp_key=SP_KEY, sp_x509_cert=SP_CERT)

    _assert_signed_in(await _sign_in(client, provider, encrypt_to=SP_CERT))
    _assert_signed_in(await _sign_in(client, provider))


@pytest.mark.parametrize("encrypt_to", [None, SP_CERT], ids=["plain", "encrypted"])
async def test_an_unsigned_assertion_is_still_refused(
    client: AsyncClient, db_session: AsyncSession, encrypt_to: str | None
) -> None:
    """Encryption to our public key proves nothing about the sender."""
    provider, _ = await _saml_provider(db_session)
    await _configure(db_session, provider, sp_key=SP_KEY, sp_x509_cert=SP_CERT)

    resp = await _sign_in(client, provider, sign=False, encrypt_to=encrypt_to)

    _assert_refused(resp, "saml_assertion_rejected")


@pytest.mark.parametrize(
    "response",
    [
        pytest.param({"encrypt_to": OTHER_CERT}, id="encrypted-to-another-key"),
        pytest.param({"drop_name_id": True}, id="no-nameid"),
    ],
)
async def test_an_unreadable_response_lands_on_the_login_page(
    client: AsyncClient, db_session: AsyncSession, response: dict[str, object]
) -> None:
    provider, _ = await _saml_provider(db_session)
    await _configure(db_session, provider, sp_key=SP_KEY, sp_x509_cert=SP_CERT)

    resp = await _sign_in(client, provider, **response)

    _assert_refused(resp, "saml_response_unreadable")
    rejection = await _rejection(db_session, provider)
    assert isinstance(rejection, dict) and "could not be read" in rejection["detail"]


async def test_the_idps_second_level_status_is_recorded(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    provider, _ = await _saml_provider(db_session)

    resp = await _sign_in(client, provider, status=("Requester", "InvalidNameIDPolicy"))

    _assert_refused(resp, "saml_idp_refused")
    rejection = await _rejection(db_session, provider)
    assert isinstance(rejection, dict)
    assert rejection["idp_status"] == [
        "urn:oasis:names:tc:SAML:2.0:status:Requester",
        "urn:oasis:names:tc:SAML:2.0:status:InvalidNameIDPolicy",
    ]


# ── The request ────────────────────────────────────────────────────────────


async def test_no_authentication_context_is_demanded(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    provider, _ = await _saml_provider(db_session)
    request = await _authn_request(client, provider)
    assert not OneLogin_Saml2_XML.query(request, "//samlp:RequestedAuthnContext")


@pytest.mark.parametrize(
    ("config", "expected"),
    [
        pytest.param({}, _EMAIL, id="configured-before"),
        pytest.param({"nameid_format": "emailAddress"}, _EMAIL, id="email"),
        pytest.param({"nameid_format": "nonsense"}, _EMAIL, id="stored-junk"),
        pytest.param({"nameid_format": "persistent"}, _PERSISTENT, id="persistent"),
    ],
)
async def test_the_nameid_format_asked_for(
    client: AsyncClient, db_session: AsyncSession, config: dict[str, str], expected: str
) -> None:
    provider, _ = await _saml_provider(db_session)
    await _configure(db_session, provider, **config)

    request = await _authn_request(client, provider)
    assert OneLogin_Saml2_XML.query(request, "//samlp:NameIDPolicy/@Format") == [expected]
    descriptor = await _metadata(client, provider)
    assert [e.text for e in OneLogin_Saml2_XML.query(descriptor, "//md:NameIDFormat")] == [expected]


async def test_a_persistent_nameid_finds_the_same_account_again(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    provider, _ = await _saml_provider(db_session)
    await _configure(db_session, provider, nameid_format="persistent")
    opaque = "AAdzZWNyZXQx9Wm1uV4j2Qk0"

    for _ in range(2):
        _assert_signed_in(
            await _sign_in(client, provider, name_id=opaque, name_id_format=_PERSISTENT)
        )

    users = (await db_session.execute(select(User).where(User.auth_source == "saml"))).scalars()
    assert [u.external_id for u in users] == [opaque]


# ── IdP key rollover ───────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "field",
    [IDP_CERT + NEW_CERT, NEW_CERT + "\n\n" + IDP_CERT],
    ids=["old-first", "new-first"],
)
async def test_either_of_two_idp_certificates_signs_and_no_other(
    client: AsyncClient, db_session: AsyncSession, field: str
) -> None:
    provider, _ = await _saml_provider(db_session)
    await _configure(db_session, provider, idp_x509_cert=field)

    _assert_signed_in(await _sign_in(client, provider))
    _assert_signed_in(await _sign_in(client, provider, signing=(NEW_KEY, NEW_CERT)))
    refused = await _sign_in(client, provider, signing=(OTHER_KEY, OTHER_CERT))
    _assert_refused(refused, "saml_assertion_rejected")


# ── Refused at save ────────────────────────────────────────────────────────


def _body(**config: str) -> dict[str, object]:
    return {
        "name": f"saml-{uuid.uuid4().hex[:6]}",
        "type": "saml",
        "config": {
            "idp_entity_id": IDP_ENTITY_ID,
            "idp_sso_url": "https://idp.example.com/sso",
            "idp_x509_cert": IDP_CERT,
            **config,
        },
    }


_DAMAGED = IDP_CERT + NEW_CERT.replace("MII", "!!!", 1)
_TRUNCATED = IDP_CERT + NEW_CERT.split("-----END")[0]


@pytest.mark.parametrize(
    ("config", "secrets", "needle"),
    [
        ({"idp_x509_cert": _DAMAGED}, None, "certificate 2 of 2"),
        ({"idp_x509_cert": _TRUNCATED}, None, "complete"),
        ({"idp_x509_cert": "bm90IGEgY2VydA=="}, None, "certificate 1 of 1"),
        ({"nameid_format": "transient"}, None, "nameid_format"),
        ({"sp_x509_cert": "junk"}, None, "SP certificate"),
        ({"sp_x509_cert": SP_CERT + OTHER_CERT}, None, "exactly one"),
        ({"sp_x509_cert": SP_CERT}, {"sp_private_key": OTHER_KEY}, "SP private key"),
    ],
    ids=["damaged", "truncated", "not-a-cert", "nameid", "sp-junk", "sp-two", "sp-mismatch"],
)
async def test_settings_that_could_not_work_are_refused_at_save(
    client: AsyncClient,
    db_session: AsyncSession,
    config: dict[str, str],
    secrets: dict[str, str] | None,
    needle: str,
) -> None:
    headers = await _admin(db_session)
    body = _body(**config)
    if secrets:
        body["secrets"] = secrets

    resp = await client.post("/api/v1/auth-providers", json=body, headers=headers)

    assert resp.status_code == 422, resp.text
    assert needle in resp.json()["detail"]
    assert "PRIVATE KEY-----" not in resp.text


async def test_good_settings_save_and_the_stored_key_is_checked_on_edit(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers = await _admin(db_session)
    body = _body(
        idp_x509_cert=IDP_CERT + NEW_CERT, sp_x509_cert=SP_CERT, nameid_format="persistent"
    )
    body["secrets"] = {"sp_private_key": SP_KEY}
    created = await client.post("/api/v1/auth-providers", json=body, headers=headers)
    assert created.status_code == 201, created.text

    url = f"/api/v1/auth-providers/{created.json()['id']}"
    # A certificate the stored key does not belong to.
    wrong = await client.put(
        url, json={"config": {**body["config"], "sp_x509_cert": OTHER_CERT}}, headers=headers  # type: ignore[dict-item]
    )
    assert wrong.status_code == 422, wrong.text
    # A new pair, replacing both at once.
    pair = await client.put(
        url,
        json={
            "config": {**body["config"], "sp_x509_cert": OTHER_CERT},  # type: ignore[dict-item]
            "secrets": {"sp_private_key": OTHER_KEY},
        },
        headers=headers,
    )
    assert pair.status_code == 200, pair.text


async def test_a_provider_saved_with_a_bad_certificate_can_still_be_edited(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers = await _admin(db_session)
    provider, _ = await _saml_provider(db_session)
    await _configure(db_session, provider, idp_x509_cert="old junk")

    resp = await client.put(
        f"/api/v1/auth-providers/{provider.id}",
        json={"config": {**provider.config, "attr_email": "mail"}},
        headers=headers,
    )

    assert resp.status_code == 200, resp.text


# ── "Test" ─────────────────────────────────────────────────────────────────


def _der_b64(pem: str) -> str:
    return "".join(line for line in pem.splitlines() if "-----" not in line)


def _entity(entity_id: str, *certs: str) -> str:
    keys = "".join(
        '<md:KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>'
        f"{_der_b64(c)}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>"
        for c in certs
    )
    return (
        f'<md:EntityDescriptor entityID="{entity_id}">'
        '<md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">'
        f"{keys}"
        '<md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect"'
        f' Location="{entity_id}/sso"/>'
        "</md:IDPSSODescriptor></md:EntityDescriptor>"
    )


def _aggregate(*entities: str) -> str:
    return (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<md:EntitiesDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata"'
        ' xmlns:ds="http://www.w3.org/2000/09/xmldsig#">'
        + "".join(entities)
        + "</md:EntitiesDescriptor>"
    )


_FIRST = _entity("https://first.example.org/idp", OTHER_CERT)
_OURS = _entity("https://ours.example.org/idp", IDP_CERT, NEW_CERT)


async def _probe(
    client: AsyncClient,
    db: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
    xml: str,
    entity_id: str,
) -> dict[str, object]:
    headers = await _admin(db)
    real = httpx.AsyncClient

    def _serve(**_: object) -> httpx.AsyncClient:
        return real(transport=httpx.MockTransport(lambda r: httpx.Response(200, text=xml)))

    monkeypatch.setattr(saml_module.httpx, "AsyncClient", _serve)
    resp = await client.post(
        "/api/v1/auth-providers/test",
        json={
            "type": "saml",
            "config": {
                "idp_metadata_url": "https://fed.example.org/metadata",
                "idp_entity_id": entity_id,
            },
        },
        headers=headers,
    )
    assert resp.status_code == 200, resp.text
    return resp.json()


def _sha256(pem: str) -> str:
    cert = x509.load_pem_x509_certificate(pem.encode())
    return cert.fingerprint(hashes.SHA256()).hex(":").upper()


async def test_probe_of_an_aggregate_reports_the_configured_idp(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    out = await _probe(
        client,
        db_session,
        monkeypatch,
        _aggregate(_FIRST, _OURS),
        "https://ours.example.org/idp",
    )

    assert out["ok"], out
    details = out["details"]
    assert isinstance(details, dict)
    assert details["idp_entity_id"] == "https://ours.example.org/idp"
    assert details["idp_sso_url"] == "https://ours.example.org/idp/sso"
    assert details["idp_signing_cert_sha256"] == [_sha256(IDP_CERT), _sha256(NEW_CERT)]
    assert details["idp_cert_fingerprint_prefix"] == _der_b64(IDP_CERT)[:60]


@pytest.mark.parametrize(
    ("entity_id", "needle"),
    [
        ("https://gone.example.org/idp", "is not in this metadata"),
        ("it's", "is not in this metadata"),
        ("", "2 identity providers"),
    ],
    ids=["missing", "quote", "unset"],
)
async def test_probe_of_an_aggregate_never_picks_an_idp_by_itself(
    client: AsyncClient,
    db_session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
    entity_id: str,
    needle: str,
) -> None:
    out = await _probe(client, db_session, monkeypatch, _aggregate(_FIRST, _OURS), entity_id)
    assert not out["ok"], out
    assert needle in str(out["message"])


async def test_probe_of_one_idps_metadata_needs_no_entity_id(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    out = await _probe(client, db_session, monkeypatch, _aggregate(_OURS), "")
    assert out["ok"], out


async def test_an_sp_key_must_be_unencrypted() -> None:
    locked = (
        serialization.load_pem_private_key(SP_KEY.encode(), password=None)
        .private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.BestAvailableEncryption(b"pw"),
        )
        .decode()
    )
    assert saml_module._sp_pair_matches(SP_CERT, SP_KEY)
    assert not saml_module._sp_pair_matches(SP_CERT, locked)


def _with_x509_version_8(pem: str) -> str:
    """``pem`` with a version number no X.509 certificate has, which
    ``cryptography`` reports with an exception that is not a ``ValueError``."""
    der = base64.b64decode("".join(pem.split("-----")[2].split()))
    version_3 = b"\xa0\x03\x02\x01\x02"
    assert version_3 in der
    body = base64.b64encode(der.replace(version_3, b"\xa0\x03\x02\x01\x07", 1)).decode()
    return f"-----BEGIN CERTIFICATE-----\n{body}\n-----END CERTIFICATE-----\n"


@pytest.mark.parametrize("field", ["idp_x509_cert", "sp_x509_cert"])
async def test_a_certificate_of_an_unknown_version_is_refused_at_save(
    client: AsyncClient, db_session: AsyncSession, field: str
) -> None:
    provider, _ = await _saml_provider(db_session)
    resp = await client.put(
        f"/api/v1/auth-providers/{provider.id}",
        headers=await _admin(db_session),
        json={"config": {**provider.config, field: _with_x509_version_8(SP_CERT)}},
    )
    assert resp.status_code == 422, resp.text


# ── The MFA-enrolment step-up still asks for a password (#1354) ────────────

_PPT = "urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport"


async def _start_step_up(
    client: AsyncClient, db: AsyncSession
) -> tuple[AuthProvider, User, dict[str, str], etree._Element, dict[str, str]]:
    """A SAML account's re-authentication before MFA enrolment: the request it
    sends the IdP, and what ``_deliver`` needs to answer it."""
    provider, _ = await _saml_provider(db)
    user, headers = await _account(db, provider, external_id=NAME_ID)
    resp = await client.post("/api/v1/auth/mfa/enroll/reauth", headers=headers)
    assert resp.status_code == 200, resp.text
    query = parse_qs(urlsplit(resp.json()["authorize_url"]).query)
    request = OneLogin_Saml2_XML.to_etree(
        OneLogin_Saml2_Utils.decode_base64_and_inflate(query["SAMLRequest"][0])
    )
    flow = {
        "request_acs": request.get("AssertionConsumerServiceURL"),
        "request_id": request.get("ID"),
        "sp_entity_id": f"https://ddi.example.com/saml/{provider.id}",
        "relay_state": query["RelayState"][0],
        "cookie": _flow_cookie(resp, "saml_flow"),
    }
    return provider, user, headers, request, flow


async def _step_up_audit(db: AsyncSession) -> AuditLog:
    return (
        await db.execute(select(AuditLog).where(AuditLog.action == "mfa.enrol_reauth"))
    ).scalar_one()


def _requested_contexts(request: etree._Element) -> list[tuple[str, str]]:
    found = OneLogin_Saml2_XML.query(request, "/samlp:AuthnRequest/samlp:RequestedAuthnContext")
    return [
        (element.get("Comparison"), ref.text)
        for element in found
        for ref in OneLogin_Saml2_XML.query(element, "./saml:AuthnContextClassRef")
    ]


async def test_only_the_mfa_step_up_asks_for_a_password(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    provider, _, _, step_up, _ = await _start_step_up(client, db_session)

    assert step_up.get("ForceAuthn") == "true"
    assert _requested_contexts(step_up) == [("exact", _PPT)]
    assert _requested_contexts(await _authn_request(client, provider)) == []


@pytest.mark.parametrize("top", ["Requester", "Responder"])
async def test_an_idp_that_cannot_ask_for_a_password_is_said_so(
    client: AsyncClient, db_session: AsyncSession, top: str
) -> None:
    provider, _, headers, _, flow = await _start_step_up(client, db_session)

    resp = await _deliver(client, provider, flow, _response(flow, status=(top, "NoAuthnContext")))

    assert resp.status_code == 302, resp.text
    assert resp.headers["location"] == "/account?mfa_reauth=no_password"
    row = await _step_up_audit(db_session)
    assert (row.result, row.error_detail) == ("denied", "password_sign_in_unavailable")
    begin = await client.post("/api/v1/auth/mfa/enroll/begin", headers=headers, json={})
    assert begin.status_code == 403, begin.text
    # Signing in does not ask for a password, so it still works.
    _assert_signed_in(await _sign_in(client, provider))


async def test_another_refusal_of_the_step_up_keeps_the_general_text(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    provider, _, _, _, flow = await _start_step_up(client, db_session)

    resp = await _deliver(
        client, provider, flow, _response(flow, status=("Responder", "AuthnFailed"))
    )

    assert resp.headers["location"] == "/account?mfa_reauth=failed"
    assert (await _step_up_audit(db_session)).error_detail == "idp_rejected"


async def test_a_response_to_a_sign_in_request_cannot_answer_the_step_up(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """A sign-in asks for no password, so its Response must not pass for one
    that did."""
    provider, _, headers, _, step_up = await _start_step_up(client, db_session)
    sign_in = await _start_sign_in(client, provider)

    resp = await _deliver(client, provider, step_up, _response(sign_in))

    assert resp.headers["location"] == "/account?mfa_reauth=failed"
    # Nor does delivering it through its own sign-in flow leave a proof.
    _assert_signed_in(await _deliver(client, provider, sign_in, _response(sign_in)))
    begin = await client.post("/api/v1/auth/mfa/enroll/begin", headers=headers, json={})
    assert begin.status_code == 403, begin.text
