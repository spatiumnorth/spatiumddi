"""The SAML re-authentication before MFA enrolment refuses an automatic sign-in.

The step-up asks the person to sign in again. A Response whose authentication
context class says the IdP signed them in without their doing anything
(Kerberos, Windows integrated authentication, ...) does not count. Only the
step-up: a normal sign-in takes whatever class the IdP names.

Drives the real flow with signed Responses, as ``test_saml_acs`` does.
"""

from __future__ import annotations

import base64
from datetime import UTC, datetime, timedelta

import pytest
import xmlsec
from httpx import AsyncClient
from lxml import etree
from onelogin.saml2.utils import OneLogin_Saml2_Utils
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.crypto import encrypt_dict
from app.models.audit import AuditLog
from app.models.auth_provider import AuthProvider
from tests import test_mfa_enrol_reauth_1354 as enrol
from tests import test_saml_acs as saml

pytestmark = pytest.mark.asyncio

_AC = "urn:oasis:names:tc:SAML:2.0:ac:classes:"
_PPT = _AC + "PasswordProtectedTransport"
_WINDOWS = "urn:federation:authentication:windows"

AUTOMATIC = [
    _AC + "Kerberos",
    _WINDOWS,
    _AC + "PreviousSession",
    _AC + "InternetProtocol",
]

# The person did something, or the class does not say.
ACCEPTED = [
    _PPT,
    _AC + "Password",
    _AC + "InternetProtocolPassword",
    _AC + "X509",
    _AC + "TLSClient",
    _AC + "Smartcard",
    _AC + "SmartcardPKI",
    _AC + "SoftwarePKI",
    _AC + "MobileTwoFactorContract",
    _AC + "TimeSyncToken",
    _AC + "unspecified",
    "https://refeds.org/profile/mfa",
    # Compared exactly, not by substring or case.
    _AC + "kerberos",
    _AC + "KerberosPassword",
]


def _context(class_ref: str | None) -> str:
    inner = (
        "<saml:AuthnContextDeclRef>https://idp.example.com/decl</saml:AuthnContextDeclRef>"
        if class_ref is None
        else f"<saml:AuthnContextClassRef>{class_ref}</saml:AuthnContextClassRef>"
    )
    return f"<saml:AuthnContext>{inner}</saml:AuthnContext>"


def _response(
    flow: dict,
    *classes: str | None,
    encrypt_to: str | None = None,
    extensions: str = "",
) -> str:
    """A signed Response with one AuthnStatement per entry of ``classes``
    (None: an AuthnContextDeclRef and no class). ``extensions`` goes in the
    unsigned part of the Response; ``encrypt_to`` encrypts the Assertion."""
    stamp = "%Y-%m-%dT%H:%M:%SZ"
    now = datetime.now(UTC)
    fields = {
        "issuer": saml.IDP_ENTITY_ID,
        "name_id": saml.NAME_ID,
        "destination": flow["request_acs"],
        "in_response_to": f' InResponseTo="{flow["request_id"]}"',
        "audience": flow["sp_entity_id"],
        "now": now.strftime(stamp),
        "earlier": (now - timedelta(minutes=1)).strftime(stamp),
        "later": (now + timedelta(minutes=5)).strftime(stamp),
    }
    head, rest = saml._ASSERTION.split("<saml:AuthnStatement", 1)
    tail = rest.split("</saml:AuthnStatement>", 1)[1]
    statements = "".join(
        f'<saml:AuthnStatement AuthnInstant="{{now}}" SessionIndex="{{session_index}}-{i}">'
        f"{_context(c)}</saml:AuthnStatement>"
        for i, c in enumerate(classes)
    )
    assertion = OneLogin_Saml2_Utils.add_sign(
        (head + statements + tail).format(
            assertion_id=OneLogin_Saml2_Utils.generate_unique_id(),
            session_index=OneLogin_Saml2_Utils.generate_unique_id(),
            **fields,
        ),
        saml.IDP_KEY,
        saml.IDP_CERT,
    ).decode()
    if encrypt_to:
        assertion = f"<saml:EncryptedAssertion>{assertion}</saml:EncryptedAssertion>"
    template = saml._RESPONSE
    if extensions:
        template = template.replace(
            "</saml:Issuer>", f"</saml:Issuer><samlp:Extensions>{extensions}</samlp:Extensions>", 1
        )
    response = template.format(
        response_id=OneLogin_Saml2_Utils.generate_unique_id(), assertion=assertion, **fields
    )
    if encrypt_to:
        response = _encrypt_assertion(response, encrypt_to)
    return base64.b64encode(response.encode()).decode()


def _encrypt_assertion(response: str, cert: str) -> str:
    root = etree.fromstring(response.encode())
    target = root.find(".//{urn:oasis:names:tc:SAML:2.0:assertion}EncryptedAssertion")[0]
    data = xmlsec.template.encrypted_data_create(
        root, xmlsec.Transform.AES128, type=xmlsec.EncryptionType.ELEMENT, ns="xenc"
    )
    xmlsec.template.encrypted_data_ensure_cipher_value(data)
    key_info = xmlsec.template.encrypted_data_ensure_key_info(data, ns="dsig")
    wrapped = xmlsec.template.add_encrypted_key(key_info, xmlsec.Transform.RSA_OAEP)
    xmlsec.template.encrypted_data_ensure_cipher_value(wrapped)
    manager = xmlsec.KeysManager()
    manager.add_key(xmlsec.Key.from_memory(cert, xmlsec.KeyFormat.CERT_PEM, None))
    context = xmlsec.EncryptionContext(manager)
    context.key = xmlsec.Key.generate(xmlsec.KeyData.AES, 128, xmlsec.KeyDataType.SESSION)
    context.encrypt_xml(data, target)
    out = etree.tostring(root).decode()
    assert "AuthnContext" not in out
    return out


async def _last_step_up(db: AsyncSession) -> AuditLog:
    return (
        (
            await db.execute(
                select(AuditLog)
                .where(AuditLog.action == "mfa.enrol_reauth")
                .order_by(AuditLog.seq.desc())
                .limit(1)
            )
        )
        .scalars()
        .one()
    )


async def _assert_accepted(client, db, headers, resp, provider) -> None:
    assert resp.headers["location"] == "/account?mfa_reauth=ok", await saml._rejection(db, provider)
    assert (await client.post(enrol.BEGIN, headers=headers)).status_code == 200


async def _assert_refused(client, db, headers, resp, class_ref: str) -> None:
    assert resp.headers["location"] == "/account?mfa_reauth=automatic"
    assert (await client.post(enrol.BEGIN, headers=headers)).status_code == 403
    row = await _last_step_up(db)
    assert (row.result, row.error_detail) == ("denied", "automatic_sign_in")
    assert row.new_value["authn_context"] == class_ref


@pytest.mark.parametrize("class_ref", AUTOMATIC)
async def test_an_automatic_sign_in_does_not_pass_the_step_up(
    client: AsyncClient, db_session: AsyncSession, class_ref: str
):
    provider, _, headers, _, flow = await enrol._saml_reauth(client, db_session)
    resp = await saml._deliver(client, provider, flow, _response(flow, class_ref))
    await _assert_refused(client, db_session, headers, resp, class_ref)


@pytest.mark.parametrize("class_ref", ACCEPTED)
async def test_any_other_class_passes_the_step_up(
    client: AsyncClient, db_session: AsyncSession, class_ref: str
):
    provider, _, headers, _, flow = await enrol._saml_reauth(client, db_session)
    resp = await saml._deliver(client, provider, flow, _response(flow, class_ref))
    await _assert_accepted(client, db_session, headers, resp, provider)


@pytest.mark.parametrize(
    "classes",
    [pytest.param((None,), id="decl-ref-only"), pytest.param((), id="no-authn-statement")],
)
async def test_a_response_naming_no_class(
    client: AsyncClient, db_session: AsyncSession, classes: tuple
):
    provider, _, headers, _, flow = await enrol._saml_reauth(client, db_session)
    resp = await saml._deliver(client, provider, flow, _response(flow, *classes))
    if classes:
        await _assert_accepted(client, db_session, headers, resp, provider)
    else:
        # No AuthnStatement means no AuthnInstant, refused since #1354.
        assert resp.headers["location"] == "/account?mfa_reauth=failed"


@pytest.mark.parametrize(
    "written",
    [
        pytest.param(f"\n      {_WINDOWS}\n    ", id="whitespace"),
        pytest.param("urn:federation:<!-- -->authentication:windows", id="comment-inside"),
    ],
)
async def test_the_class_is_read_past_whitespace_and_comments(
    client: AsyncClient, db_session: AsyncSession, written: str
):
    provider, _, headers, _, flow = await enrol._saml_reauth(client, db_session)
    resp = await saml._deliver(client, provider, flow, _response(flow, written))
    await _assert_refused(client, db_session, headers, resp, _WINDOWS)


async def test_one_automatic_statement_among_several_refuses(
    client: AsyncClient, db_session: AsyncSession
):
    provider, _, headers, _, flow = await enrol._saml_reauth(client, db_session)
    kerberos = _AC + "Kerberos"
    resp = await saml._deliver(client, provider, flow, _response(flow, _PPT, kerberos))
    # Two statements carry two AuthnInstants, which #1354 already refuses.
    assert resp.headers["location"] != "/account?mfa_reauth=ok"
    assert (await client.post(enrol.BEGIN, headers=headers)).status_code == 403


@pytest.mark.parametrize(
    ("signed", "unsigned"),
    [
        pytest.param(_AC + "Kerberos", _PPT, id="signed-automatic"),
        pytest.param(_PPT, _AC + "Kerberos", id="signed-password"),
    ],
)
async def test_only_the_signed_assertion_is_read(
    client: AsyncClient, db_session: AsyncSession, signed: str, unsigned: str
):
    provider, _, headers, _, flow = await enrol._saml_reauth(client, db_session)
    stray = (
        '<saml:AuthnStatement AuthnInstant="2020-01-01T00:00:00Z">'
        f"{_context(unsigned)}</saml:AuthnStatement>"
    )
    resp = await saml._deliver(client, provider, flow, _response(flow, signed, extensions=stray))
    if signed == _PPT:
        await _assert_accepted(client, db_session, headers, resp, provider)
    else:
        await _assert_refused(client, db_session, headers, resp, signed)


@pytest.mark.parametrize(
    "class_ref", [pytest.param(_PPT, id="password"), pytest.param(_WINDOWS, id="windows")]
)
async def test_the_class_is_read_from_an_encrypted_assertion(
    client: AsyncClient, db_session: AsyncSession, class_ref: str
):
    provider, _, headers, _, flow = await enrol._saml_reauth(client, db_session)
    sp_key, sp_cert = saml._idp_signing_pair()
    provider.config = {**provider.config, "sp_x509_cert": sp_cert}
    provider.secrets_encrypted = encrypt_dict({"sp_private_key": sp_key})
    await db_session.commit()

    resp = await saml._deliver(
        client, provider, flow, _response(flow, class_ref, encrypt_to=sp_cert)
    )

    if class_ref == _PPT:
        await _assert_accepted(client, db_session, headers, resp, provider)
    else:
        await _assert_refused(client, db_session, headers, resp, class_ref)


@pytest.mark.parametrize("class_ref", AUTOMATIC)
async def test_a_normal_sign_in_takes_an_automatic_class(
    client: AsyncClient, db_session: AsyncSession, class_ref: str
):
    provider: AuthProvider
    provider, _ = await saml._saml_provider(db_session)
    flow = await saml._start_sign_in(client, provider)
    resp = await saml._deliver(client, provider, flow, _response(flow, class_ref))
    assert resp.headers["location"].startswith(
        "/login/callback#access_token="
    ), await saml._rejection(db_session, provider)
