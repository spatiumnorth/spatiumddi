"""Let one local superadmin sign in again, from a shell in the api container (#7373).

    python -m app.core.recover_admin --username NAME
    python -m app.core.recover_admin --username NAME --create

It repairs the named local account, or with ``--create`` makes one when there
is none: a new password that must be changed at the next sign-in, the account
active and superadmin, the lockout lifted, the second factor removed and the
open sessions ended, all in one transaction with an audit row. Without
``--username`` it lists the local superadmins and changes nothing.

The password is never an argument, so it lands in no shell history or process
list. By default it is asked for twice, without echo. Without a terminal:

    --password-stdin      read it from the first line of standard input
    --generate-password   make one and print it, once

Other options:

    --email ADDRESS       e-mail of an account made by --create
    --revoke-api-tokens   also revoke the account's API tokens (always done
                          when the account was disabled)

A directory account (LDAP, OIDC, SAML, RADIUS, TACACS+) is refused: its
password belongs to the directory. The command needs the database and nothing
else, so it works while the api is down.

Exit code: 0 done, 2 refused or cancelled (nothing changed), 1 failed.
"""

from __future__ import annotations

import argparse
import asyncio
import getpass
import logging
import secrets
import signal
import string
import sys
import threading
import unicodedata
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, NoReturn

import structlog
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

import app.models  # noqa: F401 — every relationship must resolve outside the api
from app.core.auth.name_fold import taken_key
from app.core.auth.user_sync import lock_account_name
from app.core.auth_throttle import clear_login_throttle
from app.core.schema_check import schema_at_head
from app.core.security import hash_password
from app.core.session_rotation import revoke_live_sessions
from app.db import task_sessionmaker
from app.models.audit import AuditLog
from app.models.auth import User, UserSession
from app.models.settings import PlatformSettings
from app.services import dispatch_db
from app.services.account_lockout import is_locked, unlock
from app.services.api_token_revocation import count_live_api_tokens, revoke_user_api_tokens
from app.services.mfa import has_second_factor, reset_second_factor
from app.services.password_policy import MAX_PASSWORD_BYTES, PasswordPolicy, push_history, validate
from app.services.session_listeners import install_session_listeners
from app.services.superadmin_grant import load_model

ACTOR = "<cli: recover_admin>"
_PROG = "python -m app.core.recover_admin"
_GENERATED_LENGTH = 20
# No quotes, backslash, ``$`` or backtick: the printed password gets copied.
_GENERATED_SYMBOLS = "!#%+-.:=?@_"

SessionFactory = async_sessionmaker[AsyncSession]


class Refused(Exception):
    """A reason to stop with nothing changed."""

    def __init__(self, message: str, code: int = 2) -> None:
        super().__init__(message)
        self.code = code


class _Parser(argparse.ArgumentParser):
    def error(self, message: str) -> NoReturn:
        # argparse quotes the offending argument, which may be a password
        # somebody tried to pass. Say nothing about what was typed.
        self.print_usage(sys.stderr)
        raise Refused(
            "Those arguments are not understood. The password is never an argument; " "see --help."
        )


def _parser() -> argparse.ArgumentParser:
    parser = _Parser(
        prog=_PROG,
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
        allow_abbrev=False,
        usage=f"{_PROG} [--username NAME] [--create] [--password-stdin | --generate-password]",
    )
    parser.add_argument("--username", help=argparse.SUPPRESS)
    parser.add_argument("--create", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--email", default="", help=argparse.SUPPRESS)
    parser.add_argument("--revoke-api-tokens", action="store_true", help=argparse.SUPPRESS)
    source = parser.add_mutually_exclusive_group()
    source.add_argument("--password-stdin", action="store_true", help=argparse.SUPPRESS)
    source.add_argument("--generate-password", action="store_true", help=argparse.SUPPRESS)
    return parser


# ── The database ─────────────────────────────────────────────────────────────


async def _check_database(factory: SessionFactory) -> None:
    try:
        async with factory() as db:
            await db.execute(text("SELECT 1"))
    except Exception as exc:  # noqa: BLE001 — every failure to connect reads the same
        first = (str(exc).splitlines() or [""])[0][:200]
        raise Refused(
            f"The database cannot be reached ({type(exc).__name__}: {first}). "
            "Start it, then run this again.",
            code=1,
        ) from None
    check = await schema_at_head(factory)
    if not check.ok:
        advice = (
            "Run this from the api image of the release the database was migrated by."
            if check.ahead
            else "Run the migrations (alembic upgrade head, or the migrate service or Job), "
            "then run this again."
        )
        raise Refused(
            f"The database schema does not match this release: {check.detail}. {advice}", code=1
        )


# ── Which account ────────────────────────────────────────────────────────────


async def _local_superadmins(db: AsyncSession) -> str:
    ids = (await load_model(db)).superadmins()
    rows = await db.execute(
        select(User).where(User.id.in_(ids), User.auth_source == "local").order_by(User.username)
    )
    lines = []
    for user in rows.scalars():
        state = [
            label
            for label, applies in (
                ("disabled", not user.is_active),
                ("locked", is_locked(user)),
                ("second factor", user.totp_enabled),
            )
            if applies
        ]
        lines.append(f"  {user.username!r}" + (f"  ({', '.join(state)})" if state else ""))
    if not lines:
        return "There is no local superadmin. Create one: --username NAME --create"
    return "Local superadmins:\n" + "\n".join(lines)


def _check_new_name(name: str) -> None:
    if (
        not name
        or name != name.strip()
        or len(name) > User.username.type.length  # type: ignore[attr-defined]
        or any(unicodedata.category(c).startswith("C") for c in name)
    ):
        raise Refused(
            f"{name!r} is not a user name to create: it must be 1 to 150 printable "
            "characters with no space at either end."
        )


async def _find_account(db: AsyncSession, args: argparse.Namespace) -> User | None:
    """The account to repair, or None when ``--create`` is to make it."""
    name: str | None = args.username
    if name is None:
        raise Refused(f"Name the account with --username.\n{await _local_superadmins(db)}")
    user = (await db.execute(select(User).where(User.username == name))).scalar_one_or_none()
    if user is not None:
        if user.auth_source != "local":
            raise Refused(
                f"{user.username!r} is a directory account ({user.auth_source}): its password "
                "and its sign-in belong to the directory, so repair it there. If nobody can "
                "sign in through the directory, make a separate local superadmin: "
                "--username NEWNAME --create"
            )
        return user
    # The sign-in form compares a name exactly, so a near miss is named, not
    # guessed at, and no second account is made beside it.
    wanted = taken_key(name.strip())
    near = [
        other
        for other in (await db.execute(select(User.username).order_by(User.username))).scalars()
        if taken_key(other.strip()) == wanted
    ]
    if near:
        listed = ", ".join(repr(other) for other in near)
        raise Refused(
            f"No account is named {name!r}. These differ only in letter case or in spaces "
            f"at the ends: {listed}. Give the name exactly, in quotes."
        )
    if not args.create:
        raise Refused(
            f"No account is named {name!r}. Add --create to make it.\n"
            f"{await _local_superadmins(db)}"
        )
    _check_new_name(name)
    if args.email:
        held = await db.execute(select(User.id).where(User.email == args.email))
        if held.first() is not None:
            raise Refused(f"Another account already has the e-mail {args.email!r}.")
    return None


# ── The password ─────────────────────────────────────────────────────────────


def generate_password(policy: PasswordPolicy) -> str:
    """A random password that satisfies every rule the policy can switch on."""
    classes = (string.ascii_uppercase, string.ascii_lowercase, string.digits, _GENERATED_SYMBOLS)
    length = min(max(policy.min_length, _GENERATED_LENGTH), MAX_PASSWORD_BYTES)
    alphabet = "".join(classes)
    chars = [secrets.choice(group) for group in classes]
    chars += [secrets.choice(alphabet) for _ in range(length - len(chars))]
    secrets.SystemRandom().shuffle(chars)
    return "".join(chars)


def _ask_twice() -> str:
    # ``asyncio.run`` keeps the first Ctrl-C for the event loop, which does not
    # run while the prompt waits: it did nothing, and the second ended in a
    # traceback. So Python's own handler is back while the prompt is up.
    own = threading.current_thread() is threading.main_thread()
    before = signal.signal(signal.SIGINT, signal.default_int_handler) if own else None
    try:
        password = getpass.getpass("New password: ")
        if getpass.getpass("Again: ") != password:
            raise Refused("The two passwords differ. Nothing was changed.")
        return password
    finally:
        if own:
            signal.signal(signal.SIGINT, before)


def _read_password(args: argparse.Namespace, policy: PasswordPolicy) -> str:
    if args.generate_password:
        return generate_password(policy)
    try:
        if args.password_stdin:
            if sys.stdin.isatty():
                raise Refused(
                    "--password-stdin reads a pipe and would show what you type. "
                    "Leave it out to be asked without echo."
                )
            password = sys.stdin.readline().rstrip("\r\n")
        else:
            if not sys.stdin.isatty():
                raise Refused(
                    "There is no terminal to ask for the password on. Use "
                    "--password-stdin or --generate-password."
                )
            password = _ask_twice()
        password.encode("utf-8")
    except (EOFError, KeyboardInterrupt):
        raise Refused("Cancelled. Nothing was changed.") from None
    except UnicodeError:
        raise Refused("The password is not valid UTF-8, so no sign-in could send it.") from None
    errors = validate(password, policy).errors
    if "\x00" in password:
        errors = [*errors, "Password must not contain a NUL character"]
    if errors:
        raise Refused("The password does not meet the policy:\n  " + "\n  ".join(errors))
    return password


# ── The repair ───────────────────────────────────────────────────────────────


@dataclass
class Outcome:
    username: str
    created: bool
    changes: list[str]
    tokens_left: int


async def _repair(factory: SessionFactory, args: argparse.Namespace, password: str) -> Outcome:
    """Everything in one transaction, the audit row included (non-negotiable #4)."""
    async with factory() as db:
        if args.create:
            await lock_account_name(db, args.username)
        user = await _find_account(db, args)
        policy = PasswordPolicy.from_row(await db.get(PlatformSettings, 1))
        hashed = hash_password(password)
        now = datetime.now(UTC)
        changes: list[str] = []
        record: dict[str, Any] = {}
        created = user is None
        sessions = tokens = 0

        if user is None:
            user = User(
                username=args.username,
                email=args.email,
                display_name=args.username,
                auth_source="local",
                is_active=True,
                is_superadmin=True,
            )
            db.add(user)
            changes.append("account created, superadmin")
            record["created"] = True
        else:
            await db.refresh(user, with_for_update=True)
            sessions = await revoke_live_sessions(db, UserSession.user_id == user.id)
            was_disabled = not user.is_active
            if was_disabled:
                user.is_active = True
                changes.append("account enabled")
                record["enabled"] = True
            if not user.is_superadmin:
                user.is_superadmin = True
                changes.append("made superadmin")
                record["is_superadmin"] = True
            if unlock(user):
                changes.append("lockout and failed sign-in counts cleared")
                record["unlocked"] = True
            if has_second_factor(user):
                reset_second_factor(user)
                changes.append("second factor and recovery codes removed")
                record["second_factor_removed"] = True
            changes.append(f"{sessions} open session(s) ended")
            record["sessions_revoked"] = sessions
            # A disabled account's tokens do not come back with it (#3432).
            if was_disabled or args.revoke_api_tokens:
                tokens = await revoke_user_api_tokens(db, None, user.id, "account_recovery")
                changes.append(f"{tokens} API token(s) revoked")
                record["api_tokens_revoked"] = tokens

        user.hashed_password = hashed
        user.force_password_change = True
        user.password_changed_at = now
        user.password_history_encrypted = push_history(
            hashed, user.password_history_encrypted, policy.history_count
        )
        changes.insert(0, "new password set, to be changed at the next sign-in")
        await db.flush()
        db.add(
            AuditLog(
                user_display_name=ACTOR,
                auth_source="system",
                action="user.recovered",
                resource_type="user",
                resource_id=str(user.id),
                resource_display=user.username,
                result="success",
                changed_fields=["hashed_password", "force_password_change"],
                new_value=record,
            )
        )
        tokens_left = await count_live_api_tokens(db, user.id)
        await db.commit()
        return Outcome(user.username, created, changes, tokens_left)


async def _finish(username: str) -> None:
    """What follows the commit. Neither step can undo or fail the repair."""
    # A sign-in throttled for this name (kept in Redis) would still be refused.
    await clear_login_throttle(username)
    # Let the audit row's forwarding and event hooks finish before the loop ends.
    pending = [t for t in asyncio.all_tasks() if t is not asyncio.current_task()]
    if pending:
        await asyncio.wait(pending, timeout=10)
        await dispatch_db.dispose()


async def _run(args: argparse.Namespace) -> int:
    async with task_sessionmaker() as factory:
        await _check_database(factory)
        # Refuse before asking for a password, and hold no lock while asking.
        async with factory() as db:
            await _find_account(db, args)
            policy = PasswordPolicy.from_row(await db.get(PlatformSettings, 1))
        password = _read_password(args, policy)
        outcome = await _repair(factory, args, password)

    print(f"{'Created' if outcome.created else 'Recovered'} {outcome.username!r}:")
    for change in outcome.changes:
        print(f"  {change}")
    if args.generate_password:
        print(f"Password (shown only now): {password}")
    if outcome.tokens_left:
        print(
            f"{outcome.tokens_left} API token(s) of this account work again once the new "
            "password has been changed at the sign-in. If somebody else had access, revoke "
            "them: --revoke-api-tokens"
        )
    sys.stdout.flush()
    await _finish(outcome.username)
    return 0


def main(argv: list[str] | None = None) -> int:
    try:
        args = _parser().parse_args(argv)
        # So the audit row is forwarded like any other (webhook, syslog).
        install_session_listeners()
        return asyncio.run(_run(args))
    except Refused as exc:
        print(exc, file=sys.stderr)
        return exc.code
    except KeyboardInterrupt:
        print(
            "Interrupted. Unless a result was printed above, run this again.",
            file=sys.stderr,
        )
        return 130
    except Exception as exc:  # noqa: BLE001 — the message of a database error quotes its values
        print(
            f"Failed ({type(exc).__name__}). Nothing was changed. Check that the database "
            "is up and writable, then run this again.",
            file=sys.stderr,
        )
        return 1


def _quiet_logs() -> None:
    """The api's own log lines would come out on standard output, among the
    words and the generated password. Errors only, and on standard error."""
    structlog.configure(
        wrapper_class=structlog.make_filtering_bound_logger(logging.ERROR),
        logger_factory=structlog.PrintLoggerFactory(file=sys.stderr),
    )


if __name__ == "__main__":
    _quiet_logs()
    raise SystemExit(main())
