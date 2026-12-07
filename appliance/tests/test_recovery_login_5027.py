"""The GRUB recovery entry and emergency mode open a shell for the admin account (#5027).

rescue.target's stock shell is sulogin, which wants ROOT's password. Root is
locked on a default install (#995 item 12), so the entry printed "Cannot open
access to console, the root account is locked." and gave no shell.
rescue.service is now overridden by a drop-in that runs
spatium-recovery-login: a username + password prompt on each enabled console,
root and `sudo` group members only, the password checked for exactly that
name (pam_unix's unix_chkpwd) and the shell opened with runuser -l. emergency.service
has the same drop-in; emergency.target mounts only the root filesystem, so the
script mounts /var and a read-only /etc overlay for the session (never a
password-free shell), and unmounts them before the boot continues.

    python3 -m pytest appliance/tests/test_recovery_login_5027.py -v

unix_chkpwd, runuser, id, setsid, pkill, mount, umount, mountpoint, findmnt and systemctl are
stubbed; no root, no console.
"""

from __future__ import annotations

import configparser
import os
import re
import signal
import subprocess
from pathlib import Path

import pytest

APPLIANCE = Path(__file__).parent.parent
SCRIPT = APPLIANCE / "mkosi.extra/usr/local/bin/spatium-recovery-login"
DROPIN_DIR = APPLIANCE / "mkosi.extra/etc/systemd/system/rescue.service.d"
SYSTEMD = APPLIANCE / "mkosi.extra/etc/systemd/system"
RENDERER = APPLIANCE / "mkosi.extra/usr/local/bin/spatium-grub-render"


def _dropin() -> configparser.ConfigParser:
    cp = configparser.ConfigParser(strict=False, allow_no_value=True)
    cp.optionxform = str
    cp.read_string("\n".join(
        ln for ln in (DROPIN_DIR / "spatium-recovery-login.conf").read_text().splitlines()
        if not ln.startswith("#")
    ))
    return cp


def test_dropin_replaces_the_sulogin_execstart() -> None:
    execs = [ln.split("=", 1)[1] for ln in
             (DROPIN_DIR / "spatium-recovery-login.conf").read_text().splitlines()
             if ln.startswith("ExecStart=")]
    # An empty ExecStart= clears sulogin-shell, then ours; `-` so a failure
    # never fails the unit (the script itself continues the boot).
    assert execs == ["", "-/usr/local/bin/spatium-recovery-login"]
    assert _dropin()["Service"]["StandardInput"] == "null"


EMERGENCY_DIR = SYSTEMD / "emergency.service.d"


def test_emergency_dropin_runs_the_same_login() -> None:
    text = (EMERGENCY_DIR / "spatium-recovery-login.conf").read_text()
    execs = [ln.split("=", 1)[1] for ln in text.splitlines() if ln.startswith("ExecStart=")]
    assert execs == ["", "-/usr/local/bin/spatium-recovery-login --emergency"]
    assert "StandardInput=null" in text
    assert "SYSTEMD_SULOGIN_FORCE" not in "\n".join(
        ln for ln in text.splitlines() if not ln.startswith("#")
    )


def test_old_sulogin_dropin_sorts_before_ours() -> None:
    """An install made before this change keeps 10-spatium-sulogin.conf; systemd
    merges drop-ins by filename, so ours (the ExecStart reset) is applied last."""
    assert "10-spatium-sulogin.conf" < "spatium-recovery-login.conf"


def test_only_rescue_and_emergency_services_are_overridden() -> None:
    """Normal boots never run either; no other unit's login is touched."""
    for d in (DROPIN_DIR, EMERGENCY_DIR):
        assert sorted(p.name for p in d.iterdir()) == ["spatium-recovery-login.conf"]
    for d in SYSTEMD.glob("*.d"):
        for f in d.glob("*.conf"):
            if d.name not in ("rescue.service.d", "emergency.service.d"):
                assert "spatium-recovery-login" not in f.read_text(), f


def test_script_is_executable_and_chmodded_in_postinst() -> None:
    assert os.access(SCRIPT, os.X_OK)
    post = (APPLIANCE / "mkosi.postinst").read_text()
    assert 'chmod 0755 "$BUILDROOT/usr/local/bin/spatium-recovery-login"' in post


def test_grub_rescue_entry_describes_the_login() -> None:
    import sys
    out = subprocess.run(
        [sys.executable, str(RENDERER), "--print", "--root-a-uuid", "a", "--root-b-uuid", "b"],
        capture_output=True, text=True, check=True,
    ).stdout
    start = out.index("--id=rescue {")
    blk = out[start : out.index("\n}", start)]
    assert "spatium-recovery-login.conf" in blk
    assert "username + password" in blk
    assert "systemd.unit=rescue.target" in blk
    # Audit lines on the console during a login attempt held the serial port
    # long enough for a session's hang-up to cut its last message (#5027).
    assert " audit=0 " in blk
    assert "root shell only" not in blk and "cannot open a shell:" not in blk
    assert "recovery login)" in out


# ── the script ────────────────────────────────────────────────────────────────

PASSWORDS = {"root": "rootpw", "alice": "alicepw", "bob": "bobpw"}


def _run(tmp_path: Path, consoles: str, inputs: dict[str, str],
         sessions: dict[str, int] | None = None, args: tuple[str, ...] = (),
         etc_mounted: bool = True, var_mounted: bool | None = None, mount_ok: bool = True,
         accounts: bool = True, lower_exists: bool = True, etc_fstype: str = "overlay",
         no_session: tuple[str, ...] = (), expired: dict[str, int] | None = None,
         hangup: tuple[str, ...] = (), after_hangup: str = "", timeout: int = 60,
         shells: dict[str, str] | None = None):
    """Run the script. sessions maps username -> the exit status of that user's shell.

    Stubs model the real tools. unix_chkpwd USER nonull: exit 0 only for PASSWORDS[USER]
    (NUL-terminated on stdin), else 7; unix_chkpwd USER chkexpiry: expired[USER], else 0.
    runuser -l -- USER -c CMD: never prompts; runs CMD with SHELL set to a stub user shell
    that logs "fd9 open" if the marker's fd reached it, and exits with sessions[USER];
    users in no_session fail before CMD runs. Users in hangup fail the same way, and
    also hang the console up as the kernel does when a session leader that owned it
    exits: the stub empties tty1 and moves tty1.out aside, so the descriptors the script
    holds read end-of-file and write nowhere, and tty1 afterwards holds after_hangup.
    login (what the script used to call): like util-linux, after a failed password it
    asks for a NEW name + password itself and opens a session for whoever then
    authenticates, and exits 0 after its last failed try. Both log "session USER".

    mountpoint/findmnt/mount/umount are stubs recording to calls.log: /etc is a mount
    point when etc_mounted (rescue: etc.mount ran), /var when var_mounted (default: the
    same as etc_mounted); mount fails unless mount_ok. accounts: whether the bare /etc
    has someone who can log in.
    """
    sessions = sessions or {}
    expired = expired or {}
    if var_mounted is None:
        var_mounted = etc_mounted
    bindir = tmp_path / "bin"
    dev = tmp_path / "dev"
    bindir.mkdir()
    dev.mkdir()
    (tmp_path / "run").mkdir()
    log = tmp_path / "calls.log"
    (tmp_path / "consoles").write_text(consoles)
    for name, text in inputs.items():
        (dev / name).write_text(text)
    # id -nG: root -> root; alice -> sudo; bob -> users; others unknown.
    (bindir / "id").write_text(
        '#!/bin/sh\nfor a; do u=$a; done\ncase "$u" in root) echo root;; alice) echo "alice sudo";;'
        ' bob) echo "bob users";; *) exit 1;; esac\n')
    pw = "".join(f'{u}) [ "$p" = {w} ];; ' for u, w in PASSWORDS.items())
    exp = "".join(f"{u}) exit {rc};; " for u, rc in expired.items())
    (bindir / "unix_chkpwd").write_text(
        f'#!/bin/bash\nif [ "$2" = chkexpiry ]; then case "$1" in {exp}esac; exit 0; fi\n'
        f'IFS= read -r -d "" p || exit 7\ncase "$1" in {pw}*) false;; esac && exit 0; exit 7\n')
    shell_rc = "".join(f"{u}) rc={rc};; " for u, rc in sessions.items())
    refuse = "".join(f"{u}) exit 1;; " for u in no_session)
    hang = "".join(
        f"{u}) : >{dev}/tty1; printf '%s' '{after_hangup}' >{dev}/tty1.new;"
        f" mv {dev}/tty1.new {dev}/tty1; mv {dev}/tty1.out {dev}/tty1.dead; exit 1;; "
        for u in hangup
    )
    (bindir / "runuser").write_text(
        f'#!/bin/sh\n[ "$1" = -l ] && [ "$2" = -- ] || exit 2\nu=$3\ncase "$u" in {refuse}{hang}esac\n'
        f'rc=0; case "$u" in {shell_rc}esac\necho session $u >>{log}\n'
        f'RC=$rc SHELL={bindir}/usershell exec sh -c "$5"\n')
    (bindir / "usershell").write_text(
        f'#!/bin/sh\nif {{ true >&9; }} 2>/dev/null; then echo fd9 open >>{log}; fi\nexit $RC\n')
    # util-linux login: a failed password re-asks for a login name (any account).
    (bindir / "login").write_text(
        "#!/bin/bash\nu=$2; tries=0\nwhile [ $tries -lt 3 ]; do\n"
        '  printf "Password: "; IFS= read -r p || exit 0\n'
        f'  if case "$u" in {pw}*) false;; esac; then echo session $u >>{log}; exit 0; fi\n'
        '  tries=$((tries+1)); printf "Login incorrect\\n%s login: " x\n'
        "  IFS= read -r u || exit 0\ndone\nexit 0\n")
    # setsid -w -c CMD...  ->  CMD...
    (bindir / "setsid").write_text('#!/bin/sh\nwhile [ "${1#-}" != "$1" ]; do shift; done\nexec "$@"\n')
    # never signal by tty on the machine running the tests
    (bindir / "pkill").write_text('#!/bin/sh\n[ "$1" = -t ] && exit 0\nexec /usr/bin/pkill "$@"\n')
    state = tmp_path / "state"
    state.mkdir()
    for name, on in (("etc", etc_mounted), ("var", var_mounted)):
        if on:
            (state / name).touch()
    if lower_exists:
        (tmp_path / "lower").mkdir()
    (tmp_path / "var" / "persist" / "etc").mkdir(parents=True)
    # mountpoint -q DIR: "mounted" once its state file exists
    (bindir / "mountpoint").write_text(
        f'#!/bin/sh\ncase "$2" in {tmp_path}/etc) [ -e {state}/etc ];; *) [ -e {state}/var ];; esac\n')
    # findmnt -n -v -o FSTYPE,OPTIONS -M DIR: etc.mount's options verbatim. With /var
    # missing they are the same string (the upper is the root fs's own stub).
    (bindir / "findmnt").write_text(
        f'#!/bin/sh\necho "{etc_fstype} rw,relatime,lowerdir=/usr/lib/etc.image,'
        f'upperdir={tmp_path}/var/persist/etc,workdir={tmp_path}/var/persist/etc-work"\n')
    (bindir / "mount").write_text(
        f'#!/bin/sh\necho mount $* >>{log}\n' + ('' if mount_ok else 'echo boom >&2; exit 32\n')
        + f'for a; do t=$a; done\ncase "$t" in {tmp_path}/etc) touch {state}/etc;; *) touch {state}/var;; esac\n')
    (bindir / "umount").write_text(
        f'#!/bin/sh\necho umount $* >>{log}\nfor a; do t=$a; done\n'
        f'case "$t" in {tmp_path}/etc) rm -f {state}/etc;; *) rm -f {state}/var;; esac\n')
    (bindir / "passwd").write_text(f'#!/bin/sh\necho "root {"P" if accounts else "L"} x"\n')
    login_shells = "".join(f'{u}) sh={sh};; ' for u, sh in (shells or {}).items())
    (bindir / "getent").write_text(
        '#!/bin/sh\n'
        'if [ "$1" = passwd ]; then sh=/bin/bash; '
        f'case "$2" in {login_shells}esac; echo "$2:x:1000:1000::/home/$2:$sh"; exit 0; fi\n'
        f'echo "sudo:x:27:{"alice" if accounts else ""}"\n')
    (bindir / "systemctl").write_text(f"#!/bin/sh\necho systemctl $* >>{log}\n")
    for f in bindir.iterdir():
        f.chmod(0o755)
    env = {
        **os.environ,
        "PATH": f"{bindir}:{os.environ['PATH']}",
        "SPATIUM_RECOVERY_PROC_CONSOLES": str(tmp_path / "consoles"),
        "SPATIUM_RECOVERY_DEV": str(dev),
        "SPATIUM_RECOVERY_DELAY": "0",
        "SPATIUM_RECOVERY_OUT_SUFFIX": ".out",
        "SPATIUM_RECOVERY_ETC": str(tmp_path / "etc"),
        "SPATIUM_RECOVERY_VAR": str(tmp_path / "var"),
        "SPATIUM_RECOVERY_ETC_LOWER": str(tmp_path / "lower"),
        "SPATIUM_RECOVERY_CHKPWD": str(bindir / "unix_chkpwd"),
        "SPATIUM_RECOVERY_RUN": str(tmp_path / "run"),
    }
    # A new session, so a timeout can kill the console loops it leaves behind.
    p = subprocess.Popen(["bash", str(SCRIPT), *args], env=env, stdout=subprocess.PIPE,
                         stderr=subprocess.PIPE, text=True, start_new_session=True)
    try:
        out, err = p.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        os.killpg(p.pid, signal.SIGKILL)
        p.communicate()
        raise
    r = subprocess.CompletedProcess(p.args, p.returncode, out, err)
    calls = log.read_text().splitlines() if log.exists() else []
    return r, calls


def _run_hung(tmp_path: Path, *a, **kw) -> list[str]:
    """A run that must NOT end (the console keeps prompting): stop it after a moment
    and return the calls it made."""
    try:
        _run(tmp_path, *a, timeout=3, **kw)
    except subprocess.TimeoutExpired:
        pass
    log = tmp_path / "calls.log"
    return log.read_text().splitlines() if log.exists() else []


TTY = "tty0 -WU (E  p  )  4:1\nttyS0 -W- (EC p a)  4:64\n"


def test_sudo_member_gets_a_shell_and_boot_continues(tmp_path) -> None:
    r, calls = _run(tmp_path, TTY, {"tty1": "alice\nalicepw\n"})
    assert calls == ["session alice", "systemctl --no-block default"], r.stderr


def test_root_is_offered_the_same_login(tmp_path) -> None:
    r, calls = _run(tmp_path, TTY, {"ttyS0": "root\nrootpw\n"})
    assert calls[0] == "session root"


def test_account_outside_sudo_is_refused_before_any_shell(tmp_path) -> None:
    # bob (right password) and an unknown name are refused; alice after them works.
    r, calls = _run(tmp_path, TTY, {"tty1": "bob\nbobpw\nnobody\nx\nalice\nalicepw\n"})
    assert calls == ["session alice", "systemctl --no-block default"]
    assert "Login incorrect" in (tmp_path / "dev" / "tty1.out").read_text()


def test_wrong_password_returns_to_the_scripts_own_prompt(tmp_path) -> None:
    r, calls = _run(tmp_path, TTY, {"tty1": "alice\nwrong\nalice\nalicepw\n"})
    assert calls == ["session alice", "systemctl --no-block default"]
    out = (tmp_path / "dev" / "tty1.out").read_text()
    assert out.count("recovery login:") == 2 and "Login incorrect" in out


def test_wrong_password_then_a_non_sudo_account_never_gets_a_shell(tmp_path) -> None:
    """login(1) asked for a NEW name after a failed password and opened a session
    for whoever then authenticated, outside the sudo check. Whatever tool opens
    the shell must authenticate exactly the name the script checked."""
    # alice fails, then the typed lines continue as if answering a second prompt:
    # bob + his right password. No session may open for bob, and the boot
    # must not continue.
    calls = _run_hung(tmp_path, TTY, {"tty1": "alice\nwrong\nbob\nbobpw\n"})
    assert "session bob" not in calls, calls
    assert not any(c.startswith("systemctl") for c in calls), calls


def test_a_failed_login_never_continues_the_boot(tmp_path) -> None:
    """login(1) exited 0 after its last failed try (and on its 60 s timeout), which
    the script took for 'the shell ended'. Failed authentication (here: three
    wrong passwords, then the console input ends) must keep prompting."""
    calls = _run_hung(tmp_path, TTY, {"tty1": "alice\nx\nalice\ny\nalice\nz\n"})
    assert calls == [], calls


def test_a_session_that_could_not_open_does_not_continue_the_boot(tmp_path) -> None:
    calls = _run_hung(tmp_path, TTY, {"tty1": "alice\nalicepw\n"}, no_session=("alice",))
    assert not any(c.startswith("systemctl") for c in calls), calls
    assert "Could not open a session" in (tmp_path / "dev" / "tty1.out").read_text()


def test_a_hung_up_console_is_reopened_after_a_session_that_could_not_open(tmp_path) -> None:
    """setsid -c makes the console the session's controlling terminal and the kernel
    hangs it up when that session ends: the descriptors opened once at the start
    then read end-of-file and write nowhere, so the console stayed dead (no message,
    no prompt) after a nologin shell. The console is opened again, the message is
    written to it, and the prompt works."""
    calls = _run_hung(
        tmp_path, TTY, {"tty1": "alice\nalicepw\n"},
        hangup=("alice",), after_hangup="root\nrootpw\n",
    )
    assert calls == ["session root", "systemctl --no-block default"], calls
    out = (tmp_path / "dev" / "tty1.out").read_text()
    assert "Could not open a session for alice" in out
    assert out.count("recovery login:") == 1  # the reopened console's own prompt


def test_a_nologin_account_gets_its_message_whole_and_no_session(tmp_path) -> None:
    """A session's end hangs the console up, and on a serial port the hang-up
    discards output still queued: nologin's own message came out cut. An account
    whose shell refuses every login is answered by the script, with no session."""
    _, calls = _run(
        tmp_path, TTY, {"tty1": "alice\nalicepw\nroot\nrootpw\n"},
        shells={"alice": "/usr/sbin/nologin"},
    )
    assert calls == ["session root", "systemctl --no-block default"], calls
    out = (tmp_path / "dev" / "tty1.out").read_text()
    assert "This account is currently not available.\nCould not open a session for alice." in out


def test_the_shell_ending_with_a_failing_status_still_ends_the_console(tmp_path) -> None:
    """exit after a failed command returns that command's status; a session that
    started is a session, whatever its status."""
    r, calls = _run(tmp_path, TTY, {"tty1": "alice\nalicepw\n"}, sessions={"alice": 1})
    assert calls == ["session alice", "systemctl --no-block default"]


def test_the_marker_fd_is_closed_before_the_users_shell(tmp_path) -> None:
    """fd 9 is a root-opened file in /run; the interactive shell and what it runs
    must not inherit it."""
    r, calls = _run(tmp_path, TTY, {"tty1": "alice\nalicepw\n"})
    assert "fd9 open" not in calls, calls
    assert calls == ["session alice", "systemctl --no-block default"], r.stderr


def test_an_expired_account_is_refused_as_login_did(tmp_path) -> None:
    """unix_chkpwd's password check ignores expiry; login(1)'s PAM account step
    refused an expired account (13) and a password expired past its inactive
    period (27). A password that must be changed (12) still gets the shell."""
    for rc in (13, 27):
        d = tmp_path / str(rc)
        d.mkdir()
        assert _run_hung(d, TTY, {"tty1": "alice\nalicepw\n"}, expired={"alice": rc}) == []
    r, calls = _run(tmp_path, TTY, {"tty1": "alice\nalicepw\n"}, expired={"alice": 12})
    assert calls == ["session alice", "systemctl --no-block default"], r.stderr


def test_password_is_not_echoed_and_empty_is_refused(tmp_path) -> None:
    calls = _run_hung(tmp_path, TTY, {"tty1": "root\n\nalice\nalicepw-wrong\n"})
    assert calls == [], calls
    assert "alicepw-wrong" not in (tmp_path / "dev" / "tty1.out").read_text()


def test_only_enabled_consoles_are_prompted(tmp_path) -> None:
    consoles = "tty0 -WU (E  p  )  4:1\nttyS1 -W- (C p a)  4:65\n"
    r, calls = _run(tmp_path, consoles, {"tty1": "alice\nalicepw\n", "ttyS1": "root\nrootpw\n"})
    assert calls == ["session alice", "systemctl --no-block default"]


def test_nothing_is_accepted_without_a_password_check(tmp_path) -> None:
    """The group filter only narrows: every accepted name's password is checked
    by the script, and login(1) (which re-prompts for another name) is not used."""
    text = SCRIPT.read_text()
    assert "check_password" in text and "nonull" in text
    assert "nullok" not in text.replace("No nullok", "")
    assert "setsid -w -c runuser -l -- " in text
    assert not re.search(r"^\s*(setsid -w -c )?login ", text, re.M)
    assert "autologin" not in text.lower()


def test_session_opens_only_after_the_group_and_password_checks() -> None:
    text = SCRIPT.read_text()
    between = text[text.index("if ! allowed"):text.index("setsid -w -c runuser")]
    assert "check_password" in between


def test_pkill_comes_from_procps_which_the_image_lists() -> None:
    """The script uses pkill; procps must be in the image on purpose, not by
    accident of openssh-server / cloud-init depending on it."""
    pkgs = (APPLIANCE / "mkosi.conf").read_text().split()
    assert "procps" in pkgs


def test_installer_writes_no_sulogin_drop_in() -> None:
    """The installer's SYSTEMD_SULOGIN_FORCE drop-in (a password-free root shell)
    reached only the slot it wrote, because it lands in the /etc overlay that is
    mounted after systemd loads its units. Both rescue and emergency now use the
    image's own drop-ins; the installer writes neither."""
    installer = (APPLIANCE / "mkosi.extra/usr/local/bin/spatium-install").read_text()
    assert "SYSTEMD_SULOGIN_FORCE=1" not in installer
    assert "10-spatium-sulogin" not in installer
    assert "$_u.service.d" not in installer
    assert "mkdir -p \"$MOUNT/etc/systemd/system/emergency.service.d\"" not in installer


# ── emergency mode: the account store ─────────────────────────────────────────

def test_emergency_mounts_var_and_a_readonly_overlay_then_undoes_them(tmp_path) -> None:
    r, calls = _run(tmp_path, TTY, {"tty1": "alice\nalicepw\n"},
                    args=("--emergency",), etc_mounted=False)
    t = str(tmp_path)
    assert calls == [
        f"mount -o ro -L var {t}/var",
        f"mount -t overlay overlay -o ro,lowerdir={t}/var/persist/etc:{t}/lower {t}/etc",
        "session alice",
        f"umount -- {t}/etc",
        f"umount -- {t}/var",
        "systemctl --no-block default",
    ], r.stderr
    assert "emergency mode" in (tmp_path / "dev" / "tty1.out").read_text()


def test_nothing_is_mounted_when_etc_is_already_the_overlay(tmp_path) -> None:
    """rescue.target, or emergency reached after etc.mount ran: no mounts, and
    nothing of systemd's own is unmounted."""
    r, calls = _run(tmp_path, TTY, {"tty1": "alice\nalicepw\n"}, etc_mounted=True)
    assert calls == ["session alice", "systemctl --no-block default"], r.stderr


def test_an_already_mounted_var_is_left_alone(tmp_path) -> None:
    r, calls = _run(tmp_path, TTY, {"tty1": "alice\nalicepw\n"},
                    etc_mounted=False, var_mounted=True)
    t = str(tmp_path)
    assert [c.split()[0] for c in calls] == ["mount", "session", "umount", "systemctl"], calls
    assert calls[0].endswith(f"{t}/etc") and calls[2] == f"umount -- {t}/etc"


def test_fallback_notice_names_the_reason_and_the_way_out(tmp_path) -> None:
    out = _run_fallback(tmp_path, accounts=False)
    assert "did not mount: boom" in out
    assert "No account here can log in" in out
    assert "Ctrl-Alt-Del" in out and 'labelled "var"' in out
    assert "recovery login:" not in out


def test_fallback_with_a_bare_etc_account_still_asks_for_a_password(tmp_path) -> None:
    out = _run_fallback(tmp_path, accounts=True)
    assert "did not mount: boom" in out
    assert "recovery login:" in out
    assert "No account here can log in" not in out


def _run_fallback(tmp_path: Path, accounts: bool, etc_mounted: bool = False,
                  var_mounted: bool | None = None) -> str:
    """Run in emergency mode with /var failing to mount; stop it after a moment
    (with no account it waits for a reboot) and return what the console showed."""
    try:
        _run(tmp_path, TTY, {"tty1": "alice\nalicepw\n"}, args=("--emergency",),
             etc_mounted=etc_mounted, var_mounted=var_mounted, mount_ok=False,
             accounts=accounts, timeout=3)
    except subprocess.TimeoutExpired:
        pass
    return (tmp_path / "dev" / "tty1.out").read_text()


# ── /var missing: a mount on /etc is not the account overlay ──────────────────

def test_etc_stub_mount_with_var_missing_is_not_taken_for_the_overlay(tmp_path) -> None:
    """etc.mount mounts its overlay even when /var did not mount (the upper is then
    the root fs's own /var/persist/etc stub). The script must still try /var and
    report why it failed, not take any mount on /etc as the account store."""
    out = _run_fallback(tmp_path, accounts=False, etc_mounted=True, var_mounted=False)
    assert "did not mount: boom" in out
    assert "No account here can log in" in out


def test_var_missing_stub_etc_is_replaced_by_the_real_overlay_when_var_mounts(tmp_path) -> None:
    r, calls = _run(tmp_path, TTY, {"tty1": "alice\nalicepw\n"}, args=("--emergency",),
                    etc_mounted=True, var_mounted=False)
    t = str(tmp_path)
    assert calls[:2] == [
        f"mount -o ro -L var {t}/var",
        f"mount -t overlay overlay -o ro,lowerdir={t}/var/persist/etc:{t}/lower {t}/etc",
    ], calls


def test_a_non_overlay_mount_on_etc_is_not_the_account_store(tmp_path) -> None:
    r, calls = _run(tmp_path, TTY, {"tty1": "alice\nalicepw\n"}, etc_mounted=True,
                    var_mounted=True, etc_fstype="tmpfs")
    assert calls[0].startswith("mount -t overlay"), calls
