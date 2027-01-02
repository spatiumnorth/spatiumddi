"""Kea's JSON reader takes no ``\\uXXXX`` above 00ff and refuses the whole
configuration for one, so the agent writes the characters as they are (#6543).
"""

from __future__ import annotations

import socket
import threading
from pathlib import Path

from spatium_dhcp_agent import kea_ctrl
from spatium_dhcp_agent.sync import SyncLoop

# A class name with an en dash and a Cyrillic option value.
DOC = {"Dhcp4": {"client-classes": [{"name": "a\u2013b", "test": "option[60].text == '\u0436'"}]}}


def test_the_config_file_holds_the_characters(tmp_path: Path) -> None:
    path = tmp_path / "kea-dhcp4.conf"
    SyncLoop._atomic_write_json(path, DOC)
    text = path.read_bytes().decode("utf-8")
    assert "\\u" not in text
    assert "a\u2013b" in text and "\u0436" in text


def test_a_command_holds_the_characters(tmp_path: Path) -> None:
    sock_path = tmp_path / "kea.sock"
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    server.bind(str(sock_path))
    server.listen(1)
    got: list[bytes] = []

    def answer() -> None:
        conn, _ = server.accept()
        with conn:
            got.append(conn.recv(65536))
            conn.sendall(b'{"result": 0}')

    thread = threading.Thread(target=answer)
    thread.start()
    kea_ctrl.send_command(sock_path, "config-set", DOC)
    thread.join(timeout=5)
    server.close()
    assert b"\\u" not in got[0]
    assert "a\u2013b".encode() in got[0]
