#!/usr/bin/env bash
# kea-link-down-check.sh — does the Kea in an image stay idle when an interface
# it listens on goes down (#6224)? Run by `make kea-link-down-check` and
# build-dhcp-images.yml.
#
#   usage: scripts/kea-link-down-check.sh <image> [docker run options...]
#
# Kea 3.2.1 waits with select() unless told otherwise, and then uses a whole
# CPU core once a raw socket's interface goes down. The image's entrypoint
# tells it otherwise (KEA_EVENT_HANDLER_TYPE=poll), so this starts the image
# through that entrypoint, with a stand-in for the agent, has Kea listen on the
# container's own eth0 with a raw socket, and measures its CPU with eth0 down
# and then up again. Nothing leaves the container while eth0 is up.
# `-e KEA_EVENT_HANDLER_TYPE=select` after the image shows the failure.
#
# Needs NET_ADMIN in the container, to take eth0 down, and the default bridge
# network, for an eth0 to take down.
#
# Exit status: 0 Kea stayed idle, 1 it did not, 2 the check could not run.

set -uo pipefail

image="${1:?usage: $0 <kea image> [docker run options...]}"
shift

work="$(mktemp -d)"
cid=
cleanup() {
  [ -n "$cid" ] && docker rm -f "$cid" >/dev/null 2>&1
  rm -rf "$work"
}
trap cleanup EXIT

printf '#!/bin/sh\nexec sleep 600\n' >"$work/agent"
chmod 0755 "$work" "$work/agent"

if ! cid="$(docker run -d --cap-add NET_ADMIN \
  -e SPATIUM_API_URL=http://127.0.0.1:9 -e SPATIUM_AGENT_KEY=unused \
  -v "$work/agent:/usr/local/bin/spatium-dhcp-agent:ro" \
  "$@" "$image")"; then
  echo "✗ could not start $image" >&2
  exit 2
fi

docker exec -i -u 0 "$cid" python3 - <<'EOF'
import fcntl, json, os, socket, struct, sys, time

SOCKET = "/run/kea/kea4-ctrl-socket"
CONFIG = os.environ.get("KEA_CONFIG_PATH", "/etc/kea/kea-dhcp4.conf")
#: Percent of one core. Idle Kea measures 0, the fault measures about 100, and
#: less on a starved host: 29 when the container has only 0.3 of a CPU.
LIMIT = 10


def cannot(why):
    print(f"✗ could not run the check: {why}", file=sys.stderr)
    sys.exit(2)


def interface(request, value=0):
    """SIOCGIFFLAGS / SIOCSIFFLAGS / SIOCGIFADDR on eth0. ioctls, because the
    UBI image has no ``ip``."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        try:
            return fcntl.ioctl(s, request, struct.pack("16sH22x", b"eth0", value))
        except OSError as exc:
            cannot(f"eth0 ioctl {request:#x}: {exc}")


def set_up(up):
    flags = struct.unpack_from("H", interface(0x8913), 16)[0]
    interface(0x8914, flags | 1 if up else flags & ~1)


def command(name):
    with socket.socket(socket.AF_UNIX) as s:
        s.settimeout(10)
        s.connect(SOCKET)
        s.sendall(json.dumps({"command": name}).encode())
        reply = b"".join(iter(lambda: s.recv(65536), b""))
    return json.loads(reply)


def kea_pid():
    for entry in os.listdir("/proc"):
        if entry.isdigit():
            try:
                with open(f"/proc/{entry}/comm") as f:
                    if f.read().strip() == "kea-dhcp4":
                        return int(entry)
            except OSError:
                pass  # gone between the listing and the read
    cannot("no kea-dhcp4 process")


def cpu(pid, seconds=5):
    def ticks():
        with open(f"/proc/{pid}/stat") as f:
            fields = f.read().rsplit(")", 1)[1].split()
        return int(fields[11]) + int(fields[12])

    time.sleep(2)
    before = ticks()
    time.sleep(seconds)
    return 100 * (ticks() - before) / os.sysconf("SC_CLK_TCK") / seconds


for _ in range(100):
    if os.path.exists(SOCKET):
        break
    time.sleep(0.2)
else:
    cannot("Kea never opened its control socket")

address = socket.inet_ntoa(interface(0x8915)[20:24])
subnet = address.rsplit(".", 1)[0] + ".0/24"
with open(CONFIG, "w") as f:
    json.dump(
        {
            "Dhcp4": {
                "interfaces-config": {"interfaces": ["eth0"], "dhcp-socket-type": "raw"},
                "control-socket": {"socket-type": "unix", "socket-name": SOCKET},
                "lease-database": {"type": "memfile", "persist": False},
                "subnet4": [{"id": 1, "subnet": subnet}],
            }
        },
        f,
    )
reply = command("config-reload")
if reply.get("result") != 0:
    cannot(f"config-reload: {reply.get('text')}")
time.sleep(1)
# Without a packet socket there is nothing to measure and every figure is 0.
with open("/proc/net/packet") as f:
    if len(f.readlines()) < 2:
        cannot("Kea opened no raw socket")

pid = kea_pid()
failed = False
for label, up in (("interface down", False), ("interface up again", True)):
    set_up(up)
    used = cpu(pid)
    ok = used < LIMIT
    failed |= not ok
    print(f"{'✓' if ok else '✗'} {label}: kea-dhcp4 used {used:.0f}% of a core")
# Not 1: `docker exec` answers 1 for a container that is not running.
sys.exit(3 if failed else 0)
EOF
status=$?
case "$status" in
  0) ;;
  3)
    status=1
    echo "✗ Kea in $image spins on a down interface (#6224)" >&2
    ;;
  *)
    status=2
    docker logs "$cid" 2>&1 | tail -20 >&2
    ;;
esac
exit "$status"
