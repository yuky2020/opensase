#!/usr/bin/env python3
"""Drive the Windows test VM of scripts/vm/windows-container.sh without SSH or a browser.

It talks to the QEMU monitor inside the opensase-win container.

  wincon.py key <qemu-key>...      send keys, for example: key meta_l-x a
  wincon.py type "<text>" [enter]  type text into the focused window
  wincon.py shot <file.png>        save a screenshot (needs Pillow on the host)
  wincon.py run "<powershell>" [timeout]
      Type the command into the focused (admin) PowerShell. Its output goes to the
      shared folder and is printed here.

While the tunnel is connected, the kill switch blocks \\\\host.lan. Use run only when
disconnected, or have the command write locally and copy the result afterwards.
"""
import os
import subprocess
import sys
import time

CONTAINER = os.environ.get("WIN_CONTAINER", "opensase-win")
SHARED = os.path.join(
    os.environ.get("WIN_DIR", os.path.expanduser("~/.local/share/opensase-vms/windows")),
    "shared",
)

MONITOR = """
import socket, sys, time
s = socket.socket(socket.AF_UNIX)
s.connect("/run/shm/monitor.sock")
time.sleep(0.2)
s.recv(65536)
for c in sys.stdin.read().splitlines():
    s.send((c + "\\n").encode())
    time.sleep(0.06)
time.sleep(0.3)
"""

KEYS = {
    " ": "spc", "-": "minus", "\\": "backslash", ".": "dot", "/": "slash",
    ":": "shift-semicolon", "_": "shift-minus", '"': "shift-apostrophe",
    "'": "apostrophe", "=": "equal", ";": "semicolon", ",": "comma",
    "$": "shift-4", "(": "shift-9", ")": "shift-0", "|": "shift-backslash",
    ">": "shift-dot", "<": "shift-comma", "*": "shift-8", "&": "shift-7",
    "@": "shift-2", "#": "shift-3", "+": "shift-equal",
    "{": "shift-bracket_left", "}": "shift-bracket_right",
    "[": "bracket_left", "]": "bracket_right", "~": "shift-grave_accent",
    "!": "shift-1", "%": "shift-5", "?": "shift-slash", "`": "grave_accent",
}


def monitor(cmds):
    subprocess.run(["docker", "exec", "-i", CONTAINER, "python3", "-c", MONITOR],
                   input="\n".join(cmds), text=True, check=True)


def keys_for(text):
    out = []
    for ch in text:
        if ch.isdigit() or (ch.isalpha() and ch.islower()):
            out.append("sendkey " + ch)
        elif ch.isalpha():
            out.append("sendkey shift-" + ch.lower())
        else:
            out.append("sendkey " + KEYS[ch])
    return out


def shot(path):
    monitor(["screendump /tmp/s.ppm"])
    subprocess.run(["docker", "cp", "-q", CONTAINER + ":/tmp/s.ppm", path + ".ppm"], check=True)
    from PIL import Image  # host-side only
    Image.open(path + ".ppm").save(path)
    os.remove(path + ".ppm")


def read_out(path):
    raw = open(path, "rb").read()
    for enc in ("utf-16", "utf-8"):
        try:
            return raw.decode(enc)
        except UnicodeDecodeError:
            continue
    return raw.decode("latin-1")


def run(cmd, timeout):
    out = os.path.join(SHARED, "out.txt")
    if os.path.exists(out):
        os.remove(out)
    line = ("& { %s } *> \\\\host.lan\\Data\\out.txt; "
            "'DONE-MARK' | Out-File -Append \\\\host.lan\\Data\\out.txt") % cmd
    monitor(keys_for(line) + ["sendkey ret"])
    deadline = time.time() + timeout
    while time.time() < deadline:
        if os.path.exists(out) and "DONE-MARK" in read_out(out):
            break
        time.sleep(2)
    else:
        print("(timeout after %ds)" % timeout)
    if os.path.exists(out):
        text = read_out(out).replace("\r", "")
        print("\n".join(l for l in text.split("\n") if "DONE-MARK" not in l))


def main(argv):
    if len(argv) < 2:
        print(__doc__)
        return 2
    cmd = argv[1]
    if cmd == "key":
        monitor(["sendkey " + k for k in argv[2:]])
    elif cmd == "type":
        monitor(keys_for(argv[2]) + (["sendkey ret"] if argv[3:] == ["enter"] else []))
    elif cmd == "shot":
        shot(argv[2])
    elif cmd == "run":
        run(argv[2], int(argv[3]) if len(argv) > 3 else 120)
    else:
        print(__doc__)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
