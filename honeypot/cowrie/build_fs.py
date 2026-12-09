"""Build Cowrie's fake file system with our persona files baked in.

    python build_fs.py <honeyfs dir> <output fs.pickle>

Runs inside the Cowrie image (setup.sh does this with a throwaway container),
so it always starts from the fs.pickle bundled with the Cowrie version in use.

Every file under <honeyfs dir> replaces the file at the same path in the fake
file system, or is added if it doesn't exist there (e.g. /etc/os-release, which
real Debian always has and stock Cowrie doesn't - a cheap honeypot tell).
Cowrie's own contents_path override can only replace files that already exist.
"""
from __future__ import annotations

import pickle
import sys
import time
from pathlib import Path

from cowrie.core.resources import open_data_binary

# node = [name, type, uid, gid, size, mode, ctime, contents, target, realfile]
# (cowrie.shell.fs); a directory's contents is its list of child nodes
A_NAME, A_TYPE, A_SIZE, A_CONTENTS = 0, 1, 4, 7
T_DIR, T_FILE = 1, 2
DIR_MODE, FILE_MODE = 0o040755, 0o100644


def child(node: list, name: str) -> list | None:
    return next((c for c in node[A_CONTENTS] if c[A_NAME] == name), None)


def put(root: list, virtual_path: str, data: bytes, now: int) -> str:
    *dirs, name = virtual_path.strip("/").split("/")
    node = root
    for d in dirs:
        nxt = child(node, d)
        if nxt is None:
            nxt = [d, T_DIR, 0, 0, 4096, DIR_MODE, now, [], None, None]
            node[A_CONTENTS].append(nxt)
        node = nxt
    existing = child(node, name)
    if existing is not None and existing[A_TYPE] == T_FILE:
        existing[A_CONTENTS], existing[A_SIZE] = data, len(data)
        return "replaced"
    if existing is not None:
        node[A_CONTENTS].remove(existing)
    node[A_CONTENTS].append([name, T_FILE, 0, 0, len(data), FILE_MODE, now, data, None, None])
    return "added"


def main() -> None:
    src, out = Path(sys.argv[1]), Path(sys.argv[2])
    with open_data_binary("fs.pickle") as f:
        root = pickle.load(f)
    now = int(time.time())
    for path in sorted(p for p in src.rglob("*") if p.is_file()):
        virtual = "/" + path.relative_to(src).as_posix()
        print(f"  {put(root, virtual, path.read_bytes(), now):8} {virtual}")
    out.write_bytes(pickle.dumps(root))


if __name__ == "__main__":
    main()
