#!/usr/bin/env python3
"""Write the erofs-builder metadata fixture: a PAX tar whose entries carry the metadata a container
rootfs can hold and a packed rootfs must keep -- numeric ownership that disagrees with the entry's
user name, setuid, a file capability and a user xattr, a device node, a hardlink and a symlink.
tarfile sets every field directly, so no root and no real files are needed, and the output is
byte-identical on every run. `make test-erofs-builder` packs it and checks the result (check.sh).

With --root, the archive starts with its own ./ entry (0700, uid/gid 7), which the packed / must
take; without it (as `docker export` writes), / must come out 0755 root.

usage: mk-fixture.py [--root] <out.tar>
"""
import io
import struct
import sys
import tarfile

MTIME = 1700000000
# vfs_cap_data revision 2 (VFS_CAP_REVISION_2 | VFS_CAP_FLAGS_EFFECTIVE): cap_net_raw (13), +ep.
CAP_NET_RAW_EP = struct.pack("<IIIII", 0x02000001, 1 << 13, 0, 0, 0)


def entry(name, kind=tarfile.REGTYPE, mode=0o644, uid=0, gid=0, uname="root", gname="root",
          data=b"", pax=None, **kw):
    t = tarfile.TarInfo(name)
    t.type, t.mode, t.uid, t.gid, t.uname, t.gname, t.mtime = kind, mode, uid, gid, uname, gname, MTIME
    t.size = len(data) if kind == tarfile.REGTYPE else 0
    t.pax_headers = pax or {}
    for k, v in kw.items():
        setattr(t, k, v)
    return t, (io.BytesIO(data) if kind == tarfile.REGTYPE else None)


ENTRIES = [
    entry("bin", tarfile.DIRTYPE, 0o755),
    entry("bin/busybox", mode=0o755, data=b"busybox\n"),
    entry("bin/sh", tarfile.SYMTYPE, 0o777, linkname="busybox"),
    entry("bin/su", mode=0o4755, data=b"su\n"),                          # setuid root
    entry("bin/su-link", tarfile.LNKTYPE, 0o4755, linkname="bin/su"),      # hardlink
    entry("bin/ping", mode=0o755, data=b"ping\n",                        # file capability
          pax={"SCHILY.xattr.security.capability": CAP_NET_RAW_EP.decode("latin-1")}),
    entry("dev", tarfile.DIRTYPE, 0o755),
    entry("dev/null", tarfile.CHRTYPE, 0o666, devmajor=1, devminor=3),
    # uid 1234 named "nobody": a builder that maps by name gets its own nobody (Alpine: 65534).
    entry("app", tarfile.DIRTYPE, 0o750, uid=1234, gid=1234, uname="nobody", gname="nobody"),
    entry("app/data", mode=0o640, uid=1234, gid=5678, uname="nobody", gname="app",
          data=b"data\n", pax={"SCHILY.xattr.user.lockboot": "test"}),
    entry("init", mode=0o755, data=b"init\n"),
]


def main():
    args = sys.argv[1:]
    root = args[:1] == ["--root"]
    args = args[1:] if root else args
    if len(args) != 1:
        raise SystemExit(__doc__.strip().splitlines()[-1])
    entries = ([entry("./", tarfile.DIRTYPE, 0o700, uid=7, gid=7, uname="u7", gname="g7")]
               if root else []) + ENTRIES
    with tarfile.open(args[0], "w", format=tarfile.PAX_FORMAT) as tar:
        for t, f in entries:
            tar.addfile(t, f)


if __name__ == "__main__":
    main()
