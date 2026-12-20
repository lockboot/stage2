#!/bin/sh
# Check a packed payload's rootfs.erofs against the metadata mk-fixture.py put in the tar (runs in
# lockboot:erofs-builder, which carries dump.erofs). Prints one line per inode and FAILs on any
# difference; exit 0 only if every inode matches.
#
# usage: check.sh <payload.zip | rootfs.erofs> <root uid> <root gid> <root mode>
#        (the expected / directory; a .erofs is checked as is, e.g. a detached image's erofs region)
set -eu
zip="$1"
t=$(mktemp -d); trap 'rm -rf "$t"' EXIT
case "$zip" in
    *.erofs) cp "$zip" "$t/rootfs.erofs" ;;
    *) unzip -q -o "$zip" rootfs.erofs -d "$t" ;;
esac
img="$t/rootfs.erofs"
meta=$(od -An -tu4 -j $((1024 + 0x28)) -N4 "$img" | tr -d ' ')     # superblock meta_blkaddr

# uid gid mode type links xattr nid, from dump.erofs --path. dump.erofs prints only the permission
# bits, so mode is the inode's own i_mode (offset 4 in the inode at meta_blkaddr * 4096 + nid * 32),
# masked to 07777 so setuid / setgid / sticky show.
inode() {
    d=$(dump.erofs --path="$1" "$img")
    nid=$(echo "$d" | awk '/^NID:/ { print $2 }')
    raw=$(od -An -tu2 -j $((meta * 4096 + nid * 32 + 4)) -N2 "$img" | tr -d ' ')
    echo "$d" | awk -v mode="$(printf '%04o' $((raw & 07777)))" -v nid="$nid" '
        /^Size:/   { ty = $6; for (i = 7; i <= NF; i++) ty = ty "_" $i }
        /^NID:/    { links = $4 }
        /Xattr size:/ { x = $NF }
        /^Uid:/    { u = $2; g = $4 }
        END        { printf "uid=%s gid=%s mode=%s type=%s links=%s xattr=%s nid=%s\n", u, g, mode, ty, links, (x > 0 ? "yes" : "no"), nid }'
}

fail=0
expect() {   # path, then the expected fields (nid is not compared)
    p="$1"; shift
    got=$(inode "$p"); want="$*"
    if [ "${got% nid=*}" = "$want" ]; then echo "ok    $p  $want"
    else echo "FAIL  $p  want: $want"; echo "            got:  ${got% nid=*}"; fail=1; fi
}

expect /            uid=$2 gid=$3 mode=$4 type=directory links=5 xattr=no
expect /bin/su      uid=0 gid=0 mode=4755 type=regular_file links=2 xattr=no
expect /bin/ping    uid=0 gid=0 mode=0755 type=regular_file links=1 xattr=yes
expect /dev/null    uid=0 gid=0 mode=0666 type=char_dev links=1 xattr=no
expect /app         uid=1234 gid=1234 mode=0750 type=directory links=2 xattr=no
expect /app/data    uid=1234 gid=5678 mode=0640 type=regular_file links=1 xattr=yes
expect /bin/sh      uid=0 gid=0 mode=0777 type=symlink_file links=1 xattr=no
expect /init        uid=0 gid=0 mode=0755 type=regular_file links=1 xattr=no

su=$(inode /bin/su); ln=$(inode /bin/su-link)
if [ "${su##* nid=}" = "${ln##* nid=}" ]; then echo "ok    /bin/su-link  hardlink of /bin/su"
else echo "FAIL  /bin/su-link  not a hardlink of /bin/su"; fail=1; fi

exit $fail
