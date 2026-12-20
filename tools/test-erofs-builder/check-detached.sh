#!/bin/sh
# Check a detached runtime image (mkruntime.sh --detached) against its image.json (runs in
# lockboot:erofs-builder): the dm-verity tree verifies against the root hash, the layout adds up,
# the gzipped ext4 base inflates to an ext4 image, and the erofs region keeps the fixture's
# metadata (check.sh). Exit 0 only if all hold.
#
# usage: check-detached.sh <dir holding rootfs.img + image.json> <root uid> <root gid> <root mode>
set -eu
dir="$1"; shift
img="$dir/rootfs.img"
field() { sed -n "s/.*\"$1\":\"\{0,1\}\([0-9a-f]*\)\"\{0,1\}[,}].*/\1/p" "$dir/image.json"; }
ROOT=$(field root_hash); SALT=$(field salt); N=$(field data_blocks)
B=$(field base_block); L=$(field base_len)
[ -n "$ROOT" ] && [ -n "$SALT" ] && [ -n "$N" ] && [ -n "$B" ] && [ -n "$L" ] || \
    { echo "FAIL  image.json missing a field: $(cat "$dir/image.json")"; exit 1; }

# Layout: data blocks = erofs blocks + the padded base; file = data blocks + the hash tree.
[ "$N" -eq $(( B + (L + 4095) / 4096 )) ] || { echo "FAIL  data_blocks $N != base_block $B + base"; exit 1; }
tree=0; level=$N
while :; do level=$(( (level + 127) / 128 )); tree=$(( tree + level )); [ "$level" -le 1 ] && break; done
size=$(stat -c %s "$img")
[ "$size" -eq $(( (N + tree) * 4096 )) ] || { echo "FAIL  size $size != ($N + $tree) * 4096"; exit 1; }
echo "ok    layout  data_blocks=$N (erofs $B + base $L B) tree=$tree size=$size"

# dm-verity, as the loader maps it: data and tree on one device, tree at the data end.
veritysetup verify "$img" "$img" "$ROOT" --no-superblock --hash-offset=$(( N * 4096 )) \
    --data-block-size=4096 --hash-block-size=4096 --data-blocks="$N" \
    --hash=sha256 --salt="$SALT" --format=1
echo "ok    verity  root=$ROOT"

t=$(mktemp -d); trap 'rm -rf "$t"' EXIT
# The base: gzip inside the verified region, inflating to an ext4 image (magic 0xEF53 at 0x438).
tail -c +$(( B * 4096 + 1 )) "$img" | head -c "$L" | gzip -d > "$t/base.img"
magic=$(od -An -tx2 -j $((0x438)) -N2 "$t/base.img" | tr -d ' ')
[ "$magic" = "ef53" ] || { echo "FAIL  base is not ext4 (magic $magic)"; exit 1; }
echo "ok    base  ext4, $(stat -c %s "$t/base.img") bytes"

# The erofs region: the fixture's metadata, as for a zip payload.
head -c $(( B * 4096 )) "$img" > "$t/rootfs.erofs"
sh "$(dirname "$0")/check.sh" "$t/rootfs.erofs" "$@"
