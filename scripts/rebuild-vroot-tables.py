#!/usr/bin/env python3
"""Regenerate the three vroot block hash tables (hashes.bin) for the header-only root policies.

The committed policies under ``scripts/policies/<profile>/<window>/`` carry only the 544-byte
signed header, the owner anchor and the verification record; the 130 MiB block tables stay local
inputs of the userdata image. The signature covers the header only: the table is authenticated by
the ``table_hash`` (sha256 of the concatenated 32-byte block digests) stored in that signed header.

This script recomputes the tables from the decrypted IPSW window images on a macOS runner, and
checks every recomputed value against the committed header before writing anything:

  * image_bytes / block count match the header;
  * whole-image sha256 matches the header image_sha256 (and board.toml [root] digest);
  * table sha256 matches the header table_hash.

It does NOT need the owner private key: the header, anchor and signature are reused unchanged.

Usage (CI; the prepared tree already has the policy headers copied in):

    python3 scripts/rebuild-vroot-tables.py \
        --device . --unixnu-root ../UniXNU --out-root ../UniXNU/out \
        --tree <prepared-tree>/tree

The table is written to the ``{tree}`` object path the userdata step reads, and copied beside the
device-repository policy headers as a fallback.
"""
import argparse
import contextlib
import hashlib
import json
import struct
import sys
import tomllib
from pathlib import Path

BLOCK = 4096
HEADER_STRUCT = '<8s4I2Q16s32s32s32sQ'
HEADER_BYTES = 544


def parse_header(blob: bytes):
    (magic, version, header_bytes, block_bytes, flags, image_bytes, count, uuid,
     image_sha, table_sha, anchor_sha, generation) = struct.unpack(HEADER_STRUCT, blob[:160])
    return {
        'magic': magic.hex(), 'version': version, 'header_bytes': header_bytes,
        'block_bytes': block_bytes, 'flags': flags, 'image_bytes': image_bytes,
        'count': count, 'uuid': uuid.hex(), 'image_sha256': image_sha.hex(),
        'table_sha256': table_sha.hex(), 'anchor_sha256': anchor_sha.hex(),
        'generation': generation,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--device', type=Path, required=True, help='device repository directory')
    parser.add_argument('--unixnu-root', type=Path, required=True, help='UniXNU core checkout')
    parser.add_argument('--out-root', type=Path, required=True, help='UniXNU out root (IPSW cache)')
    parser.add_argument('--tree', type=Path, required=True, help='prepared build tree (object {tree})')
    parser.add_argument('--dry-run', action='store_true', help='verify only, write no table')
    args = parser.parse_args()

    device = args.device.resolve()
    board = tomllib.loads((device / 'board.toml').read_text())

    sys.path.insert(0, str((args.unixnu_root.resolve() / 'scripts')))
    from unixnu.ipsw import Ipsw          # noqa: E402
    from unixnu import userdata          # noqa: E402

    class Stub:
        def __init__(self):
            self.board = board
            self.out_root = args.out_root.resolve()

        def option_text(self, flag, env=None):
            return None

    ipsw = Ipsw(Stub())
    windows = board['userdata']['windows']
    objects = {entry['name']: entry['path'] for entry in board['userdata']['objects']}
    root = board.get('root', {})
    root_ref = {
        'OS': root.get('os_image_sha256'),
        'SystemOS': root.get('systemos_image_sha256'),
        'App': root.get('app_image_sha256'),
    }

    reports = []
    for window in windows:
        name, component = window['name'], window['component']
        plain = ipsw.disk_image(component)
        size = userdata.image_size(plain)

        whole = hashlib.sha256()
        table = hashlib.sha256()
        digests = []
        buf = b''
        with contextlib.closing(userdata.disk_blocks(plain, size)) as blocks:
            for chunk in blocks:
                buf += chunk
                while len(buf) >= BLOCK:
                    block = buf[:BLOCK]
                    buf = buf[BLOCK:]
                    digest = hashlib.sha256(block).digest()
                    digests.append(digest)
                    whole.update(block)
                    table.update(digest)
        if buf:
            digest = hashlib.sha256(buf).digest()
            digests.append(digest)
            whole.update(buf)
            table.update(digest)

        count = len(digests)
        image_sha = whole.hexdigest()
        table_sha = table.hexdigest()

        # Locate the committed policy header for this window in the device repository.
        policy_dirs = list((device / 'scripts' / 'policies').glob(f'*/{name}'))
        if len(policy_dirs) != 1:
            raise SystemExit(f'{name}: expected one policy dir under scripts/policies, found {len(policy_dirs)}')
        policy_dir = policy_dirs[0]
        header = parse_header((policy_dir / 'manifest.header.bin').read_bytes())

        problems = []
        if header['image_bytes'] != size:
            problems.append(f"image_bytes header={header['image_bytes']} disk={size}")
        if header['count'] != count:
            problems.append(f"block count header={header['count']} recomputed={count}")
        if header['image_sha256'] != image_sha:
            problems.append(f"image sha256 header={header['image_sha256']} recomputed={image_sha}")
        if header['table_sha256'] != table_sha:
            problems.append(f"table sha256 header={header['table_sha256']} recomputed={table_sha}")
        ref = root_ref.get(name)
        if ref and ref != image_sha:
            problems.append(f"board.toml [root] digest={ref} image={image_sha}")
        if problems:
            raise SystemExit(f'{name}: policy table mismatch: ' + '; '.join(problems))

        # Resolve the {tree} object path the userdata step reads.
        object_name = f'{name}.vroot'
        if object_name not in objects:
            raise SystemExit(f'{name}: no [userdata] object {object_name}')
        target = Path(objects[object_name].replace('{tree}', str(args.tree.resolve())))
        source = policy_dir / 'hashes.bin'

        report = {
            'window': name, 'component': component, 'plain_image': plain.name,
            'image_bytes': size, 'block_count': count, 'block_bytes': BLOCK,
            'image_sha256': image_sha, 'table_sha256': table_sha,
            'table_bytes': 32 * count, 'header': header,
        }
        if args.dry_run:
            print(f'{name}: OK {count} blocks, table {table_sha} (dry run, not written)')
            reports.append(report)
            continue

        target.parent.mkdir(parents=True, exist_ok=True)
        with target.open('wb') as out:
            for digest in digests:
                out.write(digest)
        # Fallback copy beside the device-repository headers (also gitignored as *.bin).
        if source.resolve() != target.resolve():
            source.write_bytes(target.read_bytes())
        (target.with_suffix('.json')).write_text(json.dumps(report, indent=2, default=lambda o: o.hex() if isinstance(o, bytes) else str(o)) + '\n')
        print(f'{name}: wrote {target} ({32 * count} B, {count} blocks, table {table_sha})')
        reports.append(report)

    print(json.dumps({'tables': reports}, indent=2))


if __name__ == '__main__':
    main()
