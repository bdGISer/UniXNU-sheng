#!/usr/bin/env python3
"""Reconstruct the existing signed VerifiedRoot tables; never sign or modify images.

For the original multiboot CI's root-storage step, materialize hashes.bin from
exactly the pinned, read-only raw IPSW windows. Each reconstructed table must
match the published RSA-signed manifest header and the pinned image identity.
"""
import argparse
import contextlib
import hashlib
import hmac
import json
import os
from pathlib import Path
import shutil
import struct
import sys
import tempfile
import uuid

BLOCK = 4096
HEADER = struct.Struct('<8s4I2Q16s32s32s32sQ')
SHA256_INFO = bytes.fromhex('3031300d060960864801650304020105000420')


def require(condition, message):
    if not condition:
        raise ValueError(message)


def read_signed_policy(directory, image_sha, volume_uuid):
    header = (directory / 'manifest.header.bin').read_bytes()
    anchor = (directory / 'trusted-key.bin').read_bytes()
    record = json.loads((directory / 'verification.json').read_text())
    require(len(header) == 544 and len(anchor) == 395, 'Invalid policy envelope length')
    require(anchor[:8] == b'VROOTKEY' and anchor[-3:] == b'\x01\x00\x01', 'Invalid RSA anchor')
    modulus = int.from_bytes(anchor[8:392], 'big')
    signature = int.from_bytes(header[160:], 'big')
    require(modulus.bit_length() == 3072 and modulus % 2 == 1 and signature < modulus, 'Invalid RSA modulus/signature')
    digest_info = SHA256_INFO + hashlib.sha256(header[:160]).digest()
    expected = b'\x00\x01' + b'\xff' * (384 - len(digest_info) - 3) + b'\x00' + digest_info
    require(hmac.compare_digest(pow(signature, 65537, modulus).to_bytes(384, 'big'), expected), 'Published policy signature mismatch')
    magic, version, header_bytes, block_bytes, flags, size, count, volume, image_digest, table_digest, anchor_digest, generation = HEADER.unpack(header[:160])
    require((magic, version, header_bytes, block_bytes, flags) == (b'VROOT01\x00', 1, 160, BLOCK, 0), 'Unexpected root policy format')
    require(size > 0 and count == (size + BLOCK - 1) // BLOCK and generation > 0, 'Invalid signed image geometry')
    require(image_digest.hex() == image_sha and volume == uuid.UUID(volume_uuid).bytes, 'Signed image identity differs from board pins')
    require(anchor_digest == hashlib.sha256(anchor).digest(), 'Signed owner-anchor digest mismatch')
    require(record['image_bytes'] == size and record['blocks_verified'] == count and record['image_sha256'] == image_sha and record['volume_uuid'] == str(uuid.UUID(volume_uuid)).upper() and record['trusted_key_sha256'] == anchor_digest.hex() and record.get('real_c_signature_and_block_verification') is True and record.get('original_image_modified') is False, 'Published verification record differs from signed policy')
    return size, count, image_digest, table_digest, header, anchor


def reconstruct(chunks, stream, size, count, expected_image, expected_table):
    image_hash, table_hash = hashlib.sha256(), hashlib.sha256()
    seen, blocks, carry = 0, 0, b''
    for chunk in chunks:
        seen += len(chunk)
        require(seen <= size, 'Image exceeds signed length')
        image_hash.update(chunk)
        data = carry + chunk
        full = len(data) // BLOCK * BLOCK
        view = memoryview(data)
        output = bytearray()
        for offset in range(0, full, BLOCK):
            output.extend(hashlib.sha256(view[offset:offset+BLOCK]).digest())
        carry = bytes(view[full:])
        blocks += full // BLOCK
        table_hash.update(output)
        stream.write(output)
    if carry:
        digest = hashlib.sha256(carry).digest()
        table_hash.update(digest)
        stream.write(digest)
        blocks += 1
    require(seen == size and blocks == count, 'Raw disk length or block count differs from signed manifest')
    require(hmac.compare_digest(image_hash.digest(), expected_image), 'Raw image SHA-256 differs from signed manifest')
    require(hmac.compare_digest(table_hash.digest(), expected_table), 'Rebuilt hash table differs from signed manifest')


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--core', required=True, type=Path)
    p.add_argument('--device', required=True, type=Path)
    p.add_argument('--work', required=True, type=Path)
    p.add_argument('--event', required=True, type=Path)
    args = p.parse_args()
    inputs = json.loads(args.event.read_text()).get('inputs', {})
    if str(inputs.get('build_root_storage', '')).lower() != 'true':
        print('multiboot root tables: root-storage was not requested')
        return
    require(inputs.get('os') == 'macos' and inputs.get('page_size') == '16k', 'Unsupported multiboot root profile, refusing to guess a path')
    require(inputs.get('macos_part_label') == 'unixnu' and str(inputs.get('data_size_gib')) == '142', 'Unexpected root-storage target/configuration')
    sys.path.insert(0, str(args.core.resolve() / 'scripts'))
    from unixnu.cli import parser
    from unixnu.config import Context
    from unixnu.ipsw import Ipsw
    from unixnu.userdata import disk_blocks, image_size
    ctx = Context(parser().parse_args(['build', 'userdata', '-D', str(args.device.resolve()), '--os', 'macos-27']))
    require(ctx.work.resolve() == args.work.resolve(), 'Root-storage work directory differs from package output')
    windows = ctx.board['userdata']['windows']
    require([w['name'] for w in windows] == ['OS', 'SystemOS', 'App'], 'Unexpected verified root windows')
    policy_base = ctx.device / 'scripts/policies' / ctx.board['board']['os_profile']
    specs = []
    anchors = set()
    for window in windows:
        name = window['name']
        prefix = name.lower()
        directory = policy_base / name
        spec = read_signed_policy(directory, ctx.board['root'][prefix + '_image_sha256'], ctx.board['root'][prefix + '_volume_uuid'])
        specs.append((window, directory, spec))
        anchors.add(spec[-1])
    require(len(anchors) == 1, 'Root windows have different owner anchors')
    mib = 1 << 20
    align = lambda n: (n + mib - 1) // mib * mib
    root_bytes = mib + sum(align(s[0]) + align(s[1] * 32) for _, _, s in specs)
    require(root_bytes + (142 + 1) * (1 << 30) <= 160 * (1 << 30), 'Root image, Data and log reserve may exceed requested 160 GiB layout')
    print(f'multiboot root layout: {root_bytes} bytes; all three signed headers verified')
    build = ctx.tree / 'build'
    build.mkdir(parents=True, exist_ok=True)
    source = Ipsw(ctx)
    with tempfile.TemporaryDirectory(prefix='multiboot-root-tables-', dir=build) as tmp:
        stage = Path(tmp)
        for window, directory, spec in specs:
            name = window['name']
            size, count, image_digest, table_digest, header, anchor = spec
            dmg = source.disk_image(window['component'])
            require(image_size(dmg) == size, f'{name}: raw disk size differs from signed manifest')
            dest = stage / name
            dest.mkdir()
            with (dest / 'hashes.bin').open('wb') as table, contextlib.closing(disk_blocks(dmg, size)) as chunks:
                reconstruct(chunks, table, size, count, image_digest, table_digest)
            require((dest / 'hashes.bin').stat().st_size == count * 32, f'{name}: wrong table length')
            for filename in ('manifest.header.bin', 'trusted-key.bin', 'verification.json'):
                shutil.copyfile(directory / filename, dest / filename)
            with (dest / 'manifest.bin').open('wb') as manifest, (dest / 'hashes.bin').open('rb') as table:
                manifest.write(header)
                shutil.copyfileobj(table, manifest)
            print(f'multiboot root table {name}: {count} blocks, signed image and table SHA-256 match', flush=True)
        require(shutil.disk_usage(ctx.work).free >= root_bytes, 'Insufficient free disk space for the uncompressed root image')
        for window, _, spec in specs:
            name = window['name']
            destination = build / ('verified-root-' + name)
            if destination.exists():
                require((destination / 'hashes.bin').is_file(), f'{destination}: existing table missing; refusing to overwrite')
                with (destination / 'hashes.bin').open('rb') as existing:
                    require(hashlib.file_digest(existing, 'sha256').digest() == spec[3], f'{destination}: existing table differs; refusing to overwrite')
            else:
                os.replace(stage / name, destination)
    print('multiboot root tables: all three verified and ready for original root-storage workflow', flush=True)


if __name__ == '__main__':
    main()
