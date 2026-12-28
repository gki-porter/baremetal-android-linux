# SPDX-License-Identifier: GPL-2.0
"""Bounded single-member gzip/newc validation shared by producer and reader."""
import hashlib
import zlib

MAX_UNCOMPRESSED_INITRD_BYTES = 32 * 1024 * 1024


def validate_newc(data):
    position, count = 0, 0
    hexadecimal = frozenset(b'0123456789abcdefABCDEF')
    while True:
        header = data[position:position + 110]
        if len(header) != 110 or header[:6] != b'070701':
            raise ValueError('missing or invalid newc header')
        if any(value not in hexadecimal for value in header[6:]):
            raise ValueError('invalid newc numeric field')
        size, namesize = int(header[54:62], 16), int(header[94:102], 16)
        name_end = position + 110 + namesize
        if namesize < 1 or name_end > len(data):
            raise ValueError('invalid or truncated newc filename')
        name = data[position + 110:name_end]
        if name[-1:] != b'\0' or b'\0' in name[:-1]:
            raise ValueError('invalid newc filename termination')
        start = (name_end + 3) & ~3
        end = start + size
        if end > len(data):
            raise ValueError('truncated newc body')
        position = (end + 3) & ~3
        if position > len(data):
            raise ValueError('truncated newc alignment')
        if name[:-1] == b'TRAILER!!!':
            if size or any(data[position:]):
                raise ValueError('invalid newc trailer or nonzero trailing data')
            return {'entries': count, 'archive_bytes': position,
                    'zero_padding_bytes': len(data) - position}
        count += 1


def decode_initrd_blob(blob, max_uncompressed_bytes=MAX_UNCOMPRESSED_INITRD_BYTES):
    if not isinstance(max_uncompressed_bytes, int) or max_uncompressed_bytes < 1:
        raise ValueError('uncompressed initrd limit must be positive')
    if blob[:6] == b'070701':
        decoded, compression = blob, 'none'
    elif blob[:2] == b'\x1f\x8b':
        decoder = zlib.decompressobj(16 + zlib.MAX_WBITS)
        try:
            decoded = decoder.decompress(blob, max_uncompressed_bytes + 1)
        except zlib.error as error:
            raise ValueError('invalid gzip stream or CRC: ' + str(error)) from error
        if len(decoded) > max_uncompressed_bytes:
            raise ValueError('uncompressed initrd exceeds limit')
        if not decoder.eof or decoder.unused_data or decoder.unconsumed_tail:
            raise ValueError('truncated, concatenated or trailing gzip data')
        compression = 'gzip'
    else:
        raise ValueError('unsupported initrd magic')
    if len(decoded) > max_uncompressed_bytes:
        raise ValueError('uncompressed initrd exceeds limit')
    result = validate_newc(decoded)
    result.update(compression=compression, stored_bytes=len(blob),
                  uncompressed_bytes=len(decoded),
                  uncompressed_sha256=hashlib.sha256(decoded).hexdigest(),
                  max_uncompressed_bytes=max_uncompressed_bytes)
    return decoded, result
