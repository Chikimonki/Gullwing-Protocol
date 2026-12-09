#!/usr/bin/env python3
import struct, zlib, sys, os

src = '/bin/ls'
dst = '/mnt/d/moabi/src/testfiles/ls-chimera'

print(f'[1] opening {src}', flush=True)
real = os.path.realpath(src)
print(f'    realpath: {real}')
print(f'    size: {os.path.getsize(real)} bytes', flush=True)

with open(src, 'rb') as f:
    orig = bytearray(f.read())
print(f'[2] read {len(orig)} bytes', flush=True)

assert orig[:4] == b'\x7fELF', f'not an ELF: first 4 bytes = {orig[:4]!r}'
assert orig[4] == 2, f'not ELF64: EI_CLASS = {orig[4]}'
print('[3] ELF magic OK', flush=True)

e_shoff     = struct.unpack_from('<Q', orig, 0x28)[0]
e_shentsize = struct.unpack_from('<H', orig, 0x3A)[0]
e_shnum     = struct.unpack_from('<H', orig, 0x3C)[0]
shdr_start  = e_shoff
shdr_end    = e_shoff + e_shnum * e_shentsize
print(f'[4] shdr table: 0x{shdr_start:08x} .. 0x{shdr_end-1:08x}'
      f'  ({e_shnum} x {e_shentsize} = {e_shnum*e_shentsize} bytes)', flush=True)

filename = b'payload.txt'
payload  = b'hello chimera\n'
crc      = zlib.crc32(payload) & 0xffffffff

lfh_offset = shdr_start
lfh = struct.pack('<IHHHHHIIIHH',
    0x04034b50, 20, 0, 0, 0, 0, crc,
    len(payload), len(payload), len(filename), 0
) + filename + payload

cd_offset = lfh_offset + len(lfh)
cd = struct.pack('<IHHHHHHIIIHHHHHII',
    0x02014b50,
    20, 20, 0, 0, 0, 0,
    crc,
    len(payload), len(payload),
    len(filename), 0, 0,
    0, 0, 0,
    lfh_offset
) + filename

cd_size = len(cd)
cd_end  = cd_offset + cd_size
print(f'[5] LFH: 0x{lfh_offset:08x} .. 0x{lfh_offset+len(lfh)-1:08x}  ({len(lfh)} bytes)', flush=True)
print(f'[6] CD:  0x{cd_offset:08x} .. 0x{cd_end-1:08x}  ({cd_size} bytes)', flush=True)
print(f'[7] CD inside shdr range? {cd_offset >= shdr_start and cd_end <= shdr_end}', flush=True)

overlay = lfh + cd
out = bytearray(orig)
out[lfh_offset:lfh_offset+len(overlay)] = overlay

eocd = struct.pack('<IHHHHIIH',
    0x06054b50, 0, 0, 1, 1,
    cd_size, cd_offset, 0
)
out.extend(eocd)

with open(dst, 'wb') as f:
    f.write(out)

print(f'[8] EOCD: 0x{len(out)-22:08x} .. 0x{len(out)-1:08x}', flush=True)
print(f'[9] wrote {dst}  ({len(out)} bytes; orig was {len(orig)})', flush=True)
print(f'[10] output size sanity: {os.path.getsize(dst)}', flush=True)
