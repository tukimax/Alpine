# Fills the data array of tools/tests/t_static_data.c in PROGRAM with words that read as "b" or
# "bl" to the gap after a segment of the program, and their sum into the word the program compares
# with at its start. Run it on the program after the link, before its first start.
#
#   python3 tools/tests/branchdata.py PROGRAM
import struct
import sys

MAGIC = 0x74444E33
WORDS = 2048

path = sys.argv[1]
data = bytearray(open(path, 'rb').read())
magic = struct.pack('<I', MAGIC)
at = data.find(magic)
if at < 0 or at % 4 or data.find(magic, at + 1) >= 0:
    sys.exit('branchdata: the data array is not there once, on a word boundary')
phoff = struct.unpack_from('<Q', data, 32)[0]
phentsize, phnum = struct.unpack_from('<HH', data, 54)
loads = []
for i in range(phnum):
    kind, flags, off, va, pa, filesz, memsz, align = struct.unpack_from('<IIQQQQQQ', data, phoff + i * phentsize)
    if kind == 1:
        loads.append((off, va, filesz, memsz))
vaddr = next(va + (at - off) for off, va, filesz, memsz in loads if off <= at < off + filesz)
# the padding after the end of a segment, as far as 64 KB, before the next segment: where the
# gosys code of a patch lies (go_find_cave())
gaps = []
for off, va, filesz, memsz in loads:
    if filesz == 0 or memsz != filesz:
        continue
    lo = (va + filesz + 63) & ~63
    hi = min([lo + 65536] + [v for _, v, _, _ in loads if v > va])
    if hi > lo:
        gaps.append((lo, hi))
if not gaps:
    sys.exit('branchdata: the program has no gap after a segment to point at')
total = 0
for i in range(2, WORDS):
    lo, hi = gaps[(i - 2) % len(gaps)]
    here = vaddr + 4 * i
    target = lo + (4 * i) % (hi - lo)
    word = (0x94000000 if i & 1 else 0x14000000) | (((target - here) >> 2) & 0x3FFFFFF)  # bl / b
    struct.pack_into('<I', data, at + 4 * i, word)
    total = (total + word) & 0xFFFFFFFF
struct.pack_into('<I', data, at + 4, total)
open(path, 'wb').write(data)
print(f'branchdata: {WORDS - 2} words of the data read as branches into {len(gaps)} gap(s) after a segment')
