# Puts ELF-metadata-like bytes at the start of the zero padding after each segment of a Go program
# (the hook's second pass: a segment that is not writable), where a program linked with its section
# headers and .comment has them: the hook has to put its code into the zeros after them
# (go_find_cave(), upstream #118), leaving the metadata as it is. Writes the offset and size it
# used to PROGRAM.gapmeta.
#
#   python3 tools/tests/gapmeta.py PROGRAM [BYTES]
import struct
import sys

path = sys.argv[1]
n = int(sys.argv[2]) if len(sys.argv) > 2 else 1500
data = bytearray(open(path, 'rb').read())
phoff = struct.unpack_from('<Q', data, 32)[0]
phentsize, phnum = struct.unpack_from('<HH', data, 54)
loads = []
for i in range(phnum):
    kind, flags, off, va, pa, filesz, memsz, align = struct.unpack_from('<IIQQQQQQ', data, phoff + i * phentsize)
    if kind == 1:
        loads.append((off, va, filesz, memsz, flags))
loads.sort(key=lambda l: l[1])
done = 0
for k in range(len(loads) - 1):
    off, va, filesz, memsz, flags = loads[k]
    noff, nva = loads[k + 1][0], loads[k + 1][1]
    if memsz != filesz or filesz == 0 or (flags & 2):  # not writable segments (the hook's pass)
        continue
    pad_from = off + filesz
    room = min(noff, len(data)) - pad_from
    if room < n:
        continue
    if any(data[pad_from:pad_from + n]):  # the padding must be zeros before
        continue
    for i in range(n):
        data[pad_from + i] = 0x41 + (i * 7) % 26  # printable, not zero
    if done == 0:
        open(path + '.gapmeta', 'w').write('%d %d\n' % (pad_from, n))
    done += 1
if done == 0:
    sys.exit('gapmeta: no zero padding after a segment holds %d bytes of metadata' % n)
print('gapmeta: %d bytes at the start of the padding after %d segment(s)' % (n, done))
open(path, 'wb').write(data)
