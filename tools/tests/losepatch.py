# Makes of PROGRAM, a statically linked program the hook gave the gosys code, the state an earlier
# build's undo() left when it did not find all the sites of its patch: the code gone and no
# trailer, the branches of the sites still there. The hook has to find the sites again
# (rust_repair_lost_sites()) and give the program its code again: started then, the program runs.
#
#   python3 tools/tests/losepatch.py PROGRAM
import struct
import sys

path = sys.argv[1]
data = bytearray(open(path, 'rb').read())
phoff = struct.unpack_from('<Q', data, 32)[0]
phentsize, phnum = struct.unpack_from('<HH', data, 54)
loads = []
for i in range(phnum):
    kind, flags, off, va, pa, filesz, memsz, align = struct.unpack_from('<IIQQQQQQ', data, phoff + i * phentsize)
    if kind == 1:
        loads.append((i, off, va, filesz))
patched = None
for i, off, va, filesz in loads:
    if filesz >= 64 and data[off + filesz - 64:off + filesz - 56] == b'CXGOEND1':
        patched = (i, off + filesz - 64)
        break
if patched is None:
    print('losepatch: the program has no patch of the gosys code (no trailer): nothing to lose')
    sys.exit(2)
seg, tr = patched
magic, version, total, text_filesz, rw_memsz, text_index, rw_index, text_flags, _r, site_off, _r2 = struct.unpack_from('<8sIIQQIIIIQQ', data, tr)
off, va, filesz = next((off, va, filesz) for i, off, va, filesz in loads if i == seg)
cave = off + filesz - total
data[cave:cave + total] = bytes(total)  # the code gone
struct.pack_into('<QQ', data, phoff + seg * phentsize + 32, text_filesz, text_filesz)  # the segment as it was
struct.pack_into('<I', data, phoff + seg * phentsize + 4, text_flags)
if rw_index < phnum:
    struct.pack_into('<Q', data, phoff + rw_index * phentsize + 40, rw_memsz)  # the data segment as it was
open(path, 'wb').write(data)
print(f'losepatch: the code ({total} bytes) is gone and there is no trailer; the branches of the sites are still there')
