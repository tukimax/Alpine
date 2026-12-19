# What the hook did to a program's file: how many "brk #0x3e8" it holds (the traps of this port's
# first design for programs that make system calls of their own: a program that design had changed
# gets its "svc #0" back at its first start under this tree's hook; other code may use the
# instruction too, so compare the counts before and after a start), how many "svc #0", and the
# hook's extended attributes of it.
#
#   python3 tools/tests/traps.py PROGRAM
import mmap, os, sys

p = sys.argv[1] if len(sys.argv) > 1 else '/proc/self/exe'
with open(p, 'rb') as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as m:
    def count(pat):
        n = pos = 0
        while True:
            i = m.find(pat, pos)
            if i < 0:
                return n
            if i % 4 == 0:
                n += 1
            pos = i + 1
    traps, svc = count(b'\x00\x7d\x20\xd4'), count(b'\x01\x00\x00\xd4')
attrs = {k: os.getxattr(p, k)[:40] for k in os.listxattr(p) if k.startswith('user.cortex.')}
st = os.stat(p)
print(f'{p}: {st.st_size} bytes, mtime {int(st.st_mtime)}')
print(f'  brk #0x3e8: {traps}; svc #0: {svc}')
for k, v in sorted(attrs.items()):
    print(f'  {k}: {v!r}')
