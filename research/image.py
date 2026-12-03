# Load a game image dump (tools/dump/openv-dump.exe output) and find its executable sections from the PE
# headers, so no script hardcodes section ranges for one game build.
# The dump path comes from $OPENV_DUMP, defaulting to the 1158.16 research dump.
import mmap, os, struct

BASE = 0x140000000
PATH = os.environ.get('OPENV_DUMP', 'research/dumps/1158.16-a.bin')
_DUMP_FILE = None


def _open_dump(path):
    global _DUMP_FILE
    if not os.path.exists(path) or os.path.getsize(path) == 0:
        return b''
    _DUMP_FILE = open(path, 'rb')
    return mmap.mmap(_DUMP_FILE.fileno(), 0, access=mmap.ACCESS_READ)


def text_sections(dump):
    if len(dump) < 0x40: return []
    pe = struct.unpack_from('<I', dump, 0x3c)[0]
    if pe + 24 > len(dump): return []
    count, opt = struct.unpack_from('<H', dump, pe + 6)[0], struct.unpack_from('<H', dump, pe + 20)[0]
    out = []
    for i in range(count):
        s = pe + 24 + opt + 40 * i
        if s + 40 > len(dump): break
        vsize, va = struct.unpack_from('<II', dump, s + 8)
        if struct.unpack_from('<I', dump, s + 36)[0] & 0x20000000:   # IMAGE_SCN_MEM_EXECUTE
            end = min(va + vsize, len(dump))
            if va < end:
                out.append((va, end))
    return out


def data_sections(dump):
    if len(dump) < 0x40: return []
    pe = struct.unpack_from('<I', dump, 0x3c)[0]
    if pe + 24 > len(dump): return []
    count, opt = struct.unpack_from('<H', dump, pe + 6)[0], struct.unpack_from('<H', dump, pe + 20)[0]
    out = []
    for i in range(count):
        s = pe + 24 + opt + 40 * i
        if s + 40 > len(dump): break
        vsize, va = struct.unpack_from('<II', dump, s + 8)
        if struct.unpack_from('<I', dump, s + 36)[0] & 0x80000000:   # IMAGE_SCN_MEM_WRITE
            end = min(va + vsize, len(dump))
            if va < end:
                out.append((va, end))
    return out


def file_version(dump):
    """FileVersion from the VS_FIXEDFILEINFO in the image's resources, as (major, minor, build, minor2)."""
    i = dump.find(struct.pack('<I', 0xFEEF04BD))
    if i < 0 or i + 16 > len(dump): return None
    ms, ls = struct.unpack_from('<II', dump, i + 8)
    return ms >> 16, ms & 0xffff, ls >> 16, ls & 0xffff


dump = _open_dump(PATH)
TEXT = text_sections(dump) if dump else []
