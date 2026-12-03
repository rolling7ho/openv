# Print de-obfuscated code for a function: follows Arxan jmp chains, push/lea/xchg/ret and
# lea rsp,[rsp+8]; jmp [rsp-8] trampolines; conditional branches are explored as separate blocks.
# usage: deob.py <dump> <rva hex | native NAME> [max_instructions] [--calls]  (--calls: also descend into direct calls)
import sys, os, json, capstone, re, collections

RIP = re.compile(r'\[rip ([+-]) (0x[0-9a-f]+)\]')
_MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
_DEC_CACHE = {}


def _rip_abs_from_str(addr, size, op_str, base=0x140000000):
    m = RIP.search(op_str)
    if not m: return None
    off = int(m.group(2), 16) * (1 if m.group(1) == '+' else -1)
    return addr - base + size + off


def _disasm_one(dump_buf, pc, base=0x140000000):
    cached = _DEC_CACHE.get(pc)
    if cached is not None or pc in _DEC_CACHE:
        return cached
    ins = next(_MD.disasm_lite(dump_buf[pc:pc + 16], base + pc, 1), None)
    if len(_DEC_CACHE) < 100000:
        _DEC_CACHE[pc] = ins
    return ins


def deob_trace(dump_buf, text_ranges, start, limit=300, calls=False, base=0x140000000):
    """De-obfuscate Arxan control flow from start, returning (lines, rows)."""
    def intext(a):
        return any(s <= a < e for s, e in text_ranges)

    seen, work, printed = set(), collections.deque([start]), 0
    lines, rows = [], []
    while work and printed < limit:
        pc = work.popleft()
        if pc in seen: continue
        lines.append(f'loc_{pc:x}:')
        pending = None
        while printed < limit and intext(pc):
            if pc in seen:
                lines.append(f'    -> loc_{pc:x}')
                break
            seen.add(pc)
            ins = _disasm_one(dump_buf, pc, base)
            if ins is None:
                lines.append('    ??')
                break
            addr, size, m, op = ins
            nxt = pc + size
            tramp = False
            if m == 'push' and not op.startswith('0x'): tramp = True
            elif m == 'lea' and 'rip' in op:
                nxt_ins = _disasm_one(dump_buf, nxt, base)
                if nxt_ins and nxt_ins[2] == 'xchg' and '[rsp]' in nxt_ins[3]:
                    pending = _rip_abs_from_str(addr, size, op, base); tramp = True
            elif m == 'xchg' and '[rsp]' in op: tramp = True
            elif m == 'lea' and op.startswith('rsp, [rsp + 8]') and pending is not None: tramp = True
            elif m == 'jmp' and op == 'qword ptr [rsp - 8]' and pending is not None:
                pc, pending = pending, None; continue
            elif m == 'ret' and pending is not None:
                pc, pending = pending, None; continue
            if m == 'jmp' and op.startswith('0x'):
                pc = int(op, 16) - base; continue
            if tramp and pending is not None or (tramp and m == 'push'):
                if m == 'push':
                    nx = _disasm_one(dump_buf, nxt, base)
                    if not (nx and nx[2] == 'lea' and 'rip' in nx[3]):
                        lines.append(f'    {pc:08x}  {m} {op}')
                        rows.append((pc, m, op, None))
                        printed += 1
                pc = nxt; continue
            a = _rip_abs_from_str(addr, size, op, base)
            extra = f'    ; [{a:#x}]' if a is not None else ''
            lines.append(f'    {pc:08x}  {m} {op}{extra}')
            rows.append((pc, m, op, a))
            printed += 1
            if m == 'ret' or m == 'int3': break
            if m == 'jmp':
                lines.append('    ; indirect jmp')
                break
            if m.startswith('j') and op.startswith('0x'): work.append(int(op, 16) - base)
            if m == 'call' and calls and op.startswith('0x'): work.append(int(op, 16) - base)
            pc = nxt
    return lines, rows


if __name__ == '__main__':
    os.environ['OPENV_DUMP'] = sys.argv[1]; sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    from image import dump, TEXT, BASE as base
    target = sys.argv[2]
    if target.startswith('native'):
        name = target.split()[1]
        c = json.load(open('research/crossmap-final-1158.16.json'))['natives']
        m = [v for v in c.values() if v['name'] == name][0]
        start = int(m['handler'], 16); print(f'; {name} handler {start:#x} ({m["conf"]})')
    else:
        start = int(target, 16)
    limit = int(sys.argv[3]) if len(sys.argv) > 3 and not sys.argv[3].startswith('--') else 300
    calls = '--calls' in sys.argv
    out_lines, _ = deob_trace(dump, TEXT, start, limit, calls, base)
    if out_lines:
        print('\n'.join(out_lines))
