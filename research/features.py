# Extract (argc, return kind) for every native handler in the live-table TSV; both tracer modes combined.
import sys, json, os, multiprocessing
sys.argv = sys.argv[:1] + sys.argv[1:]; sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import trace as t


def _trace_handler(a):
    t.DESCEND = False; a1, r1 = t.trace(a)
    t.DESCEND = True;  a2, r2 = t.trace(a)
    args = a1 | a2
    return hex(a), {'argc': max(args) + 1 if args else 0, 'ret': r1 if r1 is not None else r2}


if __name__ == '__main__':
    rows = [(int(h, 16), int(x, 16)) for h, x in (l.split('\t') for l in open(sys.argv[1]).read().split('\n') if l)]
    addrs = sorted({x for _, x in rows})
    workers = min(os.cpu_count() or 1, 8)
    out = {}
    if workers > 1 and len(addrs) >= 64 and 'fork' in multiprocessing.get_all_start_methods():
        ctx = multiprocessing.get_context('fork')
        with ctx.Pool(workers) as pool:
            for i, (k, v) in enumerate(pool.imap(_trace_handler, addrs, chunksize=64)):
                out[k] = v
                if i % 500 == 0: print(i, flush=True)
    else:
        for i, a in enumerate(addrs):
            k, v = _trace_handler(a)
            out[k] = v
            if i % 500 == 0: print(i, flush=True)
    json.dump(out, open(sys.argv[2], 'w'))
    print('done', len(out))
