# Crossmap solver: map universal native hashes (nativedb) to this build's handlers.
#
# Signals:
#   1. anchors   - table hashes that equal a universal hash (fixed points)
#   2. order     - handlers are laid out in source order, which matches nativedb order within a namespace
#   3. features  - per-handler argc / return kind from research/trace.py, vs nativedb signatures
# Method: game natives sorted by handler address; db natives arranged in the game's namespace order;
# anchor-constrained Needleman-Wunsch per segment. Namespaces with no anchors are placed greedily into
# the slot that maximizes the alignment score.
#
# usage: solve.py <natives.tsv> <features.json> <out.json> [--holdout FRACTION] [--order regorder.json]
import json, sys, random, bisect, collections

tsv, featf, outf = sys.argv[1:4]
HOLD = float(sys.argv[sys.argv.index('--holdout') + 1]) if '--holdout' in sys.argv else 0.0

db = json.load(open('research/nativedb/natives.json'))


def db_ret(t):
    return None if t == 'void' else 'float' if t == 'float' else 'vec3' if t == 'Vector3' else 'int'


D = {}  # universal hash -> info
NS = {}  # namespace -> [universal hashes in db order]
for ns, d in db.items():
    NS[ns] = []
    for h, v in d.items():
        u = int(h, 16)
        D[u] = {'ns': ns, 'name': v['name'], 'argc': len(v['params']), 'ret': db_ret(v['return_type'])}
        NS[ns].append(u)

feat = {int(k, 16): v for k, v in json.load(open(featf)).items()}
game = sorted(((int(h, 16), int(x, 16)) for h, x in (l.split('\t') for l in open(tsv).read().split('\n') if l)),
              key=lambda t: (t[1], t[0]))
handler = dict(game)
if '--order' in sys.argv:
    # registration order (research/regorder.py)
    reg = [int(h, 16) for h, _ in json.load(open(sys.argv[sys.argv.index('--order') + 1])) if int(h, 16) in handler]
    inreg = set(reg)
    G = reg  # natives registered outside the spine (BUILTIN etc.) are left to the address-order pass
else:
    G = [h for h, _ in game]             # game sequence of current hashes, in handler-address order

anchors_all = [h for h in G if h in D]
random.seed(1)
hidden = set(random.sample(anchors_all, int(len(anchors_all) * HOLD))) if HOLD else set()
anchors = {h for h in anchors_all if h not in hidden}

# --- namespace order observed in the game, from anchors (longest increasing run per namespace) ---
pos_of = {h: i for i, h in enumerate(G)}
ns_pos = collections.defaultdict(list)
for h in anchors: ns_pos[D[h]['ns']].append(pos_of[h])
anchored_ns = sorted(ns_pos, key=lambda ns: sorted(ns_pos[ns])[len(ns_pos[ns]) // 2])
free_ns = [ns for ns in NS if ns not in ns_pos]


def score(u, g):
    """match score of universal native u against game native g (current hash)"""
    f = feat.get(handler[g]); d = D[u]
    if f is None: return 0.0
    s = 0.0
    if f['argc'] == d['argc']: s += 3
    elif f['argc'] < d['argc']: s += 0.5          # handler may ignore trailing params
    else: s -= 3
    if f['ret'] == d['ret']: s += 2
    elif d['ret'] is not None and f['ret'] is None: s -= 1
    else: s -= 2
    return s


GAP = -2.0
EXACT = {}  # universal hash -> aligned inside a segment with equal counts on both sides, all paired

# Precompute DB signature ids so segment score vectors can be cached across DP passes.
SIG_ID = {}
U_SIG = {}
for u, d in D.items():
    key = (d['argc'], d['ret'])
    sid = SIG_ID.get(key)
    if sid is None:
        sid = len(SIG_ID)
        SIG_ID[key] = sid
    U_SIG[u] = sid


def _build_score_row(u_sample, gs):
    u_score = score
    return [u_score(u_sample, g) for g in gs]


def nw(us, gs):
    """global alignment of db natives us vs game natives gs. returns (score, pairs)"""
    n, m = len(us), len(gs)
    if n == 0 or m == 0: return GAP * (n + m), []
    prev = [GAP * j for j in range(m + 1)]
    back = [[0] * (m + 1) for _ in range(n + 1)]
    for j in range(1, m + 1): back[0][j] = 2
    sig_rows = {}
    gap = GAP
    for i in range(1, n + 1):
        ui = us[i - 1]
        sid = U_SIG[ui]
        rs = sig_rows.get(sid)
        if rs is None:
            rs = _build_score_row(ui, gs)
            sig_rows[sid] = rs
        cur = [gap * i] + [0.0] * m
        bi = back[i]
        bi[0] = 1
        cprev = gap * i
        for j in range(m):
            a = prev[j] + rs[j]
            b = prev[j + 1] + gap
            c = cprev + gap
            if a >= b and a >= c:
                cprev = a; bi[j + 1] = 0
            elif b >= c:
                cprev = b; bi[j + 1] = 1
            else:
                cprev = c; bi[j + 1] = 2
            cur[j + 1] = cprev
        prev = cur
    pairs, i, j = [], n, m
    while i > 0 or j > 0:
        k = back[i][j]
        if k == 0: pairs.append((us[i - 1], gs[j - 1])); i -= 1; j -= 1
        elif k == 1: i -= 1
        else: j -= 1
    return prev[m], pairs[::-1]


def db_sequence(order):
    return [u for ns in order for u in NS[ns]]


def _anchor_lis_chain(order):
    seq = db_sequence(order)
    didx = {u: i for i, u in enumerate(seq)}
    cand = sorted((pos_of[h], didx[h], h) for h in anchors if h in didx)
    tails, tidx, prev = [], [], {}
    for k, (_, d, _) in enumerate(cand):
        j = bisect.bisect_left(tails, d)
        if j == len(tails): tails.append(d); tidx.append(k)
        else: tails[j] = d; tidx[j] = k
        prev[k] = tidx[j - 1] if j else None
    chain = []
    k = tidx[-1] if tidx else None
    while k is not None: chain.append(cand[k]); k = prev[k]
    chain.reverse()
    return chain


def solve(order):
    """anchor-constrained alignment over the full sequence for a namespace order. returns (score, mapping)"""
    EXACT.clear()
    seq = db_sequence(order)
    chain = _anchor_lis_chain(order)
    total, mapping = 0.0, {}
    didx = {u: i for i, u in enumerate(seq)}
    bounds = [(-1, -1)] + [(pos_of[h], didx[h]) for _, _, h in chain] + [(len(G), len(seq))]
    for (g0, d0), (g1, d1) in zip(bounds, bounds[1:]):
        us = [u for u in seq[d0 + 1:d1] if u not in anchors]
        gs = [g for g in G[g0 + 1:g1] if g not in anchors]
        s, pairs = nw(us, gs)
        total += s
        exact = len(us) == len(gs) and len(pairs) == len(us)
        for u, g in pairs: mapping[u] = g; EXACT[u] = exact
    for h in anchors: mapping[h] = h
    return total, mapping


# --- place free namespaces greedily using invariant anchor LIS + per-segment prefix/suffix DP ---
order = list(anchored_ns)
chain = _anchor_lis_chain(order)
chain_set = {h for _, _, h in chain}

g_bounds = [-1] + [g for g, _, _ in chain] + [len(G)]
seg_gs = [[g for g in G[g0 + 1:g1] if g not in anchors] for g0, g1 in zip(g_bounds, g_bounds[1:])]
seg_row_cache = [{} for _ in seg_gs]


def _seg_row(seg_idx, u):
    cache = seg_row_cache[seg_idx]
    sid = U_SIG[u]
    rs = cache.get(sid)
    if rs is None:
        rs = _build_score_row(u, seg_gs[seg_idx])
        cache[sid] = rs
    return rs


def _nw_forward_rows(us, seg_idx):
    gs = seg_gs[seg_idx]
    m = len(gs)
    gap = GAP
    prev = [gap * j for j in range(m + 1)]
    rows = [prev]
    for i, ui in enumerate(us, 1):
        rs = _seg_row(seg_idx, ui)
        cprev = gap * i
        cur = [cprev] + [0.0] * m
        for j in range(m):
            a = prev[j] + rs[j]
            b = prev[j + 1] + gap
            c = cprev + gap
            cprev = a if (a >= b and a >= c) else (b if b >= c else c)
            cur[j + 1] = cprev
        rows.append(cur)
        prev = cur
    return rows


def _nw_backward_rows(us, seg_idx):
    gs = seg_gs[seg_idx]
    n, m = len(us), len(gs)
    gap = GAP
    nxt = [gap * (m - j) for j in range(m + 1)]
    rows = [None] * (n + 1)
    rows[n] = nxt
    for i in range(n - 1, -1, -1):
        rs = _seg_row(seg_idx, us[i])
        cur = [0.0] * (m + 1)
        cnext = nxt[m] + gap
        cur[m] = cnext
        for j in range(m - 1, -1, -1):
            a = nxt[j + 1] + rs[j]
            b = nxt[j] + gap
            c = cnext + gap
            cnext = a if (a >= b and a >= c) else (b if b >= c else c)
            cur[j] = cnext
        rows[i] = cur
        nxt = cur
    return rows


def _nw_splice_score(seg_idx, off, ns_us):
    gs = seg_gs[seg_idx]
    m = len(gs)
    if m == 0:
        return GAP * (len(seg_us[seg_idx]) + len(ns_us))
    fwd, bwd = _ensure_seg_dp(seg_idx)
    prev = fwd[off]
    gap = GAP
    for ui in ns_us:
        rs = _seg_row(seg_idx, ui)
        cprev = prev[0] + gap
        cur = [cprev] + [0.0] * m
        for j in range(m):
            a = prev[j] + rs[j]
            b = prev[j + 1] + gap
            c = cprev + gap
            cprev = a if (a >= b and a >= c) else (b if b >= c else c)
            cur[j + 1] = cprev
        prev = cur
    suff = bwd[off]
    return max(p + r for p, r in zip(prev, suff))


# Precompute initial segment u-lists and per-namespace anchor/tail metadata
seg_us = [[] for _ in seg_gs]
ns_chain_cnt = {}
ns_non_anchors = {}
ns_tail = {}

cur_seg = 0
for w in order:
    c_cnt = 0
    last_tail = []
    all_na = []
    for u in NS[w]:
        if u in chain_set:
            c_cnt += 1
            cur_seg += 1
            last_tail = []
        elif u not in anchors:
            seg_us[cur_seg].append(u)
            last_tail.append(u)
            all_na.append(u)
    ns_chain_cnt[w] = c_cnt
    ns_non_anchors[w] = all_na
    ns_tail[w] = last_tail

for w in free_ns:
    ns_chain_cnt[w] = 0
    ns_non_anchors[w] = [u for u in NS[w] if u not in anchors]
    ns_tail[w] = []

seg_scores = [GAP * len(seg_us[s]) if len(seg_gs[s]) == 0 else None for s in range(len(seg_gs))]
seg_dp = [None] * len(seg_gs)


def _ensure_seg_dp(seg_idx):
    dp = seg_dp[seg_idx]
    if dp is None:
        us = seg_us[seg_idx]
        fwd = _nw_forward_rows(us, seg_idx)
        bwd = _nw_backward_rows(us, seg_idx)
        dp = (fwd, bwd)
        seg_dp[seg_idx] = dp
        seg_scores[seg_idx] = fwd[-1][-1]
    return dp


for s in range(len(seg_gs)):
    if seg_scores[s] is None:
        if len(seg_us[s]) == 0:
            seg_scores[s] = GAP * len(seg_gs[s])
        else:
            _ensure_seg_dp(s)

total_score = sum(seg_scores)

for ns in sorted(free_ns, key=lambda n: -len(NS[n])):
    ns_us = ns_non_anchors[ns]
    best = None
    cur_seg = 0
    ins_off = 0
    for slot in range(len(order) + 1):
        new_seg_s = _nw_splice_score(cur_seg, ins_off, ns_us)
        s = total_score - seg_scores[cur_seg] + new_seg_s
        if best is None or s > best[0]:
            best = (s, slot, cur_seg, ins_off, new_seg_s)
        if slot < len(order):
            w = order[slot]
            cnt = ns_chain_cnt[w]
            if cnt == 0:
                ins_off += len(ns_non_anchors[w])
            else:
                cur_seg += cnt
                ins_off = len(ns_tail[w])
    _, best_slot, best_seg, best_off, best_seg_score = best
    order.insert(best_slot, ns)
    seg_us[best_seg][best_off:best_off] = ns_us
    total_score = total_score - seg_scores[best_seg] + best_seg_score
    seg_scores[best_seg] = best_seg_score
    seg_dp[best_seg] = None
    print(f'placed {ns:<14} at slot {best_slot:>2} score {total_score:.0f}', flush=True)

final_score, mapping = solve(order)
print('namespace order:', ' '.join(order))

# --- confidence: features must agree for a mapped pair ---
res, conf = {}, collections.Counter()
for u, g in mapping.items():
    if u in anchors: c = 'anchor'
    else:
        s = score(u, g)
        c = 'high' if s >= 5 else 'medium' if s >= 2.5 else 'low'
        if c == 'high' and EXACT.get(u): c = 'solid'
    conf[c] += 1
    res[f'0x{u:016X}'] = {'name': D[u]['name'], 'ns': D[u]['ns'], 'hash': f'0x{g:016X}', 'handler': hex(handler[g]), 'conf': c}
print('mapped', len(mapping), 'of', len(D), dict(conf))

if hidden:
    ok = sum(1 for h in hidden if mapping.get(h) == h)
    same_handler = sum(1 for h in hidden if h in mapping and handler[mapping[h]] == handler[h])
    print(f'holdout: {len(hidden)} hidden anchors, exact {ok}, same handler {same_handler}, unmapped {sum(1 for h in hidden if h not in mapping)}')
    by = collections.Counter((res[f"0x{h:016X}"]["conf"] if h in mapping else 'unmapped', mapping.get(h) == h) for h in hidden)
    print('holdout by confidence (conf, correct):', dict(by))

json.dump({'order': order, 'natives': res}, open(outf, 'w'), indent=0)
