#!/usr/bin/env python3
"""Compare the live PowerShell reading of internal/actionfacts (afview) with the real parser's reading view
(oracle_view.py: pub.oview.jsonl.gz) row by row, and count where our reader disagrees with PowerShell.
Usage: afcompare.py ORACLE_VIEW(.gz) AF_VIEW IDS OUT_PREFIX
Writes OUT_PREFIX.rows.tsv (row id, classes) and OUT_PREFIX.report.md (class, rows, sample row ids).
Classes: af-invalid (our reader refuses text the real parser reads with no error), af-limit, af-partial:<issue>,
cmd-count, cmd-name, args, redirect (only for rows our reader calls complete), same (complete and equal).
Test-only; it changes no verdict."""
import gzip
import json
import sys
from collections import defaultdict

ov_p, af_p, ids_p, out = sys.argv[1:5]
op = gzip.open if ov_p.endswith('.gz') else open
ids = [line.split('\t')[0].strip() for line in open(ids_p)]
STREAM_FD = {'1': 1, '2': 2, '3': 3, '4': 4, '5': 5, '6': 6, '*': -1}

def oracle_cmds(row):
    cmds = []
    for c in row.get('cmds', []):
        name = c.get('cn') or (c['name'][1] if c.get('name') and c['name'][1] is not None else None)
        args, static = [], True
        for e in c.get('el', []):
            if e[0] == 'param':
                args.append('-' + str(e[1]) + (':' if len(e) > 3 and e[3] and e[3][0] != 'none' else ''))
                continue
            if not e[2]:
                static = False
            args.append(e[1] if isinstance(e[1], str) else None)
        rds = []
        for r in c.get('rd', []):
            if r[0] == 'file':
                tgt = r[3] if len(r) > 3 else None
                if isinstance(tgt, list):
                    tgt = tgt[1] if len(tgt) > 1 else None
                rds.append((r[1], bool(r[2]), tgt))
        cmds.append({'name': name, 'args': args, 'static': static, 'rd': rds})
    return cmds

def af_top(row):
    return [c for c in row['cmds'] if not c.get('parent')]

rows_out, classes = [], defaultdict(list)
with op(ov_p, 'rt') as ov, open(af_p) as af:
    for n, (ol, al) in enumerate(zip(ov, af)):
        o, a = json.loads(ol), json.loads(al)
        rid = ids[n] if n < len(ids) else str(n)
        cls = []
        oracle_ok = not o.get('err')
        if a['status'] == 'invalid':
            cls.append('af-invalid' if oracle_ok else 'both-invalid')
        elif a['status'] == 'limit_exceeded':
            cls.append('af-limit')
        elif a['status'] != 'complete':
            cls.extend('af-partial:' + i for i in sorted(set(a['issues'])) or ['none'])
        else:
            oc, ac = oracle_cmds(o), af_top(a)
            if len(oc) != len(ac):
                cls.append('cmd-count')
            else:
                for x, y in zip(oc, ac):
                    if (x['name'] or '').lower() != (y['argv'][0] if y['argv'] else '').lower():
                        cls.append('cmd-name')
                    elif x['static'] and [s for s in x['args']] != y['argv'][1:]:
                        cls.append('args')
                    xr = sorted((STREAM_FD.get(s, s), ap, (t or '').lower()) for s, ap, t in x['rd'])
                    yr = sorted((r['fd'], r['access'] == 'append', r['target'].lower()) for r in y['rd'])
                    if len(xr) != len(yr):
                        cls.append('redirect')
            if not cls:
                cls.append('same')
        cls = sorted(set(cls))
        rows_out.append((rid, cls))
        for c in cls:
            classes[c].append(rid)
with open(out + '.rows.tsv', 'w') as f:
    for rid, cls in rows_out:
        f.write(rid + '\t' + ','.join(cls) + '\n')
with open(out + '.report.md', 'w') as f:
    f.write(f'# afview vs PowerShell oracle: {len(rows_out)} rows\n\n| class | rows | samples |\n|---|---|---|\n')
    for c, r in sorted(classes.items(), key=lambda kv: -len(kv[1])):
        f.write(f'| {c} | {len(r)} | {" ".join(r[:8])} |\n')
print('rows', len(rows_out))
for c, r in sorted(classes.items(), key=lambda kv: -len(kv[1]))[:40]:
    print(f'{c:<48} {len(r)}')
