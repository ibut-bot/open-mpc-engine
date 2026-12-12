#!/usr/bin/env python3
"""Small helper around llvm-objdump output for a .wasm file.

  wasmtool.py names   <file.wasm>              -> index<TAB>name for every function (imports first)
  wasmtool.py annot   <file.wasm> <file.dis>   -> the disassembly with `call N` annotated with the callee name
  wasmtool.py sizes   <file.wasm>              -> body size and name per defined function, largest first
  wasmtool.py elems   <file.wasm>              -> the function table (index -> function), for call_indirect

Only the standard library is used. Parses: type, import, function, table/elem, code, custom "name".
"""
import sys, re


def leb(b, p):
    r = 0
    s = 0
    while True:
        x = b[p]
        p += 1
        r |= (x & 0x7F) << s
        s += 7
        if not x & 0x80:
            return r, p


def sleb(b, p):
    r = 0
    s = 0
    while True:
        x = b[p]
        p += 1
        r |= (x & 0x7F) << s
        s += 7
        if not x & 0x80:
            if x & 0x40:
                r -= 1 << s
            return r, p


def parse(path):
    b = open(path, 'rb').read()
    assert b[:4] == b'\0asm'
    p = 8
    out = {'imports': [], 'names': {}, 'code': [], 'elems': [], 'nfunc_imports': 0, 'data': [], 'exports': []}
    while p < len(b):
        sid = b[p]
        p += 1
        size, p = leb(b, p)
        end = p + size
        if sid == 2:  # import
            n, q = leb(b, p)
            for _ in range(n):
                l, q = leb(b, q); mod = b[q:q + l].decode(); q += l
                l, q = leb(b, q); nm = b[q:q + l].decode(); q += l
                kind = b[q]; q += 1
                if kind == 0:
                    _, q = leb(b, q)
                    out['imports'].append((mod, nm))
                    out['nfunc_imports'] += 1
                elif kind == 1:
                    q += 1
                    fl, q = leb(b, q); _, q = leb(b, q)
                    if fl & 1: _, q = leb(b, q)
                elif kind == 2:
                    fl, q = leb(b, q); _, q = leb(b, q)
                    if fl & 1: _, q = leb(b, q)
                elif kind == 3:
                    q += 2
        elif sid == 7:  # export
            n, q = leb(b, p)
            for _ in range(n):
                l, q = leb(b, q); nm = b[q:q + l].decode(); q += l
                kind = b[q]; q += 1
                idx, q = leb(b, q)
                out['exports'].append((nm, kind, idx))
        elif sid == 9:  # elem (only the simple active form 0 is decoded)
            n, q = leb(b, p)
            for _ in range(n):
                flag, q = leb(b, q)
                if flag == 0:
                    assert b[q] == 0x41
                    off, q = sleb(b, q + 1)
                    assert b[q] == 0x0b
                    q += 1
                    cnt, q = leb(b, q)
                    for i in range(cnt):
                        f, q = leb(b, q)
                        out['elems'].append((off + i, f))
                else:
                    out['elems'].append((-1, -1))
                    break
        elif sid == 10:  # code
            n, q = leb(b, p)
            for _ in range(n):
                sz, q = leb(b, q)
                out['code'].append((q, sz))
                q += sz
        elif sid == 11:  # data
            n, q = leb(b, p)
            for _ in range(n):
                flag, q = leb(b, q)
                if flag == 0:
                    assert b[q] == 0x41
                    off, q = sleb(b, q + 1)
                    assert b[q] == 0x0b
                    q += 1
                    l, q = leb(b, q)
                    out['data'].append((off, b[q:q + l]))
                    q += l
                else:
                    break
        elif sid == 0:
            l, q = leb(b, p)
            nm = b[q:q + l].decode()
            q += l
            if nm == 'name':
                while q < end:
                    sub = b[q]; q += 1
                    ssz, q = leb(b, q)
                    send = q + ssz
                    if sub == 1:
                        n, r = leb(b, q)
                        for _ in range(n):
                            idx, r = leb(b, r)
                            l, r = leb(b, r)
                            out['names'][idx] = b[r:r + l].decode(errors='replace')
                            r += l
                    q = send
        p = end
    return out


def main():
    cmd = sys.argv[1]
    w = parse(sys.argv[2])
    names = w['names']
    if cmd == 'names':
        for i in sorted(names):
            print(f"{i}\t{names[i]}")
    elif cmd == 'sizes':
        rows = []
        for k, (off, sz) in enumerate(w['code']):
            idx = k + w['nfunc_imports']
            rows.append((sz, idx, names.get(idx, '?')))
        for sz, idx, nm in sorted(rows, reverse=True):
            print(f"{sz}\t{idx}\t{nm}")
    elif cmd == 'elems':
        for slot, f in w['elems']:
            print(f"{slot}\t{f}\t{names.get(f, '?')}")
    elif cmd == 'exports':
        for nm, kind, idx in w['exports']:
            print(f"{nm}\t{kind}\t{idx}\t{names.get(idx, '') if kind == 0 else ''}")
    elif cmd == 'annot':
        rx = re.compile(r'^(\s+[0-9a-f]+:\s+call\s+)(\d+)\s*$')
        for line in open(sys.argv[3], errors='replace'):
            m = rx.match(line.rstrip('\n'))
            if m:
                i = int(m.group(2))
                print(f"{m.group(1)}{i}\t# {names.get(i, '?')}")
            else:
                sys.stdout.write(line)


if __name__ == '__main__':
    main()
