#!/usr/bin/env python3
"""Turn llvm-objdump's WebAssembly disassembly into readable pseudo-code.

  wdec.py <file.wasm> <file.dis> list                 -> index, size in lines, name of every function
  wdec.py <file.wasm> <file.dis> show <regex> [...]   -> pseudo-code of every function whose name matches
  wdec.py <file.wasm> <file.dis> raw  <regex>         -> the raw disassembly lines of those functions
  wdec.py <file.wasm> <file.dis> stats <regex>        -> per function: counts of br_if / if / br_table / select / loop / calls
  wdec.py <file.wasm> <file.dis> callers <regex>      -> functions that call a function whose name matches
  wdec.py <file.wasm> <file.dis> callees <regex>      -> functions called by the functions whose name matches

It is a symbolic stack evaluator, not a real decompiler: every instruction that has
an effect (local.set, store, call, branch) becomes one statement, and the operands
are shown as expressions. Names: pN = parameter N, lN = i32 local, wN = i64 local,
tN = a temporary this tool introduced (result of a call, or a value that had to be
pinned because a local was overwritten or a store/call came in between).
"""
import sys, re

sys.path.insert(0, __file__.rsplit('/', 1)[0])
from wasmtool import leb, sleb, parse as parse_names


def parse_types(path):
    b = open(path, 'rb').read()
    p = 8
    types = []
    imp_types = []
    func_types = []
    while p < len(b):
        sid = b[p]; p += 1
        size, p = leb(b, p)
        end = p + size
        if sid == 1:
            n, q = leb(b, p)
            for _ in range(n):
                assert b[q] == 0x60, hex(b[q])
                q += 1
                np_, q = leb(b, q)
                params = list(b[q:q + np_]); q += np_
                nr, q = leb(b, q)
                results = list(b[q:q + nr]); q += nr
                types.append((params, results))
        elif sid == 2:
            n, q = leb(b, p)
            for _ in range(n):
                l, q = leb(b, q); q += l
                l, q = leb(b, q); q += l
                kind = b[q]; q += 1
                if kind == 0:
                    t, q = leb(b, q)
                    imp_types.append(t)
                elif kind == 1:
                    q += 1
                    fl, q = leb(b, q); _, q = leb(b, q)
                    if fl & 1: _, q = leb(b, q)
                elif kind == 2:
                    fl, q = leb(b, q); _, q = leb(b, q)
                    if fl & 1: _, q = leb(b, q)
                elif kind == 3:
                    q += 2
        elif sid == 3:
            n, q = leb(b, p)
            for _ in range(n):
                t, q = leb(b, q)
                func_types.append(t)
        p = end
    return types, imp_types + func_types


VT = {0x7f: 'i32', 0x7e: 'i64', 0x7d: 'f32', 0x7c: 'f64', 0x6f: 'externref', 0x70: 'funcref'}

BIN = {
    'add': '+', 'sub': '-', 'mul': '*', 'and': '&', 'or': '|', 'xor': '^', 'shl': '<<', 'shr_u': '>>u', 'shr_s': '>>s',
    'eq': '==', 'ne': '!=', 'lt_u': '<u', 'lt_s': '<s', 'gt_u': '>u', 'gt_s': '>s', 'le_u': '<=u', 'le_s': '<=s',
    'ge_u': '>=u', 'ge_s': '>=s', 'div_u': '/u', 'div_s': '/s', 'rem_u': '%u', 'rem_s': '%s', 'rotl': 'rotl', 'rotr': 'rotr',
}
UN = {'eqz', 'clz', 'ctz', 'popcnt', 'wrap_i64', 'extend_i32_u', 'extend_i32_s', 'extend8_s', 'extend16_s', 'extend32_s'}

LINE = re.compile(r'^\s+([0-9a-f]+):\s+(\S+)\s*(.*?)\s*(#.*)?$')
HDR = re.compile(r'^([0-9a-f]+) <(.*)>:\s*$')


def split_functions(dis_path):
    funcs = []
    cur = None
    for line in open(dis_path, errors='replace'):
        m = HDR.match(line)
        if m:
            if m.group(2) == 'CODE':
                continue
            cur = {'name': m.group(2), 'addr': m.group(1), 'lines': [], 'locals': []}
            funcs.append(cur)
            continue
        if cur is None:
            continue
        s = line.strip()
        if s.startswith('.local'):
            cur['locals'] = [x.strip() for x in s[len('.local'):].split(',') if x.strip()]
            continue
        if LINE.match(line):
            cur['lines'].append(line.rstrip('\n'))
    return funcs


class Dec:
    def __init__(self, fn, idx, types, ftypes, names):
        self.fn = fn
        self.idx = idx
        self.types = types
        self.ftypes = ftypes
        self.names = names
        self.params, self.results = types[ftypes[idx]]
        self.ltypes = [VT.get(t, '?') for t in self.params] + fn['locals']
        self.out = []
        self.stack = []
        self.tn = 0
        self.depth = 0
        self.blocks = []  # (kind, stack height, has_result, id)
        self.bid = 0

    def lname(self, n):
        if n < len(self.params):
            return f'p{n}'
        t = self.ltypes[n] if n < len(self.ltypes) else 'i32'
        return ('w' if t == 'i64' else 'l') + str(n)

    def emit(self, s, addr=None, cmt=''):
        pre = f'{addr:>6} ' if addr else '       '
        self.out.append(pre + '  ' * self.depth + s + (('   ' + cmt) if cmt else ''))

    def target(self, n):
        try:
            n = int(n)
        except ValueError:
            return str(n)
        if n >= len(self.blocks):
            return 'RETURN'
        kind, h, has_res, bid = self.blocks[-1 - n]
        return f'continue-B{bid}' if kind == 'loop' else f'exit-B{bid}'

    def tmp(self):
        self.tn += 1
        return f't{self.tn}'

    def pop(self):
        if self.stack:
            return self.stack.pop()
        return '?'

    def pin(self, pred, addr):
        """Give a name to pending stack entries for which pred(expr) holds."""
        for i, e in enumerate(self.stack):
            if pred(e):
                t = self.tmp()
                self.emit(f'{t} = {e}', addr)
                self.stack[i] = t

    def pin_loads(self, addr):
        self.pin(lambda e: 'load' in e or 'mem[' in e, addr)

    def run(self):
        ptypes = ', '.join(f'p{i}:{VT.get(t, "?")}' for i, t in enumerate(self.params))
        rtypes = ', '.join(VT.get(t, '?') for t in self.results)
        self.out.append(f'=== func {self.idx} {self.fn["name"]}  ({ptypes}) -> ({rtypes})   @{self.fn["addr"]}')
        for line in self.fn['lines']:
            m = LINE.match(line)
            addr, op, arg, cmt = m.group(1), m.group(2), m.group(3), (m.group(4) or '')
            self.step(addr, op, arg, cmt)
        return self.out

    def step(self, addr, op, arg, cmt):
        st = self.stack
        if op == 'local.get':
            st.append(self.lname(int(arg)))
        elif op in ('local.set', 'local.tee'):
            n = self.lname(int(arg))
            v = self.pop()
            rx = re.compile(r'\b' + n + r'\b')
            self.pin(lambda e: rx.search(e) is not None, addr)
            if v != n:
                self.emit(f'{n} = {v}', addr)
            if op == 'local.tee':
                st.append(n)
        elif op == 'global.get':
            st.append('sp' if arg == '0' else f'g{arg}')
        elif op == 'global.set':
            v = self.pop()
            self.emit(('sp' if arg == '0' else f'g{arg}') + f' = {v}', addr)
        elif op in ('i32.const', 'i64.const', 'f32.const', 'f64.const'):
            st.append(arg if op.startswith('i32') else arg + ('L' if op.startswith('i64') else 'f'))
        elif '.load' in op:
            a = self.pop()
            off = arg.split(':')[0]
            ty = op.replace('.load', '.ld')
            st.append(f'{ty}[{a}+{off}]' if off != '0' else f'{ty}[{a}]')
        elif '.store' in op:
            v = self.pop()
            a = self.pop()
            self.pin_loads(addr)
            off = arg.split(':')[0]
            ty = op.replace('.store', '.st')
            self.emit((f'{ty}[{a}+{off}]' if off != '0' else f'{ty}[{a}]') + f' = {v}', addr)
        elif op == 'call' or op == 'call_indirect':
            if op == 'call':
                f = int(arg)
                params, results = self.types[self.ftypes[f]]
                nm = self.names.get(f, f'f{f}')
                nm = re.sub(r'::h[0-9a-f]{16}(\[\d+\])?$', '', nm)
                target = f'{nm}#{f}'
                args = [self.pop() for _ in params][::-1]
            else:
                ti = int(arg.split(',')[0].strip() or 0)
                params, results = self.types[ti]
                fi = self.pop()
                args = [self.pop() for _ in params][::-1]
                target = f'(*table[{fi}])'
            self.pin_loads(addr)
            call = f'{target}({", ".join(args)})'
            if not results:
                self.emit('call ' + call, addr)
            else:
                ts = []
                for _ in results:
                    ts.append(self.tmp())
                self.emit(f'{", ".join(ts)} = call {call}', addr)
                st.extend(ts)
        elif op in ('select', 'f32.select', 'i32.select', 'i64.select', 'f64.select', 'typed_select'):
            c = self.pop(); b = self.pop(); a = self.pop()
            st.append(f'SELECT({c} ? {a} : {b})')
        elif op in ('block', 'loop', 'if'):
            has_res = arg.strip() not in ('',)
            self.bid += 1
            if op == 'if':
                c = self.pop()
                self.emit(f'if ({c}) {{   // B{self.bid}', addr)
            else:
                self.emit(f'{op} {{   // B{self.bid}', addr)
            self.blocks.append((op, len(st), has_res, self.bid))
            self.depth += 1
        elif op == 'else':
            kind, h, has_res, bid = self.blocks[-1]
            res = None
            if has_res and len(st) > h:
                res = self.pop()
                self.emit(f'blockresult = {res}', addr)
            del st[h:]
            self.depth -= 1
            self.emit('} else {', addr)
            self.depth += 1
        elif op == 'end':
            if not self.blocks:
                if st:
                    self.emit(f'return {", ".join(st)}', addr)
                    del st[:]
                self.emit('end function', addr)
                return
            kind, h, has_res, bid = self.blocks.pop()
            res = None
            if has_res:
                res = self.pop() if len(st) > h else '?'
                t = self.tmp()
                self.emit(f'{t} = blockresult({res})', addr)
            del st[h:]
            while len(st) < h:
                st.append('?')
            self.depth -= 1
            self.emit(f'}}   // end B{bid}', addr)
            if has_res:
                st.append(t)
        elif op == 'br':
            self.pin_loads(addr)
            self.emit(f'br {self.target(arg)}', addr)
        elif op == 'br_if':
            c = self.pop()
            self.emit(f'br_if {self.target(arg)} ({c})', addr)
        elif op == 'br_table':
            c = self.pop()
            tg = ', '.join(self.target(x.strip()) for x in arg.strip('{} ').split(','))
            self.emit(f'br_table {{{tg}}} ({c})', addr)
        elif op == 'return':
            v = ', '.join(st[len(st) - len(self.results):]) if self.results else ''
            self.emit(f'return {v}', addr)
        elif op == 'unreachable':
            self.emit('unreachable', addr)
        elif op == 'drop':
            v = self.pop()
            self.emit(f'drop {v}', addr)
        elif op == 'memory.copy':
            n = self.pop(); s = self.pop(); d = self.pop()
            self.pin_loads(addr)
            self.emit(f'memory.copy(dst={d}, src={s}, n={n})', addr)
        elif op == 'memory.fill':
            n = self.pop(); v = self.pop(); d = self.pop()
            self.pin_loads(addr)
            self.emit(f'memory.fill(dst={d}, val={v}, n={n})', addr)
        elif op == 'memory.size':
            st.append('memory.size')
        elif op == 'memory.grow':
            v = self.pop()
            t = self.tmp()
            self.emit(f'{t} = memory.grow({v})', addr)
            st.append(t)
        elif op == 'table.get':
            i = self.pop(); st.append(f'table{arg}[{i}]')
        elif op == 'table.set':
            v = self.pop(); i = self.pop()
            self.emit(f'table{arg}[{i}] = {v}', addr)
        elif op == 'table.grow':
            n = self.pop(); v = self.pop()
            t = self.tmp(); self.emit(f'{t} = table.grow({v}, {n})', addr); st.append(t)
        elif op == 'table.size':
            st.append('table.size')
        elif op.startswith('ref.null'):
            st.append('null')
        elif op == 'ref.is_null':
            v = self.pop(); st.append(f'is_null({v})')
        elif op == 'nop':
            pass
        else:
            ty, _, o = op.partition('.')
            if o in BIN:
                b = self.pop(); a = self.pop()
                sym = BIN[o]
                if sym in ('rotl', 'rotr'):
                    st.append(f'{sym}{ty[1:]}({a}, {b})')
                else:
                    st.append(f'({a} {sym} {b})')
            elif o in UN:
                a = self.pop()
                st.append(f'{o}({a})')
            else:
                self.emit(f'?? {op} {arg}', addr, cmt)


def main():
    wasm, dis, cmd = sys.argv[1], sys.argv[2], sys.argv[3]
    names = parse_names(wasm)['names']
    types, ftypes = parse_types(wasm)
    funcs = split_functions(dis)
    nimp = len(ftypes) - len(funcs)
    assert nimp >= 0, (len(ftypes), len(funcs))
    pats = [re.compile(x) for x in sys.argv[4:]]

    def sel():
        for k, fn in enumerate(funcs):
            if any(p.search(fn['name']) for p in pats):
                yield k + nimp, fn

    if cmd == 'list':
        for k, fn in enumerate(funcs):
            print(k + nimp, len(fn['lines']), fn['name'], sep='\t')
    elif cmd == 'show':
        for idx, fn in sel():
            print('\n'.join(Dec(fn, idx, types, ftypes, names).run()))
            print()
    elif cmd == 'raw':
        for idx, fn in sel():
            print(f'=== func {idx} {fn["name"]}')
            print('\n'.join(fn['lines']))
    elif cmd == 'stats':
        print('idx\tinstr\tbr_if\tif\tbr_table\tselect\tloop\tcall\tcall_ind\tname')
        for idx, fn in sel():
            c = {}
            for line in fn['lines']:
                op = LINE.match(line).group(2)
                c[op] = c.get(op, 0) + 1
            selc = sum(v for k, v in c.items() if k.endswith('select'))
            print(idx, len(fn['lines']), c.get('br_if', 0), c.get('if', 0), c.get('br_table', 0), selc, c.get('loop', 0),
                  c.get('call', 0), c.get('call_indirect', 0), fn['name'], sep='\t')
    elif cmd in ('callers', 'callees'):
        byidx = {k + nimp: fn for k, fn in enumerate(funcs)}
        targets = {i for i, fn in byidx.items() if any(p.search(fn['name']) for p in pats)}
        targets |= {i for i, n in names.items() if i < nimp and any(p.search(n) for p in pats)}
        for idx, fn in byidx.items():
            called = {}
            for line in fn['lines']:
                m = LINE.match(line)
                if m.group(2) == 'call':
                    f = int(m.group(3))
                    called[f] = called.get(f, 0) + 1
            if cmd == 'callers':
                hit = [(f, n) for f, n in called.items() if f in targets]
                for f, n in hit:
                    print(f'{idx}\t{fn["name"]}\t-> {f} {names.get(f, "?")} x{n}')
            elif idx in targets:
                print(f'== {idx} {fn["name"]}')
                for f, n in sorted(called.items()):
                    print(f'   {f}\t{names.get(f, "?")} x{n}')


if __name__ == '__main__':
    main()
