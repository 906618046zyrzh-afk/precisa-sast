"""Abstract taint values used by the dataflow engine.

An abstract value (``AV``) describes everything precisa knows about the value
of an expression:

* ``flows``  - the set of taint *flows* reaching the value.  Each flow carries
  its origin (a real source or a symbolic function parameter), the set of
  vulnerability classes it has been *cleansed* for (with reasons), and the
  witness trace (file:line steps) from the origin to here.
* ``frags``  - literal string fragments that were used to build the value
  (used e.g. to prove that a string is SQL or HTML).
* ``prefix`` - the known constant prefix of the string (used to prove that a
  URL host is fixed).
* ``const``  - the full constant value when the value is a known string.
"""
import os
import re
from collections import namedtuple

Step = namedtuple("Step", "file line col msg")

ALL = "ALL"            # cleansed for every vulnerability class
SSRF_RULES = {"PY-SSRF", "JAVA-SSRF", "JS-SSRF"}
MAX_TRACE = 48
MAX_FLOWS = 24
MAX_FRAGS = 24

# A URL whose host is fixed by a literal prefix, e.g. "https://api.x.com/".
HOST_FIXED_RE = re.compile(r"^(?:[a-zA-Z][a-zA-Z0-9+.\-]*:)?//[^/?#@\\\s{}]+[/?#]")

Reason = namedtuple("Reason", "cats text stage")


class Flow(object):
    __slots__ = ("kind", "origin", "trace", "cleansed", "reasons")

    def __init__(self, kind, origin, trace, cleansed=frozenset(), reasons=()):
        self.kind = kind          # 'remote' | 'local' | 'param'
        self.origin = origin      # description (str) or parameter index (int)
        self.trace = trace        # tuple of Step
        self.cleansed = cleansed  # frozenset of rule ids / ALL
        self.reasons = reasons    # tuple of Reason

    def key(self):
        src = self.trace[0][:3] if self.trace else None
        return (self.kind, self.origin, src, self.cleansed)

    def extend(self, step):
        if self.trace and self.trace[-1] == step:
            return self
        if len(self.trace) >= MAX_TRACE:
            return self
        return Flow(self.kind, self.origin, self.trace + (step,), self.cleansed, self.reasons)

    def cleanse(self, cats, text, stage):
        cats = frozenset(cats)
        if ALL in self.cleansed or cats <= self.cleansed:
            return self
        return Flow(self.kind, self.origin, self.trace, self.cleansed | cats,
                    self.reasons + (Reason(cats, text, stage),))

    def blocked(self, rule):
        return ALL in self.cleansed or rule in self.cleansed

    def blocking_reasons(self, rule):
        return [r for r in self.reasons if ALL in r.cats or rule in r.cats]

    def __repr__(self):
        return "Flow(%s,%r,cleansed=%s)" % (self.kind, self.origin, sorted(self.cleansed))


def merge_flows(seqs):
    d = {}
    for seq in seqs:
        for f in seq:
            k = f.key()
            g = d.get(k)
            if g is None or len(f.trace) < len(g.trace):
                d[k] = f
    vals = list(d.values())
    if len(vals) > MAX_FLOWS:
        vals.sort(key=lambda f: (f.kind == "param", len(f.cleansed), len(f.trace)))
        vals = vals[:MAX_FLOWS]
    return tuple(vals)


def _cap(frags):
    if len(frags) <= MAX_FRAGS:
        return frozenset(frags)
    return frozenset(sorted(frags, key=len, reverse=True)[:MAX_FRAGS])


class AV(object):
    __slots__ = ("flows", "frags", "prefix", "const")

    def __init__(self, flows=(), frags=frozenset(), prefix=None, const=None):
        self.flows = flows
        self.frags = frags
        self.prefix = prefix
        self.const = const

    @property
    def tainted(self):
        return bool(self.flows)

    def step(self, step):
        if not self.flows:
            return self
        return AV(tuple(f.extend(step) for f in self.flows), self.frags, self.prefix, self.const)

    def cleanse(self, cats, text, stage):
        if not self.flows:
            return self
        return AV(tuple(f.cleanse(cats, text, stage) for f in self.flows),
                  self.frags, self.prefix, self.const)

    def without_const(self):
        return AV(self.flows, self.frags, self.prefix, None)

    def signature(self):
        return (frozenset((f.kind, f.origin, f.cleansed) for f in self.flows),
                self.prefix, self.const, len(self.frags))

    def __repr__(self):
        return "AV(flows=%r, prefix=%r, const=%r)" % (self.flows, self.prefix, self.const)


EMPTY = AV()


def const_av(s):
    if not isinstance(s, str):
        return EMPTY
    frag = s[:300]
    return AV((), frozenset([frag]) if frag else frozenset(), s, s)


def join(avs):
    avs = [a for a in avs if a is not None]
    if not avs:
        return EMPTY
    if len(avs) == 1:
        return avs[0]
    flows = merge_flows([a.flows for a in avs])
    frags = set()
    for a in avs:
        frags |= a.frags
    prefixes = [a.prefix for a in avs]
    if any(p is None for p in prefixes):
        prefix = None
    else:
        prefix = os.path.commonprefix(prefixes) or None
    consts = set(a.const for a in avs)
    const = avs[0].const if len(consts) == 1 else None
    return AV(flows, _cap(frags), prefix, const)


def concat(parts):
    """String concatenation of abstract values, in order."""
    flows = []
    frags = set()
    acc = ""
    frozen = False
    all_const = True
    cval = []
    for p in parts:
        if p.const is not None:
            if all_const:
                cval.append(p.const)
            if not frozen:
                acc += p.const
            if p.const:
                frags.add(p.const[:300])
            continue
        all_const = False
        pf = p.flows
        if pf and HOST_FIXED_RE.match(acc):
            text = "URL host fixed by constant prefix %r" % acc[:60]
            pf = tuple(f.cleanse(SSRF_RULES, text, "position") for f in pf)
        if not frozen:
            if p.prefix:
                acc += p.prefix
            frozen = True
        flows.append(pf)
        frags |= p.frags
    if all_const:
        return const_av("".join(cval))
    return AV(merge_flows(flows), _cap(frags), acc or None, None)
