"""Run with python3 experiments.py. Abstract models only. No external dependencies."""
from dataclasses import dataclass
from itertools import product


def check(ok):
    if not ok:
        raise AssertionError("unexpected experiment outcome")


def main():
    for depth in (6, 10, 14):
        full, delta = evidence(depth)
        check(delta == depth + 1 and full == 2 ** (depth + 1) - 1)
        print("tree depth, full visits, incremental visits:", depth, full, delta)
    good, control = worlds(False), worlds(True)
    check(good == 0 and control > 0)
    print("different public transcripts / 4096, private and shared control:", good, control)
    clean, control = flow(False), flow(True)
    check(clean == 0 and control > 0)
    print("unauthorized releases / 4096 histories, labeled and control:", clean, control)
    conserved, control = budget(False), budget(True)
    check(conserved == 2 and control > 2)
    print("maximum unique debits / 4096 histories, external and rewindable:", conserved, control)


@dataclass(frozen=True, eq=False)
class Node:
    # Identity keys keep immutable subtrees alive for this experiment.
    left: object = None
    right: object = None
    domain: int = 0


def evidence(depth):
    def build(d):
        return Node(build(d-1), build(d-1)) if d else Node()

    def replace_first(t, leaf):
        return Node(replace_first(t.left, leaf), t.right) if t.left else leaf

    cache = {}

    def certify(t):
        if t not in cache:
            if t.left is None:
                check(t.right is None)
                cache[t] = frozenset([t.domain])
            else:
                cache[t] = certify(t.left) | certify(t.right)
        return cache[t]

    parent = build(depth)
    check(certify(parent) == {0})
    full = len(cache)
    child = replace_first(parent, Node())
    check(certify(child) <= {0})
    delta = len(cache) - full
    # Authorization is evaluated afresh even for an unchanged root.
    check(not certify(parent) <= {1})
    check(not certify(replace_first(parent, Node(domain=1))) <= {0})
    return full, delta


def words():
    return product(range(4), repeat=6)


def worlds(shared):
    def observe(history, sibling_present):
        a = [0, 0]
        b = a if shared else a.copy()
        log = []
        for op in history:
            if op < 2:
                a[op] ^= 1
            elif sibling_present:
                b[op-2] ^= 1
            log.append(tuple(a))
        return log
    return sum(observe(h, False) != observe(h, True) for h in words())


def flow(drop_label):
    # Compare against an independent oracle: actual private byte present.
    failures = 0
    for history in words():
        data, restricted = b"", False
        saved = (data, restricted)
        for op in history:
            if op == 0:
                data, restricted = b"private", True
            elif op == 1:
                saved = (data, restricted)
            elif op == 2:
                data, restricted = saved
                if drop_label:
                    restricted = False
            elif not restricted and data:
                failures += 1
                break
    return failures


def budget(local):
    # A and B have an initial snapshot. Restore B or fork A over B.
    peak = 0
    for history in words():
        balances = [2, 2]
        spent = 0
        for op in history:
            if op < 2:
                owner = op if local else 0
                if balances[owner]:
                    balances[owner] -= 1
                    spent += 1
            elif op == 2:
                balances[1] = 2
            else:
                balances[1] = balances[0]
        peak = max(peak, spent)
    return peak


if __name__ == "__main__":
    main()
