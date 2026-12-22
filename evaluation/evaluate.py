"""Precision and recall on evaluation/labeled.txt. Run: python evaluation/evaluate.py"""
import re
import sys
from collections import defaultdict
from pathlib import Path

HERE = Path(__file__).parent
sys.path.insert(0, str(HERE.parent / "src"))
from pii_redactor import find  # noqa: E402

TAG = re.compile(r"\{\{(\w+)\|(.*?)\}\}")


def load():
    for row in (HERE / "labeled.txt").read_text(encoding="utf-8").splitlines():
        if not row or row.startswith("#"):
            continue
        text, gold, pos = "", set(), 0
        for m in TAG.finditer(row):
            text += row[pos:m.start()]
            gold.add((m.group(1), len(text), len(text) + len(m.group(2))))
            text += m.group(2)
            pos = m.end()
        yield text + row[pos:], gold


def run(verbose=False):
    stats = defaultdict(lambda: [0, 0, 0])  # hit, extra, missed
    for text, gold in load():
        got = {(m.kind, m.start, m.end) for m in find(text)}
        for kind, *_ in got & gold:
            stats[kind][0] += 1
        for i, group in ((1, got - gold), (2, gold - got)):
            for kind, s, e in group:
                stats[kind][i] += 1
                if verbose:
                    print(f"{'extra ' if i == 1 else 'missed'} {kind:<9} '{text[s:e]}' in: {text}")
    return stats


if __name__ == "__main__":
    stats = run(verbose=True)
    print(f"{'kind':<10}{'precision':>10}{'recall':>8}{'count':>7}")
    total = [sum(s[i] for s in stats.values()) for i in range(3)]
    for kind, (hit, extra, missed) in [*sorted(stats.items()), ("ALL", total)]:
        p, r = hit / (hit + extra) if hit + extra else 0, hit / (hit + missed) if hit + missed else 0
        print(f"{kind:<10}{p:>10.2f}{r:>8.2f}{hit + missed:>7}")
