"""Tiny BM25 retriever over the runbooks (no embeddings needed, fully offline)."""
from __future__ import annotations

import math
import re
from collections import Counter
from pathlib import Path


def _tok(s: str) -> list[str]:
    return re.findall(r"[a-z0-9_\.\-]+", s.lower())


class RunbookIndex:
    def __init__(self, folder: Path):
        self.docs = []
        for p in sorted(Path(folder).glob("*.md")):
            text = p.read_text(encoding="utf-8")
            self.docs.append({"source": p.name, "text": text, "tf": Counter(_tok(text)), "len": len(_tok(text))})
        self.avg = sum(d["len"] for d in self.docs) / max(len(self.docs), 1)
        self.df = Counter(t for d in self.docs for t in d["tf"])

    def search(self, query: str, k: int = 3) -> list[dict]:
        n, out = len(self.docs), []
        for d in self.docs:
            score = 0.0
            for t in set(_tok(query)):
                if t in d["tf"]:
                    idf = math.log(1 + (n - self.df[t] + 0.5) / (self.df[t] + 0.5))
                    f = d["tf"][t]
                    score += idf * f * 2.2 / (f + 1.2 * (0.25 + 0.75 * d["len"] / self.avg))
            if score > 0:
                out.append({"source": d["source"], "score": round(score, 2), "text": d["text"][:1100]})
        return sorted(out, key=lambda x: -x["score"])[:k]
