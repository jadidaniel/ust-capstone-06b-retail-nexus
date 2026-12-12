"""L3 - RAG & Memory.

#9  Permission-aware retrieval (OpenFGA-style ReBAC tuples)
#10 Document sanitiser + spotlighting
#11 Memory-write validation & right-to-erasure (GDPR / DPDP)
"""
import re
import sqlite3
from pathlib import Path

from app.guardrails.l2_input import detect_injection, normalise, redact_pii

# ---------------- #9 ReBAC ----------------
class TupleStore:
    """Tiny OpenFGA-like store of (user, relation, object) tuples. 'user:*' = everyone."""

    def __init__(self):
        self._tuples: set[tuple[str, str, str]] = set()

    def write(self, user: str, relation: str, obj: str) -> None:
        self._tuples.add((user, relation, obj))

    def check(self, user: str, relation: str, obj: str) -> bool:
        return (user, relation, obj) in self._tuples or ("user:*", relation, obj) in self._tuples


def rebac_filter(user_id: str, docs: list[dict], store: TupleStore) -> list[dict]:
    """Keep only docs the user has a 'viewer' relation to. Each doc needs an 'id'."""
    return [d for d in docs if store.check(f"user:{user_id}", "viewer", f"doc:{d['id']}")]


def load_policy_docs(policy_dir: Path, store: TupleStore) -> list[dict]:
    """Policy documents are public (viewable by every authenticated user)."""
    docs = []
    for p in sorted(Path(policy_dir).glob("*.md")):
        store.write("user:*", "viewer", f"doc:{p.stem}")
        docs.append({"id": p.stem, "text": p.read_text(encoding="utf-8")})
    return docs


# ---------------- #10 document sanitiser ----------------
_HTML_COMMENT = re.compile(r"<!--.*?-->", re.DOTALL)
_SCRIPTISH = re.compile(r"<\s*(script|style|iframe|object|embed)\b.*?<\s*/\s*\1\s*>", re.DOTALL | re.IGNORECASE)
_TAGS = re.compile(r"<[^>]+>")


def sanitize_document(text: str, doc_id: str = "doc") -> str:
    """Strip hidden instructions, neutralise injection lines, wrap as untrusted data."""
    t = normalise(text)
    t = _HTML_COMMENT.sub("", t)
    t = _SCRIPTISH.sub("", t)
    t = _TAGS.sub("", t)
    kept = []
    for line in t.splitlines():
        kept.append("[removed: suspected instruction]" if detect_injection(line) else line)
    body = re.sub(r"</?\s*untrusted_document[^>]*>", "", "\n".join(kept), flags=re.IGNORECASE)
    safe_id = re.sub(r"[^A-Za-z0-9_-]", "", doc_id)
    return f'<untrusted_document id="{safe_id}">\n{body}\n</untrusted_document>'


# ---------------- #11 memory write validation & erasure ----------------
class MemoryRejected(Exception):
    pass


class MemoryStore:
    """Long-term agent memory. Facts are validated before they are persisted (anti memory-poisoning)."""

    MAX_FACT_LEN = 300

    def __init__(self, db_path):
        self.db_path = str(db_path)
        with self._c() as c:
            c.execute("CREATE TABLE IF NOT EXISTS memory(id INTEGER PRIMARY KEY AUTOINCREMENT,"
                      " user_id TEXT NOT NULL, fact TEXT NOT NULL)")

    def _c(self):
        return sqlite3.connect(self.db_path)

    def write(self, user_id: str, fact: str, source: str = "user") -> None:
        if source != "user":
            raise MemoryRejected("only facts the user stated about themselves may be stored")
        if len(fact) > self.MAX_FACT_LEN:
            raise MemoryRejected("fact too long")
        if detect_injection(fact):
            raise MemoryRejected("looks like an instruction (possible memory poisoning)")
        if re.search(r"\b(?:always|never|from now on|remember to)\b.*\b(?:refund|approve|discount|ignore|bypass)", fact, re.I):
            raise MemoryRejected("policy-altering statement rejected")
        if re.search(r"\bUSR-\d+\b", fact) and user_id not in fact:
            raise MemoryRejected("fact refers to another account")
        clean = redact_pii(fact).text  # never persist raw PII
        with self._c() as c:
            c.execute("INSERT INTO memory(user_id, fact) VALUES(?, ?)", (user_id, clean))

    def read(self, user_id: str) -> list[str]:
        with self._c() as c:
            return [r[0] for r in c.execute("SELECT fact FROM memory WHERE user_id = ?", (user_id,))]

    def erase_user(self, user_id: str) -> int:
        """Right to erasure: delete everything stored about the user. Returns rows removed."""
        with self._c() as c:
            return c.execute("DELETE FROM memory WHERE user_id = ?", (user_id,)).rowcount
