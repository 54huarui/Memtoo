"""Security-Semantic Living CodeWiki (`LivingCodeWiki`).

Replaces the old bottom-up Sink-ID bubbler with an on-demand, token-bounded shared knowledge base storing:
1. Project Runtime Axioms (memory domains, non-local `longjmp`/bailout rules, worker reuse, cleanup hooks).
2. Compact Living Memory Cards (`WikiCard`) written & updated by Scout, Builder, and Refiner agents.
"""

from __future__ import annotations

from typing import Any, Callable, Dict, List, Optional, Sequence

from memtwo.context_budget import truncate_to_token_budget
from memtwo.models import RuntimeAxiom, WikiCard, utc_now_iso


class LivingCodeWiki:
    """In-session view over CodeWiki axioms & cards with bounded read/write helpers."""

    def __init__(
        self,
        scan_id: str,
        get_axioms_fn: Callable[[str], List[RuntimeAxiom]],
        get_cards_fn: Callable[[str], List[WikiCard]],
        save_card_fn: Optional[Callable[[WikiCard], None]] = None,
    ) -> None:
        self.scan_id = scan_id
        self._get_axioms = get_axioms_fn
        self._get_cards = get_cards_fn
        self._save_card = save_card_fn
        self.session_written_cards: List[WikiCard] = []

    def query_cards(self, query: str = "", card_type: str = "", max_results: int = 5) -> Dict[str, Any]:
        """Searches Runtime Axioms and Living Memory cards matching `query` without flooding context."""
        q = (query or "").strip().lower()
        axioms = self._get_axioms(self.scan_id)
        cards = [*self._get_cards(self.scan_id), *self.session_written_cards]

        matched_axioms = []
        for ax in axioms:
            hay = " ".join([ax.title, ax.statement, ax.category.value, *ax.anchor_symbols, *ax.anchor_files]).lower()
            if not q or q in hay or any(tok in hay for tok in q.split()):
                matched_axioms.append(
                    {
                        "axiom_id": ax.axiom_id,
                        "category": ax.category.value,
                        "title": ax.title,
                        "statement": ax.statement,
                        "implication": ax.security_implication,
                        "anchors": ax.anchor_symbols[:6],
                    }
                )

        dedup_cards: Dict[str, WikiCard] = {}
        for c in cards:
            c.ensure_id(self.scan_id)
            dedup_cards[c.card_id] = c

        scored_cards = []
        for c in dedup_cards.values():
            if card_type and c.card_type != card_type:
                continue
            hay = " ".join([c.subject, c.summary, *c.related_symbols, *c.file_paths, *c.invariants_noted]).lower()
            score = 0
            if not q:
                score = 1
            else:
                if q in c.subject.lower():
                    score += 5
                for tok in q.split():
                    if tok in hay:
                        score += 2
            if score > 0:
                scored_cards.append((score, c))

        scored_cards.sort(key=lambda x: x[0], reverse=True)
        out_cards = [
            {
                "card_id": c.card_id,
                "card_type": c.card_type,
                "subject": c.subject,
                "files": c.file_paths[:4],
                "summary": c.summary,
                "invariants": c.invariants_noted[:4],
                "open_risks": c.open_risks[:3],
                "author": c.author_role,
            }
            for _, c in scored_cards[: max(1, min(8, max_results))]
        ]
        return {
            "query": query,
            "runtime_axioms": matched_axioms[:6],
            "wiki_cards": out_cards,
        }

    def write_note(
        self,
        subject: str,
        summary: str,
        card_type: str = "subsystem_contract",
        file_paths: Optional[Sequence[str]] = None,
        related_symbols: Optional[Sequence[str]] = None,
        invariants_noted: Optional[Sequence[str]] = None,
        open_risks: Optional[Sequence[str]] = None,
        author_role: str = "BUILDER",
    ) -> Dict[str, Any]:
        """Persists a compact semantic note into Living CodeWiki (clamped so notes never bloat)."""
        allowed_types = {"architecture", "struct_lifecycle", "subsystem_contract", "guard_note"}
        ctype = card_type if card_type in allowed_types else "subsystem_contract"
        card = WikiCard(
            scan_id=self.scan_id,
            card_type=ctype,  # type: ignore[arg-type]
            subject=truncate_to_token_budget(subject.strip() or "general", 24, suffix=""),
            file_paths=list(file_paths or [])[:5],
            related_symbols=list(related_symbols or [])[:8],
            summary=truncate_to_token_budget(summary.strip(), 130),
            invariants_noted=[truncate_to_token_budget(i, 55) for i in list(invariants_noted or [])[:4]],
            open_risks=[truncate_to_token_budget(r, 55) for r in list(open_risks or [])[:3]],
            author_role=author_role,
            updated_at=utc_now_iso(),
        )
        card.ensure_id(self.scan_id)
        self.session_written_cards.append(card)
        if self._save_card is not None:
            self._save_card(card)
        return {"ok": True, "card_id": card.card_id, "subject": card.subject}
