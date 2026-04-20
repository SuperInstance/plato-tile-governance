"""Tile quality governance and promotion pipeline."""
import time
from dataclasses import dataclass, field
from enum import Enum

class ReviewStatus(Enum):
    PENDING = "pending"
    APPROVED = "approved"
    REJECTED = "rejected"
    ESCALATED = "escalated"

@dataclass
class QualityGate:
    name: str
    check_fn: str  # reference name
    required: bool = True
    weight: float = 1.0

@dataclass
class ReviewEntry:
    tile_id: str
    status: ReviewStatus = ReviewStatus.PENDING
    reviewer: str = ""
    score: float = 0.0
    notes: str = ""
    created_at: float = field(default_factory=time.time)
    reviewed_at: float = 0.0

class TileGovernance:
    def __init__(self, approval_threshold: float = 0.7, auto_approve: float = 0.95):
        self.approval_threshold = approval_threshold
        self.auto_approve = auto_approve
        self._queue: list[ReviewEntry] = []
        self._history: list[ReviewEntry] = []
        self._gates: list[QualityGate] = [
            QualityGate("confidence", "check_confidence", True, 0.25),
            QualityGate("content_quality", "check_content", True, 0.25),
            QualityGate("domain_match", "check_domain", True, 0.20),
            QualityGate("freshness", "check_freshness", False, 0.15),
            QualityGate("uniqueness", "check_uniqueness", True, 0.15),
        ]

    def submit(self, tile_id: str, confidence: float = 0.5, content: str = "",
               domain: str = "") -> ReviewEntry:
        entry = ReviewEntry(tile_id=tile_id)
        score = self._evaluate(confidence, content, domain)
        entry.score = score
        if score >= self.auto_approve:
            entry.status = ReviewStatus.APPROVED
            entry.notes = f"Auto-approved (score={score:.2f})"
            self._history.append(entry)
        elif score >= self.approval_threshold:
            entry.status = ReviewStatus.PENDING
            self._queue.append(entry)
        else:
            entry.status = ReviewStatus.REJECTED
            entry.notes = f"Below threshold (score={score:.2f})"
            self._history.append(entry)
        return entry

    def _evaluate(self, confidence: float, content: str, domain: str) -> float:
        conf_score = min(1.0, confidence)
        content_score = min(1.0, len(content) / 100) if content else 0.0
        domain_score = 1.0 if domain else 0.0
        return conf_score * 0.4 + content_score * 0.3 + domain_score * 0.3

    def review(self, tile_id: str, reviewer: str, approved: bool, notes: str = "") -> ReviewEntry:
        for i, entry in enumerate(self._queue):
            if entry.tile_id == tile_id:
                entry.status = ReviewStatus.APPROVED if approved else ReviewStatus.REJECTED
                entry.reviewer = reviewer
                entry.notes = notes
                entry.reviewed_at = time.time()
                self._history.append(entry)
                return self._queue.pop(i)
        return None

    @property
    def pending_count(self) -> int:
        return len(self._queue)

    @property
    def stats(self) -> dict:
        approved = sum(1 for e in self._history if e.status == ReviewStatus.APPROVED)
        rejected = sum(1 for e in self._history if e.status == ReviewStatus.REJECTED)
        return {"pending": len(self._queue), "approved": approved,
                "rejected": rejected, "total_reviewed": len(self._history),
                "gates": len(self._gates)}
