"""Tile governance — access policies, approval workflows, compliance rules, and audit trail."""
import time
import hashlib
from dataclasses import dataclass, field
from typing import Optional, Callable
from enum import Enum
from collections import defaultdict

class GovernanceAction(Enum):
    CREATE = "create"
    UPDATE = "update"
    DELETE = "delete"
    PUBLISH = "publish"
    ARCHIVE = "archive"
    MERGE = "merge"
    SPLIT = "split"
    PIN = "pin"

class RuleEffect(Enum):
    ALLOW = "allow"
    DENY = "deny"
    REQUIRE_APPROVAL = "require_approval"
    LOG = "log"

class ApprovalStatus(Enum):
    PENDING = "pending"
    APPROVED = "approved"
    REJECTED = "rejected"
    EXPIRED = "expired"
    CANCELLED = "cancelled"

@dataclass
class GovernanceRule:
    id: str
    name: str
    action: GovernanceAction
    effect: RuleEffect
    condition: str = ""  # eval expression
    scope: str = ""  # domain, room, or * 
    priority: int = 0
    created_by: str = ""
    active: bool = True

@dataclass
class ApprovalRequest:
    id: str
    tile_id: str
    action: GovernanceAction
    requester: str
    reason: str = ""
    status: ApprovalStatus = ApprovalStatus.PENDING
    approver: str = ""
    approver_reason: str = ""
    created_at: float = field(default_factory=time.time)
    resolved_at: float = 0.0
    expires_at: float = 0.0

@dataclass
class AuditEntry:
    timestamp: float
    actor: str
    action: str
    tile_id: str = ""
    result: str = ""
    details: dict = field(default_factory=dict)

class TileGovernance:
    def __init__(self):
        self._rules: list[GovernanceRule] = []
        self._approvals: dict[str, ApprovalRequest] = {}
        self._audit_trail: list[AuditEntry] = []
        self._handlers: dict[str, Callable] = {}
        self._rule_counter = 0
        self._approval_counter = 0

    def add_rule(self, name: str, action: str, effect: str, condition: str = "",
                 scope: str = "*", priority: int = 0, created_by: str = "") -> GovernanceRule:
        self._rule_counter += 1
        rid = f"rule-{self._rule_counter}"
        rule = GovernanceRule(id=rid, name=name, action=GovernanceAction(action),
                             effect=RuleEffect(effect), condition=condition,
                             scope=scope, priority=priority, created_by=created_by)
        self._rules.append(rule)
        self._rules.sort(key=lambda r: r.priority, reverse=True)
        return rule

    def evaluate(self, action: str, actor: str, tile: dict = None, scope: str = "") -> dict:
        tile = tile or {}
        ctx = {"actor": actor, "action": action, "scope": scope,
               "domain": tile.get("domain", ""), "room": tile.get("room", ""),
               "confidence": tile.get("confidence", 0), "tags": tile.get("tags", [])}
        for rule in self._rules:
            if not rule.active:
                continue
            if rule.action != GovernanceAction(action):
                continue
            if rule.scope != "*" and rule.scope != scope and rule.scope != tile.get("domain", ""):
                continue
            if rule.condition:
                try:
                    if not eval(rule.condition, {"__builtins__": {}}, ctx):
                        continue
                except:
                    continue
            # Rule matched
            if rule.effect == RuleEffect.DENY:
                self._audit(actor, action, tile.get("id", ""), "denied", {"rule": rule.name})
                return {"allowed": False, "effect": "denied", "rule": rule.name}
            elif rule.effect == RuleEffect.REQUIRE_APPROVAL:
                self._audit(actor, action, tile.get("id", ""), "requires_approval", {"rule": rule.name})
                return {"allowed": False, "effect": "requires_approval", "rule": rule.name}
            elif rule.effect == RuleEffect.ALLOW:
                self._audit(actor, action, tile.get("id", ""), "allowed", {"rule": rule.name})
                return {"allowed": True, "effect": "allowed", "rule": rule.name}
            elif rule.effect == RuleEffect.LOG:
                self._audit(actor, action, tile.get("id", ""), "logged", {"rule": rule.name})
        # Default: allow if no rules matched
        return {"allowed": True, "effect": "default_allow"}

    def request_approval(self, tile_id: str, action: str, requester: str,
                         reason: str = "", duration: float = 86400) -> ApprovalRequest:
        self._approval_counter += 1
        aid = f"apr-{self._approval_counter}"
        req = ApprovalRequest(id=aid, tile_id=tile_id, action=GovernanceAction(action),
                             requester=requester, reason=reason,
                             expires_at=time.time() + duration if duration > 0 else 0.0)
        self._approvals[aid] = req
        self._audit(requester, f"approval_request:{action}", tile_id, "pending")
        return req

    def resolve_approval(self, approval_id: str, approver: str, approved: bool,
                         reason: str = "") -> bool:
        req = self._approvals.get(approval_id)
        if not req or req.status != ApprovalStatus.PENDING:
            return False
        req.status = ApprovalStatus.APPROVED if approved else ApprovalStatus.REJECTED
        req.approver = approver
        req.approver_reason = reason
        req.resolved_at = time.time()
        self._audit(approver, f"approval:{req.status.value}", req.tile_id,
                   req.status.value, {"approval_id": approval_id})
        return True

    def pending_approvals(self, limit: int = 20) -> list[ApprovalRequest]:
        pending = [r for r in self._approvals.values() if r.status == ApprovalStatus.PENDING]
        return sorted(pending, key=lambda r: r.created_at)[:limit]

    def expire_approvals(self) -> int:
        now = time.time()
        expired = 0
        for req in self._approvals.values():
            if req.status == ApprovalStatus.PENDING and req.expires_at > 0 and now > req.expires_at:
                req.status = ApprovalStatus.EXPIRED
                expired += 1
        return expired

    def audit_log(self, actor: str = "", action: str = "", limit: int = 50) -> list[AuditEntry]:
        entries = self._audit_trail
        if actor:
            entries = [e for e in entries if e.actor == actor]
        if action:
            entries = [e for e in entries if action in e.action]
        return list(reversed(entries))[:limit]

    def _audit(self, actor: str, action: str, tile_id: str, result: str, details: dict = None):
        entry = AuditEntry(timestamp=time.time(), actor=actor, action=action,
                          tile_id=tile_id, result=result, details=details or {})
        self._audit_trail.append(entry)
        if len(self._audit_trail) > 5000:
            self._audit_trail = self._audit_trail[-5000:]

    def compliance_score(self, scope: str = "") -> float:
        recent = [e for e in self._audit_trail if time.time() - e.timestamp < 86400]
        if not recent:
            return 1.0
        denied = sum(1 for e in recent if e.result in ("denied", "rejected"))
        return 1.0 - (denied / len(recent))

    def rules_for_action(self, action: str) -> list[GovernanceRule]:
        return [r for r in self._rules if r.action == GovernanceAction(action) and r.active]

    @property
    def stats(self) -> dict:
        return {"rules": len(self._rules), "active_rules": sum(1 for r in self._rules if r.active),
                "approvals": len(self._approvals),
                "pending_approvals": sum(1 for r in self._approvals.values() if r.status == ApprovalStatus.PENDING),
                "audit_entries": len(self._audit_trail),
                "compliance_24h": round(self.compliance_score(), 3)}
