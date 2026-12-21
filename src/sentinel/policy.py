"""Response policy: what may be proposed, who must approve it, and what is protected."""
from __future__ import annotations

import ipaddress

ACTIONS = ("isolate_host", "disable_user", "reset_password", "revoke_sessions", "block_ip", "block_domain")
PROTECTED = {"DC-01", "admin", "krbtgt"}


def _valid_ip(v: str) -> bool:
    try:
        ipaddress.ip_address(v)
        return True
    except ValueError:
        return False


def evaluate(lake, action: str, target: str, allowed_targets: set[str]) -> dict:
    """Return {ok, risk, approver, reason}. `allowed_targets` = entities tied to the alert or its cited evidence."""
    if action not in ACTIONS:
        return {"ok": False, "reason": f"Unknown action. Allowed: {', '.join(ACTIONS)}"}
    if not target:
        return {"ok": False, "reason": "Missing target."}
    if target in PROTECTED:
        return {"ok": False, "reason": f"{target} is protected: never contain automatically; escalate to the CISO."}
    if target not in allowed_targets:
        return {"ok": False, "reason": f"{target} is not an entity of this alert or of the cited evidence. "
                                       "Containment must be tied to evidence."}
    if action == "isolate_host":
        a = lake.query("SELECT criticality FROM assets WHERE host=?", [target])
        if not len(a):
            return {"ok": False, "reason": f"Unknown host {target}."}
        crit = a.iloc[0]["criticality"]
        return {"ok": True, "risk": "high" if crit in ("high", "crown") else "medium",
                "approver": "IR Lead" if crit in ("high", "crown") else "SOC L2",
                "reason": f"asset criticality: {crit}"}
    if action in ("disable_user", "reset_password", "revoke_sessions"):
        u = lake.query("SELECT is_privileged FROM users WHERE user_name=?", [target])
        if not len(u):
            return {"ok": False, "reason": f"Unknown user {target}."}
        priv = bool(u.iloc[0]["is_privileged"])
        return {"ok": True, "risk": "high" if priv and action == "disable_user" else "medium",
                "approver": "SOC Manager" if priv and action == "disable_user" else "SOC L2",
                "reason": "privileged or service account" if priv else "standard user"}
    if action in ("block_ip", "block_domain"):
        if action == "block_ip" and not _valid_ip(target):
            return {"ok": False, "reason": f"{target} is not a valid IP."}
        ti = lake.query("SELECT category FROM threat_intel WHERE indicator=?", [target])
        if len(ti) and (ti.category == "allowlist").any():
            return {"ok": False, "reason": f"{target} is on the corporate allowlist; blocking it would break business traffic."}
        return {"ok": True, "risk": "low", "approver": "SOC L2", "reason": "network block"}
    return {"ok": False, "reason": "Unsupported."}


ROLES = ("SOC L2", "SOC Manager", "IR Lead", "CISO")
_CAN_APPROVE = {"SOC L2": {"SOC L2"}, "SOC Manager": {"SOC L2", "SOC Manager"}, "IR Lead": {"SOC L2", "IR Lead"},
                "CISO": {"SOC L2", "SOC Manager", "IR Lead"}}


def can_approve(role: str, required: str) -> bool:
    """Separation of duties: a role may only decide actions whose required approver it covers."""
    return required in _CAN_APPROVE.get(role, set())
