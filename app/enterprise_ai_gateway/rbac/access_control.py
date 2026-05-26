from __future__ import annotations

from dataclasses import dataclass

from enterprise_ai_gateway.config_loader import load_json_config


@dataclass(frozen=True)
class AccessDecision:
    allowed: bool
    reason: str
    required_permission: str


class RBACPolicy:
    def __init__(self) -> None:
        policy = load_json_config("roles.json")
        self.roles: dict[str, list[str]] = policy["roles"]
        self.use_case_permissions: dict[str, str] = policy["use_case_permissions"]

    def validate(self, role: str, use_case: str) -> AccessDecision:
        required_permission = self.use_case_permissions.get(use_case, "unknown")
        permissions = set(self.roles.get(role, []))

        if role not in self.roles:
            return AccessDecision(False, f"Unknown role '{role}'", required_permission)

        if required_permission == "unknown":
            return AccessDecision(False, f"Unknown use case '{use_case}'", required_permission)

        if "all" in permissions or required_permission in permissions:
            return AccessDecision(True, "Role is authorized for requested AI use case", required_permission)

        return AccessDecision(
            False,
            f"Role '{role}' lacks permission '{required_permission}'",
            required_permission,
        )

