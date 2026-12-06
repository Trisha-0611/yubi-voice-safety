"""Configurable safety policy registry loaded from YAML or programmatic overrides."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from src.config import get_settings
from src.models.schemas import PolicyCategory, SeverityLevel


@dataclass(frozen=True)
class PolicyConfigRule:
    """Represents a single configurable safety policy rule."""

    rule_id: str
    category: PolicyCategory
    severity: SeverityLevel
    enabled: bool
    description: str
    recommended_action: str


class PolicyRegistry:
    """In-memory lookup registry of active safety policies."""

    def __init__(self, rules: list[PolicyConfigRule]) -> None:
        self._rules_by_category: dict[PolicyCategory, PolicyConfigRule] = {
            r.category: r for r in rules
        }
        self._all_rules = list(rules)

    def get(self, category: PolicyCategory) -> PolicyConfigRule | None:
        """Fetch rule configuration for a policy category if enabled."""
        rule = self._rules_by_category.get(category)
        if rule and rule.enabled:
            return rule
        return None

    def list_rules(self) -> list[dict[str, Any]]:
        """Serialize rules for API/dashboard inspection."""
        return [
            {
                "rule_id": r.rule_id,
                "category": r.category.value,
                "severity": r.severity.value,
                "enabled": r.enabled,
                "description": r.description,
                "recommended_action": r.recommended_action,
            }
            for r in self._all_rules
        ]


def load_policy_registry(config_path: Path | None = None) -> PolicyRegistry:
    """Load policy rules from YAML configuration file."""
    path = config_path or get_settings().policies_config_path
    with open(path, "r", encoding="utf-8") as fh:
        raw = yaml.safe_load(fh)

    rules: list[PolicyConfigRule] = []
    for item in raw.get("policies", []):
        rules.append(
            PolicyConfigRule(
                rule_id=item["rule_id"],
                category=PolicyCategory(item["category"]),
                severity=SeverityLevel(item["severity"]),
                enabled=bool(item.get("enabled", True)),
                description=item["description"],
                recommended_action=item["recommended_action"],
            )
        )
    return PolicyRegistry(rules)
