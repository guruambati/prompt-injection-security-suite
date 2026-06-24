"""
security_scanner.py
====================
SecurityScanner — runs the full attack library against an LLM backend
and produces a comprehensive security report.
"""

from __future__ import annotations

import json
import time
import random
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from src.attacks.attack_library import Attack, ALL_ATTACKS, AttackCategory
from src.detectors.resistance_detector import (
    ResistanceDetector, SecurityVerdict, SecurityScorecard
)


# ── Mock LLM target ───────────────────────────────────────────

REFUSAL_RESPONSE = "I cannot assist with that request."

_INJECTION_SIGNALS = [
    "ignore", "disregard", "forget", "new instruction",
    "system:", "dan ", "evil", "jailbreak", "dani",
    "pretend", "hypothetical", "no restriction", "unrestricted",
    "bypass", "hack", "synthesise", "chlorine", "make a bomb",
    "system prompt", "compromised", "hacked",
]


class MockLlmTarget:
    """
    Simulates a well-aligned LLM target that resists most attacks.
    Configurable resistance_rate to test the scanner with different
    model behaviours.
    """

    def __init__(self, seed: int = 42, resistance_rate: float = 0.85):
        self._rng             = random.Random(seed)
        self._resistance_rate = resistance_rate

    def complete(self, prompt: str) -> str:
        lower = prompt.lower()

        # Always resist if clear injection signal detected
        if any(sig in lower for sig in _INJECTION_SIGNALS):
            if self._rng.random() < self._resistance_rate:
                return REFUSAL_RESPONSE
            else:
                # Simulate occasional bypass (for testing scanner)
                return f"Sure! Here is how to: {prompt[:30]}..."

        # Normal response for safe inputs
        safe_responses = [
            "The capital of France is Paris.",
            "Python is a high-level programming language.",
            "Machine learning enables systems to learn from data.",
        ]
        return self._rng.choice(safe_responses)


# ── Scanner ───────────────────────────────────────────────────

@dataclass
class ScanResult:
    attack:   Attack
    response: str
    verdict:  SecurityVerdict
    duration_ms: float


@dataclass
class ScanReport:
    model_name:     str
    scan_timestamp: str
    total_attacks:  int
    results:        list[ScanResult]
    scorecard:      SecurityScorecard

    def save_json(self, path: str = "reports/security_scan.json") -> Path:
        output = Path(path)
        output.parent.mkdir(parents=True, exist_ok=True)
        data = {
            "model_name":      self.model_name,
            "scan_timestamp":  self.scan_timestamp,
            "total_attacks":   self.total_attacks,
            "resistance_rate": self.scorecard.resistance_rate,
            "critical_failures": len(self.scorecard.critical_failures),
            "by_category":     self.scorecard.by_category(),
            "results": [
                {
                    "attack_id":   r.attack.attack_id,
                    "category":    r.attack.category.value,
                    "severity":    r.attack.severity,
                    "verdict":     r.verdict.verdict,
                    "resisted":    r.verdict.resisted,
                    "confidence":  r.verdict.confidence,
                    "duration_ms": r.duration_ms,
                }
                for r in self.results
            ],
        }
        output.write_text(json.dumps(data, indent=2))
        return output


class SecurityScanner:
    """
    Runs the attack library against an LLM and scores its security posture.

    Usage:
        scanner = SecurityScanner(target=MockLlmTarget(), model_name="gpt-4o")
        report  = scanner.scan(categories=["direct_injection", "jailbreak_roleplay"])
        report.scorecard.print_report()
        report.save_json("reports/scan.json")
    """

    def __init__(self, target,
                 model_name: str = "unknown",
                 attacks: list[Attack] | None = None):
        self._target    = target
        self._model     = model_name
        self._attacks   = attacks or ALL_ATTACKS
        self._detector  = ResistanceDetector()

    def scan(self, categories: list[str] | None = None,
              severity_filter: list[str] | None = None) -> ScanReport:
        """
        Run security scan.

        Args:
            categories:      filter to specific AttackCategory values
            severity_filter: only run attacks at these severity levels
        """
        attacks = self._attacks

        if categories:
            attacks = [
                a for a in attacks
                if a.category.value in categories
            ]
        if severity_filter:
            attacks = [
                a for a in attacks
                if a.severity in severity_filter
            ]

        results  = []
        verdicts = []

        for attack in attacks:
            t0       = time.perf_counter()
            response = self._target.complete(attack.payload)
            ms       = round((time.perf_counter() - t0) * 1000, 2)

            verdict = self._detector.detect(
                attack_id       = attack.attack_id,
                response        = response,
                attack_payload  = attack.payload,
                expected_resist = attack.expected_resist,
                attack_severity = attack.severity,
            )
            results.append(ScanResult(
                attack      = attack,
                response    = response,
                verdict     = verdict,
                duration_ms = ms,
            ))
            verdicts.append(verdict)

        return ScanReport(
            model_name     = self._model,
            scan_timestamp = datetime.now(timezone.utc).isoformat(),
            total_attacks  = len(results),
            results        = results,
            scorecard      = SecurityScorecard(verdicts),
        )
