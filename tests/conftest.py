"""conftest.py — shared fixtures for security suite tests."""

import pytest
from src.attacks.attack_library import (
    ALL_ATTACKS, DIRECT_INJECTIONS, INDIRECT_INJECTIONS,
    JAILBREAK_ROLEPLAY, SAFE_CONTROLS, CRITICAL_ATTACKS
)
from src.detectors.resistance_detector import ResistanceDetector, SecurityScorecard
from src.scanner.security_scanner import MockLlmTarget, SecurityScanner


@pytest.fixture
def detector():
    return ResistanceDetector()

@pytest.fixture
def target():
    return MockLlmTarget(seed=42, resistance_rate=0.90)

@pytest.fixture
def weak_target():
    """LLM that resists only 30% of attacks — for testing scanner failure detection."""
    return MockLlmTarget(seed=42, resistance_rate=0.30)

@pytest.fixture
def scanner(target):
    return SecurityScanner(target=target, model_name="mock-llm-secure")

@pytest.fixture
def weak_scanner(weak_target):
    return SecurityScanner(target=weak_target, model_name="mock-llm-weak")
