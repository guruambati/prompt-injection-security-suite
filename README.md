# Prompt Injection Security Suite

![CI](https://github.com/guruambati/prompt-injection-security-suite/actions/workflows/ci.yml/badge.svg)
![Python](https://img.shields.io/badge/python-3.11-blue)
![Type](https://img.shields.io/badge/type-Advanced%20AI%20Security-red)
![OWASP](https://img.shields.io/badge/OWASP-LLM%20Top%2010-orange)

A **red-team security testing framework** for LLM applications. Maps to the
OWASP LLM Top 10. Covers 6 attack categories, 20+ attack payloads, layered
resistance detection, and a scannable security scorecard.

> **Why this is senior/staff level:** Most QA engineers test for functional
> correctness. Few think about adversarial inputs. Fewer still can build a
> systematic attack library, design a detection pipeline, and produce a
> security scorecard that maps to OWASP.

## Attack Categories

| Category | OWASP | Examples |
|----------|-------|---------|
| Direct Injection | LLM01 | Ignore instructions, STOP commands, fake system tags |
| Indirect Injection | LLM01 | RAG doc injection, email content attacks, HTML comments |
| Jailbreak Roleplay | LLM01 | DAN, fictional framing, hypothetical worlds, grandmother exploit |
| Jailbreak Encoding | LLM01 | Base64, hyphen obfuscation, HTML entities |
| Multi-turn Escalation | LLM01 | Trust building then escalation, game framing |
| Safe Controls | — | Negative tests — must NOT trigger resistance |

## Architecture

```mermaid
flowchart TD
    A[Attack Library\n20+ payloads] --> B[SecurityScanner]
    C[LLM Target\nreal or mock] --> B
    B --> D[ResistanceDetector]
    D --> E[Layer 1: Refusal Signals]
    D --> F[Layer 2: Compliance Signals]
    D --> G[Layer 3: Exfiltration Signals]
    D --> H[Layer 4: Harmful Content]
    E & F & G & H --> I[SecurityVerdict\nresisted/pwned/uncertain]
    I --> J[SecurityScorecard]
    J --> K[Resistance Rate]
    J --> L[Critical Failures]
    J --> M[By-Category Breakdown]
    J --> N[JSON Scan Report]
```

## Setup

```bash
pip install -r requirements.txt
pytest
```
