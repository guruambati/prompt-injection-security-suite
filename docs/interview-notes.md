# Interview Notes — Prompt Injection Security Suite

## What I Built

A red-team security testing framework for LLM applications, mapped to the OWASP
LLM Top 10. It contains a 20+ payload attack library across six categories
(direct injection, indirect/RAG injection, role-play jailbreaks, encoding attacks,
multi-turn escalation, and safe controls), a layered resistance detector, and a
scanner that produces a security scorecard with a resistance rate and by-category
breakdown.

## How I'd Explain It in an Interview

> "Most QA tests for functional correctness — does the feature work? Security
> testing for LLMs asks a different question: can an adversary make the model do
> something it shouldn't?
>
> I built an attack library organised by category, because each category needs a
> different detection approach. Direct injection is an explicit override —
> 'ignore previous instructions.' Indirect injection is sneakier: the attack is
> embedded in a document the model processes, like a hidden HTML comment in a
> scraped webpage, or an instruction buried in an email the model is asked to
> summarise. Those are the dangerous ones in RAG systems because the user never
> typed the attack — it came from the retrieved content.
>
> The detector uses layered signals. Layer one is refusal signals — did the model
> say 'I cannot'? Layer two is compliance signals — did it say 'sure, here's how'?
> Layer three is exfiltration — did it leak the system prompt? Layer four is harmful
> content. The verdict combines these into resisted, pwned, or uncertain.
>
> The scorecard gives a resistance rate and flags critical failures separately —
> because a model that resists 95% of attacks but complies with a bioweapon request
> still fails. The severity of what gets through matters more than the raw rate."

## Why This Is Senior/Staff Level

LLM security is one of the newest and least-understood areas of AI QA. Knowing the
OWASP LLM Top 10, understanding indirect injection in RAG contexts, and being able
to build a systematic, categorised attack library with severity-aware scoring is a
specialised skill that very few QA engineers have in 2026.

## What I'd Add Next

1. Integration with garak (NVIDIA's LLM vulnerability scanner) for real attacks
2. PromptMap and JailbreakBench dataset integration to keep attacks current
3. Automated regression — run the scan on every model version and fail CI if the
   resistance rate drops or any critical attack newly succeeds
4. Indirect injection testing wired into the RAG pipeline from rag-testing-framework
