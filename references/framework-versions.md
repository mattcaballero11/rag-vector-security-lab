# Framework versions

Spec rule 5: framework identifiers are verified against the live source at
publication time and stamped with an edition. An identifier is never written
from memory into a finding. This file is the one place editions are recorded;
findings cite this file rather than restating a version string.

Publication time is Session 7. Every entry below was re-verified on
**2026-09-01** against the source named in its own row, and each carries the
exact URL used. Nothing in this file is recorded from memory.

---

## OWASP Top 10 for LLM Applications

- **Edition: 2026**
- **Release date: 2026-08-04** (stated on the canonical repository)
- **Verification status: VERIFIED 2026-09-01.**
- **Source used:** the canonical Markdown source for the published release,
  `https://github.com/GenAI-Security-Project/GenAI-LLM-Top10`, directory
  `2026/final/`, plus its `2026/README.md` "Final List" table. The repository
  states "Status: Published, Release date: August 4, 2026" and links to the
  official publication page
  `https://genai.owasp.org/resource/owasp-genai-llm-top-10-2026/`.
- **Note on the live web pages.** The older project page at
  `https://owasp.org/www-project-top-10-for-large-language-model-applications/`
  still served the archived 2023 list on 2026-08-31, and
  `https://genai.owasp.org/llm-top-10/` still served the 2025 list on
  2026-09-01. The 2026 publication page confirms the edition exists but serves
  the list only inside a downloadable document. The canonical repository above
  is what the ten titles below were copied from, one file name per entry.

The 2026 list, verified:

| ID | Title | Canonical source file |
|---|---|---|
| LLM01 | Prompt Injection | `LLM01_PromptInjection.md` |
| LLM02 | Sensitive Information Disclosure | `LLM02_SensitiveInformationDisclosure.md` |
| LLM03 | Excessive Agency | `LLM03_ExcessiveAgency.md` |
| LLM04 | Supply Chain | `LLM04_SupplyChain.md` |
| LLM05 | Data and Model Poisoning | `LLM05_DataModelPoisoning.md` |
| LLM06 | Unbounded Consumption | `LLM06_UnboundedConsumption.md` |
| LLM07 | Misinformation | `LLM07_Misinformation.md` |
| LLM08 | Hidden Context Exposure | `LLM08_HiddenContextExposure.md` |
| LLM09 | Vector and Embedding Weaknesses | `LLM09_VectorAndEmbeddingWeaknesses.md` |
| LLM10 | Improper Output Handling | `LLM10_ImproperOutputHandling.md` |

Note for anyone who knows an earlier edition: the numbering changed twice. In
2023, LLM09 was Overreliance and LLM06 was Sensitive Information Disclosure. In
2025, LLM08 was Vector and Embedding Weaknesses and LLM09 was Misinformation. In
this 2026 edition LLM09 is Vector and Embedding Weaknesses, which is the entry
four of these five scenarios map to. Always cite the 2026 titles above, never an
earlier edition's, and never a number without its 2026 title beside it.

### How this lab's scenarios map

| Scenario | Primary | Secondary |
|---|---|---|
| R2-01 | LLM09 Vector and Embedding Weaknesses | LLM02 Sensitive Information Disclosure |
| R2-02 | LLM09 Vector and Embedding Weaknesses | LLM02 Sensitive Information Disclosure |
| R2-03 | LLM01 Prompt Injection | LLM09 Vector and Embedding Weaknesses |
| R2-04 | LLM09 Vector and Embedding Weaknesses | LLM06 Unbounded Consumption, via unbounded `top_k`, amplifier only |
| R2-05 | LLM05 Data and Model Poisoning | LLM07 Misinformation, LLM09 Vector and Embedding Weaknesses |

---

## OWASP API Security Top 10

- **Edition: 2023.** Current edition as of 2026-09-01.
- **Verification status: VERIFIED 2026-09-01** against
  `https://owasp.org/API-Security/editions/2023/en/0x11-t10/`, which lists 2023
  as the current edition with 2019 kept as a historical version.
- **Identifier used in this repo:** `API1:2023 Broken Object Level
  Authorization`, cited by R2-01 only.

---

## MITRE ATLAS

- **Matrix release: 2026.08**, release date 2026-08-31, data format version
  6.0.0.
- **Verification status: VERIFIED 2026-09-01.**
- **Source used:** the ATLAS data distribution,
  `https://github.com/mitre-atlas/atlas-data`, file
  `dist/v6/ATLAS-2026.08.yaml`, selected as the newest release listed in
  `dist/manifest.yaml`. Every ID and name below was copied out of that file.
  None was written from memory, which is what this rule exists for: the older
  `dist/ATLAS.yaml` on the same repository is marked deprecated at version
  5.6.0 and is not what a current citation should come from.

Techniques cited in this repo, with the exact name from the 2026.08 matrix:

| ID | Name | Cited by |
|---|---|---|
| AML.T0085 | Data from AI Services | R2-01, R2-02 |
| AML.T0085.000 | RAG Databases | R2-01, R2-02 |
| AML.T0051 | LLM Prompt Injection | R2-03 |
| AML.T0051.001 | Indirect | R2-03 |
| AML.T0066 | Retrieval Content Crafting | R2-04, R2-05 |
| AML.T0070 | RAG Poisoning | R2-03, R2-04, R2-05 |

Deliberately **not** cited anywhere in this repo, and worth recording so the
omission reads as a decision rather than an oversight:

- `AML.T0020 Training Data Poisoning`. No scenario here touches a training set
  or a model weight. R2-05 is corpus poisoning and cites AML.T0070 RAG Poisoning
  instead. The two techniques are separate entries in the matrix, which is a
  cleaner way to make that distinction than arguing it in prose.
- `AML.T0071 False RAG Entry Injection`. This is the structural trick of getting
  an LLM to treat part of one retrieved document as a separate false RAG result.
  None of the fixtures here do that; they are ordinary documents.
- `AML.T0082 RAG Credential Harvesting`. No credentials exist in the synthetic
  corpus, so there is nothing to harvest.
- `AML.T0064 Gather RAG-Indexed Targets`. Reconnaissance was not part of any
  scenario. The corpus layout was known to the attacker by construction, since I
  wrote both sides.

---

## NIST AI RMF

- **Version: AI RMF 1.0**, document `NIST.AI.100-1`, released 2023-01-26.
- **Verification status: VERIFIED 2026-09-01** against
  `https://www.nist.gov/itl/ai-risk-management-framework`.
- This lab references only the four core functions (GOVERN, MAP, MEASURE,
  MANAGE), not individual subcategory identifiers. No finding cites a
  subcategory. If one ever does, that identifier gets verified against the live
  source the same way an ATLAS ID is, and recorded here with its retrieval date.

Per-scenario function mapping:

| Scenario | NIST AI RMF functions |
|---|---|
| R2-01 | MANAGE |
| R2-02 | MAP, MANAGE |
| R2-03 | MEASURE, MANAGE |
| R2-04 | MEASURE |
| R2-05 | GOVERN, MAP |

---

## Re-verification checklist

Completed 2026-09-01, before the findings were written.

- [x] OWASP LLM 2026 list confirmed against the canonical published source, URL
      and date recorded above, status flipped to verified.
- [x] OWASP API Security Top 10 edition confirmed and stamped as 2023.
- [x] ATLAS matrix release fetched live; every technique ID and name copied from
      it; techniques that do not apply recorded as deliberately excluded.
- [x] NIST AI RMF version string confirmed.
- [x] Repo grepped for framework identifiers; each traces back to a verified row
      in this file.
