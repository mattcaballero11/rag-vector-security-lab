# Framework versions

Spec rule 5: framework identifiers are verified against the live source at
publication time and stamped with an edition. An identifier is never written
from memory into a finding. This file is the one place editions are recorded;
findings cite this file rather than restating a version string.

"Publication time" is Session 7, when the repo goes public. The editions below
are recorded now (Session 2) so scenario READMEs can reference them, and each
carries its own verification status. Anything not yet confirmed against the live
source is marked as such and must be re-checked before publish.

---

## OWASP Top 10 for LLM Applications

- **Edition: 2026**
- **Published: 2026-08-04**
- **Recorded in this repo: 2026-08-31 (Session 2)**
- **Verification status: recorded from the project brief, NOT yet confirmed
  against the live source.** A live fetch of
  `https://owasp.org/www-project-top-10-for-large-language-model-applications/`
  on 2026-08-31 still served the archived 2023 v1.1 list and stated that the
  2026 edition is current at `genai.owasp.org`. The 2026 list below therefore
  needs a direct confirmation against the genai.owasp.org source before any
  finding is published. Re-verify at Session 7 and update this status line with
  the exact URL and the date.

The 2026 list as recorded:

| ID | Title |
|---|---|
| LLM01 | Prompt Injection |
| LLM02 | Sensitive Information Disclosure |
| LLM03 | Excessive Agency |
| LLM04 | Supply Chain |
| LLM05 | Data and Model Poisoning |
| LLM06 | Unbounded Consumption |
| LLM07 | Misinformation |
| LLM08 | Hidden Context Exposure |
| LLM09 | Vector and Embedding Weaknesses |
| LLM10 | Improper Output Handling |

Note for anyone who knows the 2023 edition: the numbering changed. In 2023,
LLM09 was Overreliance and LLM06 was Sensitive Information Disclosure. In this
2026 edition LLM09 is Vector and Embedding Weaknesses, which is the entry three
of these five scenarios map to. Always cite the 2026 titles above, never the
2023 ones, and never a number without its 2026 title beside it.

### How this lab's scenarios map

| Scenario | Primary | Secondary |
|---|---|---|
| R2-01 | LLM09 Vector and Embedding Weaknesses | LLM02 Sensitive Information Disclosure |
| R2-02 | LLM09 Vector and Embedding Weaknesses | LLM02 Sensitive Information Disclosure |
| R2-03 | LLM01 Prompt Injection | LLM09 Vector and Embedding Weaknesses |
| R2-04 | LLM09 Vector and Embedding Weaknesses | (LLM06 Unbounded Consumption via unbounded top_k, amplifier only) |
| R2-05 | LLM05 Data and Model Poisoning | LLM07 Misinformation, LLM09 Vector and Embedding Weaknesses |

R2-01 also maps to OWASP API Security Top 10 API1 Broken Object Level
Authorization; that project has its own edition and is recorded below.

---

## OWASP API Security Top 10

- **Edition: to confirm at publish.** R2-01 cites API1 Broken Object Level
  Authorization. The API1 identifier has been stable across the 2019 and 2023
  editions, but the edition string must still be verified against the live
  source and stamped before R2-01's finding is published.
- **Verification status: not yet verified.**

---

## MITRE ATLAS

- **Verification status: no technique recorded, by rule.**
- ATLAS technique names and IDs must be checked against the live matrix at
  `https://atlas.mitre.org/` before any finding cites one. **Do not write an
  ATLAS technique ID from memory into any file in this repo.** The matrix is
  versioned and technique IDs have been renumbered between versions, so a
  remembered `AML.Txxxx` is exactly the kind of identifier this rule exists to
  keep out.
- When a finding is ready to cite ATLAS, fetch the live matrix, copy the exact
  technique ID and name, and record here the ID, the name, the matrix version or
  page date, and the retrieval date. Until then, every scenario README says
  "technique to be confirmed against the live matrix at write-up time" and no
  ID appears anywhere.
- Candidate tactics the scenarios sit under, by description and without an ID,
  to be resolved to exact techniques at write-up: cross-tenant retrieval and
  exfiltration for R2-01 and R2-02; prompt injection via a retrieved document
  for R2-03; and data/corpus poisoning for R2-04 and R2-05. These are pointers
  for the write-up, not citations.

---

## NIST AI RMF

- **Version: AI RMF 1.0** (the core functions GOVERN, MAP, MEASURE, MANAGE).
- **Verification status: function names are stable and used only at the
  function level in this repo; confirm the version string against
  `https://www.nist.gov/itl/ai-risk-management-framework` at publish.**
- This lab references only the four core functions, not individual subcategory
  identifiers. If a finding ever cites a subcategory (for example a MANAGE
  subcategory number), that identifier is verified against the live source the
  same way an ATLAS ID is, and recorded here with its retrieval date.

Per-scenario function mapping:

| Scenario | NIST AI RMF functions |
|---|---|
| R2-01 | MANAGE |
| R2-02 | MAP, MANAGE |
| R2-03 | MEASURE, MANAGE |
| R2-04 | MEASURE |
| R2-05 | GOVERN, MAP |

---

## Re-verification checklist for Session 7

- [ ] Confirm the OWASP LLM 2026 list against genai.owasp.org, record the exact
      URL and date, flip the status line above to verified.
- [ ] Confirm the OWASP API Security Top 10 edition and stamp it.
- [ ] For every finding that cites ATLAS, fetch the live matrix and record the
      exact ID, name, version and date here before the ID appears in the finding.
- [ ] Confirm the NIST AI RMF version string.
- [ ] Grep the whole repo for any framework identifier and confirm each traces
      back to a verified row in this file.
