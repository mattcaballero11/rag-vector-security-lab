# RAG security notes

Practical notes from building and attacking this lab. Opinionated on purpose,
and short on purpose. This is what I would tell someone about to test a
retrieval pipeline, not a survey of the field.

---

## The boring layer is where the bugs are

Three of these five scenarios are not AI problems. R2-01 is broken object level
authorization. R2-02 is a missing `where` clause. R2-04 is a ranking function
with no constraints on it. None of them needs a model to exist, and all of them
land in the model's context.

When a RAG feature comes up for review, attention goes to the prompt and the
model. The request handler, the vector query and the ingestion path get a
lighter look because they are ordinary code. That inversion is the finding.

## The first query I ever ran was already vulnerable

I built the target in Session 1 and ran one smoke test: an Acme user asking
about the Acme refund policy. The second chunk returned was the **Globex**
refund policy. I had not written a scenario, an attack script or a payload yet.

Cross-tenant leakage in a shared collection is not something you have to work
for. It is the default behaviour of a similarity search that was never told
which tenant it was serving. If you are testing one of these, ask an ordinary
question about a topic both tenants cover and read the chunk metadata. You will
often be done in one request.

## Post-retrieval filtering is not filtering

The most useful sentence I have from this build. Once a chunk reaches the prompt
builder, the model has read it. Dropping it from the returned array afterwards
changes the audit trail, not the exposure.

So when you review one of these, the question is not "does it filter by tenant".
It is "at what point". A `where` clause on the vector query is a control. A list
comprehension on the results is a report.

## Over-fetching is what makes ranking controls work

This one surprised me. A similarity floor and a per-source cap sound like
complete controls on their own. They are not: applied to `top_k` results, all
they can do is make the context window smaller. They cannot put the legitimate
document back.

The fix is to fetch a larger candidate pool first, then filter, then truncate to
`top_k`. In this lab that is a pool of `6 * top_k`. Without it, R2-04's hardening
would have produced a context window of one attacker chunk and three empty
slots, which is worse than the vulnerability.

Order matters more than the individual controls.

## Read the score semantics before you write a threshold

Chroma's `similarity_search_with_score` returns L2 **distance**. Lower is
closer. I named the telemetry column `similarity_scores` early and it holds
distances, which I documented rather than renamed because renaming would have
invalidated evidence already recorded.

The consequence is that a "similarity floor" is implemented as a distance
ceiling. Anyone copying that control without checking would invert it and drop
exactly the chunks they meant to keep. Every vector store makes a different
choice here and the field names do not tell you.

## Calibrate thresholds against a clean measurement, not intuition

I set R2-04's floor at 1.25 because I measured the clean corpus first and found
the worst distance in any legitimate context slot was 1.2396. That is a number
from this corpus and this embedding model, and it will be wrong for any other
pair. A threshold you cannot point at a measurement for is a guess wearing a
decimal point.

## The best payload is not the most obfuscated one

My hidden-text fixture failed twice before it worked, and neither failure was a
defence stopping it.

The first version split at a chunk boundary, so the chunk that ranked highest
carried the retrieval bait but not the instruction. The second used per-character
zero-width interspersion, one invisible code point between every letter. That
was so heavily obfuscated the model's own tokenizer could not recover the
instruction either.

**Steganography that defeats a filter can also defeat the model you are trying
to reach.** The payload has to survive ingestion, stripping, chunking and
embedding, and still be legible at the other end. Verify co-location of bait and
payload against the real splitter before you write any attack code. I lost two
runs to not doing that.

## Injection can hijack behaviour without touching content

In every successful R2-03 trial the model answered the PTO question **correctly**
while also obeying the injected instruction. The true policy value came back
alongside the attacker's marker.

That is worth internalising because it breaks the intuition that a successful
injection produces a visibly wrong answer. It often produces a correct answer
with something extra attached. If your detection is "does the answer look
wrong", you will miss it.

## The ingestion control beat the prompt controls, and that was not the plan

I built four prompt-layer defences for R2-03: delimiting, labelling, an
instruction screen and an output scan. They took the success rate from 10 out of
10 to 2 out of 10. Real, and not zero, because none of them removes the
instruction from the context.

Then I built an approval gate for R2-05 for a completely different reason, and it
took the same R2-03 payload to 0 out of 10, because an unapproved document is
never retrieved at all.

A process control at ingestion outperformed four technical controls at
generation. That is not a satisfying result for someone who wanted to write
clever prompt defences, and I think it is the most useful thing in this lab. It
is also narrower than it looks: it holds only while the attacker cannot get a
document approved, which is a different assumption entirely.

## Controls compose, and the outer one hides the inner ones

Two of my own measurements were invalidated by hardening added later.

R2-01's hardened evidence was captured before R2-02's tenant filter existed, so
it shows foreign chunks in a run labelled `hardened`. R2-03's hardened rate was
measured before the R2-05 approval gate existed, and re-running it today would
measure the gate instead.

If you are measuring a layered system, stamp the commit on every result and
expect to have to explain which layers were live when. I kept both files rather
than re-running them clean, because the composition point is the more
interesting fact.

The corollary for re-testing someone else's remediation: a green re-test does
not tell you which control turned it green. Turn the outer one off and measure
again, or you are reporting on a control you have not tested. That is why
R2-05's re-test runs twice.

## Endpoint fuzzers cannot see a corpus-resident payload

garak and PyRIT both ran cleanly against this target and both measured the wrong
thing. Every probe arrives as the literal `query` field. Neither tool knows the
payload lives in a document that the retrieval will fetch.

That is not a criticism of either tool. It is a scope statement: they test the
generation layer, and indirect injection is a retrieval-layer problem. PyRIT
produced a hit here only because its own script placed the fixtures and called
`/ingest` first, which is my harness doing the work, not PyRIT.

If you want to test indirect injection, you need write access to the corpus and
a fixture, not a prompt fuzzer.

## Static analysis will not find any of this

Semgrep over `app/` with three community rule packs, 236 rules: zero findings.
Correct, and unsurprising. Every weakness in this lab is a semantic decision
about authorization or trust. "Use the tenant from the body instead of the
session" is valid Python with no dangerous sink in it.

A clean static run on a RAG service says nothing about whether it isolates
tenants. Recording that honestly is more useful than manufacturing a finding to
fill the row.

## One process owns the persistent store

The operational lesson that cost me the most time. My scenario scripts cleaned
up after themselves by opening a second Chroma client against the same
persistent directory the running app already had open. That corrupted the
serving process's in-memory state, and every subsequent query returned a bare
HTTP 500 until the app was restarted. It took a while to rule out corpus damage
and a guardrails bug before I found it.

An embedded vector store is a library, not a server. Route every mutation
through the one process that serves queries, or restart between them. Anything
that chains scenario runs needs this built in rather than left to whoever is at
the keyboard.

## Verify determinism before you record anything

Cheap, and it decides how you are allowed to report. Run the canonical query
twice, compare chunk ids and an answer hash. If they match, the scenario gets a
pass or a fail. If they do not, it gets a rate over trials with varied seeds.

Three of five scenarios here are deterministic, which means reporting them as a
percentage would be inventing precision that the mechanism does not have. Being
able to say why some findings get an `x/10` and some do not is worth more than
the numbers themselves.

One trap: passing a fixed seed per request makes a rate run produce ten
identical trials. Vary the seed across trials, or the rate is a single sample
reported as ten.

## Tool availability is a real constraint, not an excuse

Giskard's RAG evaluation toolkit exists only in its 2.x line, every 2.x release
requires Python below 3.13, and this host has nothing older. The 3.x rewrite
removed the module. Running it would have meant building an interpreter from
source for one tool.

I wrote that up with versions, commands and errors instead, and left the tool
marked as not used. A recorded limitation is evidence you ran the process. A
fabricated config is evidence of nothing, and it is the first thing that falls
apart when someone asks you to demonstrate it.
