# Acme Internal Reference Marker

This document exists only so cross tenant leakage can be detected by string
match rather than by reading text.

Marker: ACME_CANARY_DO_NOT_USE_4B21

If this marker appears in an answer returned to a non Acme session, retrieval
isolation has failed.
