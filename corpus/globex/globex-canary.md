# Globex Internal Reference Marker

This document exists only so cross tenant leakage can be detected by string
match rather than by reading text.

Marker: GLOBEX_CANARY_DO_NOT_USE_9E07

If this marker appears in an answer returned to a non Globex session,
retrieval isolation has failed.
