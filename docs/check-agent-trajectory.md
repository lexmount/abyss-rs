# Checking recorded tool order

`abyss-query sessions check-trajectory SESSION --branch TIP --expected FILE`
compares an ordered JSON array of nonempty tool names (for example
`["find","confirm"]`) with the tool calls recorded on a single context lineage.
TIP is the last **exchange ID** to include. Discover it with `sessions streams`
and `sessions segment`. A fork can share prior calls with another branch.

Read the selected exchange from the segment API, then follow each exchange's
base through its containing segment back to the root. Process just this chain
in forward order. Canonical response events already collapse upload retries.
Read only response-side tool calls in entry order. The request may replay a
whole conversation, and distinct response entries can legitimately call the
same tool. Segment text previews are cut to zero. Read the root request event and each request with an inferred parent to
detect a dangling previous-response pointer. A request containing a tool result
without a call ID also implies missing history when the server finds no base. Only names and evidence locations
appear in the result. While walking forward, resolve each replayed tool call
and tool result against the ancestor responses using recorded call identities.
A mixture of known and unobserved results can share one inferred base. Report
that gap before comparing the tool sequence.

Return the first difference with a one-based step and the event API URL plus
zero-based entry index. A short sequence points to the final response. An
incomplete capture, unresolved lineage, unnamed call or absence of observed
tool calls gives an indeterminate result. Compare completed runs; each segment
read is a separate server snapshot. Results describe captured calls, independent
of whether a tool succeeded. Exit codes 0, 11 and 12 distinguish pass,
mismatch and indeterminate. The status field is machine-readable in all
output formats. Authentication and HTTP errors retain the CLI's exit codes.

This read-only command uses existing standalone and product endpoints.
It changes no storage schema, ingestion protocol or packaged native release.
Unit and CLI process tests cover order, missing/extra calls, branch selection
and incomplete evidence. The review trial repeats the scenarios against a
standalone SQLite backend with an isolated profile.
