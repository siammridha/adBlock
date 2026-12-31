# Why Stats hands the Proxy a live object

This explains one design point: when the Proxy asks Stats to open a log row
for a request (`record_forwarded`, `record_blocked`, `record_failed`,
`record_tunnel`), Stats hands back a live handle object, not just a plain
"log this" call. The handle is used later to attach more pieces to that same
row as they become known.

## Why one call isn't enough

A proxied request isn't one fact known all at once. It's a row that fills in
from several places, at different times:

1. Block decision happens first. If blocked, that's nearly the whole row.
2. If not blocked, the request goes upstream. There's no response yet.
3. The response streams back to the browser in chunks. The Proxy never
   buffers the whole response — it passes each chunk straight through and
   only skims a small prefix for the log. So "what was in the response"
   isn't known until the stream ends, which can be much later.
4. If Adblock injects something (CSS, a scriptlet), that's another write.
5. When the connection actually closes, how long it stayed open gets written.

Each of these needs to land on the same row, from different points in the
Proxy's code, not necessarily in order.

## Why not just an ID (like an `X-Request-Id`)

An ID would work, but it does not remove the problem — it moves it:

- Stats would need to keep a table of every request still "open" (received
  but not finished yet), keyed by that ID.
- Every write would need to look the ID up in that table first.
- Something would need to explicitly remove the entry once the request is
  done — on every possible exit path, including error paths. Miss one, and
  that row leaks: it sits open forever and never gets a close time.

The handle avoids all of that:

- It already points straight at the row, so there's no lookup.
- Rust's own cleanup (`Drop`) closes the row automatically, no matter which
  path the request exits through — normal finish, error, or early
  disconnect. Nothing has to remember to call "close" by hand.

## There already is an ID

Each row does have an ID: `seq`, a plain counting number generated the
moment the row opens. It lives inside the handle already, and it's what the
admin UI's request-detail endpoint (`/api/request?seq=...`) uses to fetch the
full row. It's not an HTTP header, and no header is needed for it — it's
purely internal bookkeeping between the Proxy and Stats.

## A real `X-Request-Id` header is a different question

If the goal were instead an actual `X-Request-Id` header sent to the
upstream server, for tracing outside this project (visible in dev tools,
correlated with other systems' logs) — that's a different feature, and not
something the Proxy is allowed to add. The Proxy never edits a request or
response for any reason (see `docs/ARCHITECTURE.md`); that's Adblock's job.
