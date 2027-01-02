# Why Stats hands the Proxy a live object

This explains one design point: when the Proxy asks Stats to open a log row
for a request (`record_forwarded`, `record_blocked`, `record_failed`,
`record_tunnel`), Stats hands back a live handle object, not just a plain
"log this" call. The handle is used later to update that same row on the
dashboard as more becomes known.

## Why one call isn't enough

Most of a row is known when it is opened: the method, the URL, the status, and
what blocked it. Two things are only known later:

1. Which scripts and styles Adblock put into the page. That is known once the
   page has been rewritten, after the row was sent.
2. How long a tunnel stayed open. That is known when it closes.

Each of these needs to land on the same row, from a different point in the
Proxy's code.

Neither is written to the log file. They only update a dashboard that is open.
Headers and bodies are not part of the row at all; a capture shows those.

## Why not just an ID (like an `X-Request-Id`)

An ID would work, but it does not remove the problem — it moves it:

- The Proxy would need to carry the ID around and pass it back with every
  update.
- Nothing would stop it passing the wrong one, or an ID that was never opened.
- Every update would have to ask again whether the row was recorded at all.

The handle avoids that. It already points at its row, and it knows whether the
row was recorded. If it was not, its calls do nothing.

## There already is an ID

Each row does have an ID: `seq`, a plain counting number generated the
moment the row opens. It lives inside the handle already, and the dashboard uses
it to find the row an update belongs to. It's not an HTTP header, and no header
is needed for it — it's purely internal bookkeeping.

## A real `X-Request-Id` header is a different question

If the goal were instead an actual `X-Request-Id` header sent to the
upstream server, for tracing outside this project (visible in dev tools,
correlated with other systems' logs) — that's a different feature, and not
something the Proxy is allowed to add. The Proxy never edits a request or
response for any reason (see `docs/ARCHITECTURE.md`); that's Adblock's job.
