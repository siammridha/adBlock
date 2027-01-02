# proxy

An intercepting HTTP/HTTPS proxy in Rust that blocks ads and trackers:

- **Network filtering** using standard EasyList / uBlock-Origin filter lists
  (`||host^`, `/path`, typed and party-scoped rules). Always on; a blocked
  whole host drops the connection (network error, like a real ad blocker), a
  blocked path gets an empty 403.
- **Redirect rules** (`$redirect`, `$redirect-rule`) serve uBO's neutered
  stand-in for a blocked resource — a do-nothing analytics script, an empty
  pixel — so the page's own code keeps running instead of tripping over a
  missing file. This is most of what "breaks fewer pages" means. Toggleable at
  runtime.
- **Parameter stripping** (`$removeparam`) removes tracking parameters from the
  request before it is forwarded. Toggleable at runtime.
- **Cosmetic filtering** — injects element-hiding CSS from `##selector` rules
  into HTML pages to hide leftover ad containers, plus the `:style()` unbreak
  rules that put a page's scroll back after a modal is hidden. Rules a
  stylesheet cannot carry (`:has-text()`, `:upward()`, `:remove()`, `:xpath()`)
  ride along as a small evaluator that applies them to the live page. A second
  injected script keeps asking about elements the page builds later. The CSS and
  that script are toggleable at runtime, separately. See
  [Cosmetic filtering](#cosmetic-filtering).
- **`$csp` rules** add Content-Security-Policy directives to a page, letting the
  browser's own policy engine block what a URL pattern cannot name.
- **Scriptlet injection** — resolves uBlock Origin `##+js(…)` rules against the
  full uBO scriptlet library and injects the resulting JS into HTML pages.
  Strips most of the CSP so the injected script runs (a deliberate security
  tradeoff), or edits it instead, if you choose to
  [keep the site's policy](#keeping-the-sites-security-policy).
  Toggleable at runtime. See [Scriptlet injection](#scriptlet-injection).
- **CONNECT-stage host blocking** so whole-host rules apply even to
  certificate-pinned domains the proxy can't MITM. A CONNECT names a host and
  nothing else, so it is judged both as a navigation and as a fetch for the page
  the client is on, and refused only when both agree.
- **Filtering DNS server** — its own resolver with a cache, UDP/TCP/DoT/DoH
  upstreams (failover or load-balance), local rewrites, and optional ECH
  stripping. The proxy resolves through it, so DNS-level blocking and rewrites
  apply to proxied traffic too. A name that is only another name (CNAME) for a
  blocked host is blocked as well, if a rule names that host's domain, like
  `||tracker.com^`. An `@@||name^` rule lets one through. It answers only
  devices on your own network, and blocks an answer that points a website's name
  at a private address. Both can be switched off; see
  [Network protection](#network-protection).
- **Streams** everything it doesn't need to touch; only HTML is buffered (and
  only when there are cosmetic rules to apply). A buffered page is read whole,
  edited, then sent back to the browser in 16 KiB chunks. A page over 4 MiB is
  passed on without edits, and an upload over 1 MiB is passed on as it arrives.
- **Admin web dashboard** (separate port) with rolling 24 h stats (per-card
  sparklines, top queried / top blocked domains), searchable request and query
  logs kept on disk, an event log, a rule tester, runtime blocklist editing,
  and certificate management.

---

## Architecture

```
                 ┌─────────────────────────────────────────────┐
   client ─────► │  proxy                                      │
   (browser,     │   ├─ CONNECT ─► host rule? ─► drop / MITM    │
    OS proxy)    │   │                 └─ terminate TLS (ca)    │
                 │   ├─ adblock (what happens to this request?) │
                 │   ├─ dns     (resolve the target host)       │
                 │   └─ response ─► adblock ─► forward as-is    │
                 │        (adblock rewrites the page; the       │
                 │         proxy never edits one itself)        │
                 └─────────────────────────────────────────────┘
                                     │
                                     ▼  re-originated TLS (webpki + extra roots)
                                  upstream
```

`src/` holds seven modules. Each owns its own settings, storage, validation, and
outbound networking, and is reachable from outside only through its `api`
submodule. Nothing is shared between them — no `utils/`, no common config, no
shared error type; duplication is preferred to coupling. The full rules, the
allowed dependency edges, and how they are enforced are in
[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

| Module    | Owns                                                                                |
|-----------|-------------------------------------------------------------------------------------|
| `adblock` | Filter engine and block decisions (including `$redirect` bodies, `$removeparam` URLs and `$csp` directives), rewriting the pages that pass through (cosmetic CSS, procedural rules, scriptlets, the live-DOM runtime), the uBO scriptlet library, blocklist storage/fetching/auto-update, custom filters, the rule tester. |
| `proxy`   | The accept loop, plain-HTTP forwarding, CONNECT/MITM, WebSocket upgrades (`ws://` and MITM'd `wss://`, spliced over a dedicated HTTP/1.1 upstream connection), the signing CA and managed cert store, MITM exclusions, its pooled upstream HTTP client (HTTP/1.1 or HTTP/2 by ALPN, with a Chrome-ordered TLS handshake and HTTP/2 settings, close to a browser's but not identical), egress policy (resolver-only, IPv6). Request header names go upstream with the case and order the client wrote (`Host`, not `host`), because some sites reset a connection that differs from a browser's. It changes no request and no response: every one goes past the adblock API and whatever comes back is what it forwards, with the real token put in by `credentials` when a login is used. |
| `credentials` | The saved logins: real tokens, the fake token for each, the sites each may go to, and the swap of one for the other. |
| `dns`     | The DNS listener, cache, upstream pool (UDP/TCP/DoT/DoH) and health, rewrites, ECH stripping and probing. |
| `stats`   | Counters, the rolling 24 h window, the event log, the request/query logs and their rotating files on disk, retention, and on-demand captures, which are never stored. |
| `tester`  | The rule-type test page at `/test`, the filter list it serves, its test assets, and the record of which of them arrived. Calls nothing — every verdict is reached in the browser, so the page reports on whichever blocker is running. |
| `web`     | Nothing of its own. It instantiates the modules, calls their APIs, and renders the dashboard + JSON API on `web_server_listen`. |

`main.rs` is wiring only: it builds each module's config, constructs them, hands
them to each other, and starts the listeners.

---

## Build & run

```bash
cargo build --release
./target/release/proxy
```

> **Configuration.** There are no config files to write. Each module builds its
> base config from built-in defaults, then layers its own persisted settings
> file over them at startup. Those files are written and validated by the owning
> module and edited from the dashboard, not by hand:
>
> | File (under `data/settings/`) | Owner | Holds |
> |---|---|---|
> | `proxy-server.json`       | proxy | proxy listener: `enabled`, `listen` |
> | `proxy-settings.json`     | proxy | egress (`resolver_only`, `disable_ipv6`) |
> | `excluded-domains.conf`   | proxy | domains tunneled blind, one per line (`!` prefix = switched off) |
> | `credentials.json`        | credentials | saved logins, real tokens included; readable by the owner only |
> | `active-ca.json`          | proxy | which managed CA signs leaves |
> | `adblock.json`            | adblock | whether adblock filters at all (`enabled`), and which rules it may act on: `redirect`, `removeparam`, `csp`, `cosmetic`, `scriptlets`, `runtime`; also `keep_csp` |
> | `script-nonce.key`        | adblock | the secret behind the code that lets our scripts run under a site's own policy; readable by the owner only |
> | `blur-skip.conf`          | adblock | picture addresses the server-side blur skips, one per line (`!` prefix = switched off) |
> | `dns-server.json`         | dns   | DNS listener: `enabled`, `listen` |
> | `dns-settings.json`       | dns   | upstreams, mode, bootstrap, cache size, TTL bounds, ECH, AAAA resolution, network protection (`own_network_only`, `block_private_answers`) |
> | `dns-rewrites.conf`       | dns   | local DNS records (`!` prefix = switched off) |
> | `stats-settings.json`     | stats | `retention_hours`, `log_rotate_hours` |
> | `stats-excluded-domains.conf` | stats | domains kept out of the logs and counters |
>
> Each file is created on first run from that module's defaults. Deleting one
> resets that module to its defaults. `web_server_listen` is the one wiring-level knob
> the root owns, not a module: it defaults to `127.0.0.1:8081` and is overridden
> with the `WEB_SERVER_LISTEN` environment variable (set it empty to turn the
> dashboard off). `WEB_SERVER_HOSTS` lists extra names the dashboard answers to.

One native dependency: **libdav1d 1.3.0+** (AVIF picture decoding, via the
`image` crate's avif-native feature). The devcontainer and the release
Dockerfile both build a static copy from source automatically; building
`cargo build --release` on bare metal needs it on the machine first — see the
`libdav1d` step near the top of either `Dockerfile` or `.devcontainer/Dockerfile`
for the exact commands. **You must supply a signing CA**: the proxy reads
`data/certs/ca-cert.pem` / `data/certs/ca-key.pem` and refuses to start if
they're missing — it never generates its own. (Once running, the dashboard's
**Certificates** tab manages further CAs under `data/certs/` and picks which one
is active; the switch takes effect on the next start.) A pair added there must be
a CA certificate and its own key, or it is refused. Key files are made readable
only by the user the program runs as. Use a
private-PKI intermediate (e.g. step-ca) so leaves chain to a root your devices
already trust:

```bash
step certificate create "proxy Signing CA" data/certs/ca-cert.pem data/certs/ca-key.pem \
  --profile intermediate-ca --ca root_ca.crt --ca-key root_ca_key
```

…or supply a self-signed root you create once. **Install the CA (or, for an
intermediate, its root) in your OS/browser trust store**, then point your
client's HTTP+HTTPS proxy at `127.0.0.1:8080`.

Excluded domains are tunneled blind — no TLS termination — which is what you
want for cert-pinned apps (banking, etc.). Manage them live in the dashboard's
**Excluded domains** tab; the set persists to
`data/settings/excluded-domains.conf` and survives restarts. An entry can be
switched off instead of deleted — it stays in the list, but the host is
inspected like any other.

A few things the proxy does on its own:

- A site that can't be reached gets a `502` page with the reason. A blocked
  request is still just dropped.
- When a site has several addresses and one does not answer, the next one is tried
  beside it after a quarter of a second.
- The first requests to an HTTP/2 site share one connection when they can.
- A `POST` is never sent twice, because the site may have acted on the first one.
- A client connection that sends nothing for 2 minutes is closed. Up to 4096 are
  open at once and more wait their turn. There is no limit on how long a site may
  take to answer.
- Switching the proxy off, or moving it to another port, closes its open
  connections. If its port is taken at start, the proxy stays off and the
  dashboard still opens, so you can switch it on or change the port there.
- A settings file that can't be read is reported in the log and left as it is.
  The defaults are used until it is fixed.

### Logins

A login lets an app or container use a token without holding it. Add one in the
dashboard's **Logins** tab: a name, the real token, and the sites it is for. The
proxy makes a random fake token for it. Give the app the fake one.

When a request carries the fake token in its `Authorization` header, the proxy
puts the real one in its place. `Bearer`, `token` and `Basic` (git over HTTPS) all
work. The URL and the body are never touched.

The real token only goes out over HTTPS, and only to the sites listed for it.
Sites are exact: `github.com` does not cover `api.github.com`. If the fake token is
sent anywhere else, the request gets a `403` and is logged as blocked.

Each login has an on/off switch. While it is off, requests with its fake token get a
`403` too. Turning it back on keeps the same fake token.

| App         | Give it the fake token as  | Sites |
|-------------|----------------------------|-------|
| `gh`, git   | `GH_TOKEN`                 | `github.com`, `api.github.com`, `uploads.github.com` |
| Claude Code | `CLAUDE_CODE_OAUTH_TOKEN` (the real one comes from `claude setup-token`) | `api.anthropic.com`, `platform.claude.com` |

Things to know:

- The app must use the proxy and trust its CA. git over SSH does not use the
  proxy, and a domain on the **Excluded** list is never swapped.
- The app can still do whatever the token allows, through the proxy. Use a token
  with few permissions.
- The dashboard never shows the real token again, and the logged request holds the
  fake one. **Edit** changes a login and keeps its fake token. Changing its sites
  needs the real token typed in again.
- A site's reply is passed on and logged unchanged. If a site repeats the token in
  its reply, the app sees it and it is in the log.
- git uses `GH_TOKEN` only after `gh auth setup-git`.
- Tokens are stored unencrypted in `data/settings/credentials.json`. Keep `data/`
  out of any folder a container can read. The file is left out of the Docker image.
- Keep the dashboard's port closed to containers. Whoever opens the dashboard can't
  read a real token, but can read the logs, change settings and delete logins. The
  proxy itself refuses to open the dashboard for anyone, so open it directly; only
  the rule-type tester under `/test` works through the proxy. It also refuses to
  open itself, so a request can't go round in a loop. If Docker or a router maps
  another address to the proxy's port, the proxy can't recognise that address.

---

## Run with Docker

Build the image (multi-stage; `.dockerignore` keeps `target/` etc. out of the
build context):

```bash
docker build -t adblock:latest .
```

In Lookout, the `release-build` task runs `scripts/build-image.sh` on the Mac. It
shows the newest version among the `adblock` images on that machine and suggests
the next one; press Enter to take it, or type another. The image is tagged with that
version and `latest`, and the dashboard shows the version at the top. Nothing is
pushed anywhere. To set the version by hand, add
`--build-arg ADBLOCK_VERSION=1.2.3` to the command above; without it the dashboard
shows the version in `Cargo.toml`.

The image bakes in this checkout's own `data/certs`, `data/settings`
(without saved logins), `data/blocklists`, `data/scriptlets/scriptlets.json`, and `data/blur-model`, and
sets `WEB_SERVER_LISTEN=0.0.0.0:8081`, so it comes up already configured and
listening on all interfaces — no bind-mounts needed to start it:

The release image and the dev container both run Alpine. The server-side blur
loads its model with Alpine's `onnxruntime` package, from
`/usr/lib/libonnxruntime.so.1`; that build runs on the CPU only. To use another
build, such as one with Intel GPU (OpenVINO) support, set `ORT_DYLIB_PATH` to its
path; on Alpine it must be built for musl. On macOS the library is
`onnxruntime.dylib` in `data/blur-model`, and a CoreML build there turns on Apple
GPU acceleration.

Rust links statically on Alpine by default, and a static program can't load that
library. Both images set `RUSTFLAGS="-C target-feature=-crt-static"` for this; set
it too if you build on Alpine yourself.

The server-side blur stops when the browser drops the request (a refresh, a
closed tab or browser): the image download, the wait for the model, a model run
already in progress, and the blur all end, and a cancelled picture is not
counted as processed.

Pictures over 16 MiB, or with more than 67 million pixels (8192×8192), are passed
on without a blur. At most two pictures are open at once; the rest wait their turn.

The files in `data/blur-model` are read once and then kept in memory. Restart after
changing them.

Pictures that never show people, such as map tiles, can skip the server-side blur.
Add their address under **Server blur skip list** in the dashboard's blur tab. An
entry is a host (`example.com`, subdomains included), a host and the start of a
path (`google.com/maps`), or either with `*` for any text (`khms*.google.com`). It
is compared with the picture's own address, not the page's, and a match is
streamed on without being buffered. The in-browser blur does not use this list.

```bash
docker run -d --name adblock \
  -p 8080:8080 -p 8081:8081 \
  -v adblock-data:/app/data \
  adblock:latest
```

- **The baked-in CA is a dev/test key, not for production use.** For
  production, bind-mount your own signer (e.g. a step-ca intermediate) over the
  baked files so forged leaves chain to a root your devices already trust:
  `-v ./ca-cert.pem:/app/data/certs/ca-cert.pem:ro -v ./ca-key.pem:/app/data/certs/ca-key.pem:ro`.
  Use absolute paths (`$(pwd)/…`); `-v` rejects bare relative paths.
- **`-p 8080`** proxy, **`-p 8081`** admin dashboard (drop `8081` to keep it
  private).
- **`adblock-data`** named volume persists everything the proxy writes —
  blocklists, settings, logs, and managed CAs — under `/app/data`, inheriting
  the baked-in files on first run.

Verify:

```bash
docker logs -f adblock    # want: "proxy listening 0.0.0.0:8080"
curl -x http://localhost:8080 --cacert data/certs/ca-cert.pem -I https://example.com
```

If the container exits at once, `docker logs adblock` shows
`CA cert/key not found … provide a signing CA` — the CA files didn't land
(e.g. a bind-mounted empty `/app/data` hid them).

To change the baked settings, mount your own files over
`/app/data/settings/proxy-server.json` (or `dns-server.json`), or mount a whole
data dir at `/app/data` that already contains them — a bind-mounted empty dir
hides the baked files, and the modules would then write loopback defaults. Move
the dashboard with `-e WEB_SERVER_LISTEN=…`. To open it by a real domain name, add
`-e WEB_SERVER_HOSTS=dash.example.com`. Behind a reverse proxy (Traefik +
step-ca), don't publish ports — attach to its network and route a
TCP-passthrough entrypoint to `adblock:8080`.

---

## Admin web dashboard

With `web_server_listen` set (default `127.0.0.1:8081`), open
`http://127.0.0.1:8081/`. Stats refresh every 2 s over SSE. Tabs:

- **Traffic cards** — requests, blocked, errors, DNS queries/blocked/cached,
  each covering the **last 24 hours** with a sparkline (10-minute buckets; the
  window is in-memory and restarts with the proxy). Blocked requests count as
  requests, so the block percentage is a real share. A **reset stats** button
  zeroes every counter, the 24 h window, and the DNS upstream health table.
- **Top domains** — the most queried (allowed traffic only) and most blocked
  domains of the last 24 h, HTTP and DNS combined, with one-click
  block/unblock.
- **Requests** — searchable log of every forwarded request (method, status,
  type, URL). New rows stream in live; older ones page back through the log
  files on disk. Blocked requests show status `BLK`; opened tunnels show `OPEN`
  and flip to closed when the tunnel ends. The **Capture** button records
  requests in full; see [Capturing requests](#capturing-requests). A search reads
  back through the newest 50,000 rows. **Clear** deletes the whole log from disk.
- **Queries** — the same, for DNS: name, type, answer, upstream, cache hit,
  block decision, and the same **Clear** button.
- **Rewrites** — local DNS records the resolver answers itself. When a record
  points at another name, that name goes through the local records and the cache
  too. It is not blocked, because your own record wins over the blocklists.
- **Settings** (DNS) — upstream servers and mode (failover / load-balance),
  bootstrap resolvers, cache size, TTL bounds, the ECH switches, and
  [network protection](#network-protection), with live per-upstream health.
  The cache holds at most 100,000 answers and 64 MB. With no maximum TTL set, an
  answer is kept for at most one day. A server that answers `SERVFAIL` or
  `REFUSED` counts as failed, and the next one is asked. Failover goes back to
  the first server within about a minute of it working again.
- **Errors / Activity** — colour-coded event streams.
- **Custom filters** — the hand-maintained rule list.
- **Blocklists** — view/add/edit/delete lists, and refresh them from source. A list
  is refused, and the old copy kept, if a line is longer than 128 KiB or has more
  than 100 brackets inside each other. So is a download that has the name of a list
  from another address. A download may take up to five minutes, and a redirect from
  `https` to `http` is not followed. If `custom.txt` is damaged, a copy is kept next
  to it as `custom.unreadable-<time>`.
- **Excluded** — domains tunneled blind, no MITM.
- **Settings** (proxy) — resolver-only egress and IPv6 off.
- **Settings** (adblocker) — which rules adblock may act on: whether a block
  decision may serve a `$redirect` stand-in body, whether `$removeparam` strips
  tracking parameters, whether `$csp` directives are added to the page,
  whether a site's own security policy is kept, and the cosmetic-CSS, scriptlet, and live-DOM runtime switches for what goes into a
  page.
- **Scriptlets** — the loaded uBO scriptlet library (searchable), plus a live
  feed of which scriptlets fired into which pages.
- **Rule tester** — check any URL against the current rules without sending
  traffic; reports the outcome and matching rule.
- **Statistics** — log retention, rotation, and the domains kept out of the
  logs entirely. A log file is also rotated when it reaches 1 GB. One older file
  is kept, so each log takes at most 2 GB.
- **Certificates** — the managed CAs, which one is active, and a **Download**
  link so a client can trust it.
- **Setup** — the proxy address and the root-CA download.

JSON API (all on `web_server_listen`):

| Endpoint                 | Method   | Purpose                                        |
|--------------------------|----------|------------------------------------------------|
| `/api/stream`            | GET      | SSE live feed: `stats` (2 s), `request`, `injected` (scriptlets and blur put into a page), `closed` (a tunnel ended), `event`, `dns` |
| `/api/stats`             | GET      | info + metrics + uptime + the 24 h `window` (totals, series, top domains) |
| `/api/stats/reset`       | POST     | zero all counters, the 24 h window, and DNS upstream health |
| `/api/stats/config`      | POST     | log retention and rotation hours               |
| `/api/stats/exclusions`  | GET/POST | domains kept out of the logs and counters      |
| `/api/requests`          | GET      | page back through the request log (`before=`, `limit=`); `/api/requests/clear` (POST) deletes it |
| `/api/capture`           | POST     | start a capture (`{site?,third_party?,url?,type?,method?,first?}`) and stream it until the connection closes; `409` while another one runs |
| `/api/queries`           | GET      | page back through the DNS query log (`before=`, `limit=`); `/api/queries/clear` (POST) deletes it |
| `/api/errors`            | GET      | the error log; `/api/errors/clear` (POST) empties it |
| `/api/scriptlets`        | GET      | loaded scriptlet library + recent injections   |
| `/api/scriptlet?name=`   | GET      | one scriptlet's decoded JS source              |
| `/api/scriptlets/update` | POST     | refresh the scriptlet library from the newest uBO release |
| `/api/blocklists`        | GET/POST | list / add-append-replace-delete / enable-disable |
| `/api/blocklist?name=`   | GET      | one list's raw rule text (for editing)         |
| `/api/adblock`           | GET      | adblock settings: `enabled`, `redirect`, `removeparam`, `csp`, `keep_csp`, `cosmetic`, `scriptlets`, `runtime` |
| `/api/adblock/config`    | POST     | set any of those eight switches                |
| `/api/adblock/blur-skip` | GET/POST | picture addresses the server-side blur skips (add / delete / enable / disable) |
| `/api/check`             | POST     | test a URL against rules (`{url,type?,source?}`)|
| `/api/exclusions`        | GET/POST | domains that bypass MITM (add / delete / enable / disable) |
| `/api/credentials`       | GET/POST | logins: list without the real tokens / add, change, switch on or off, delete |
| `/api/server`            | GET      | proxy + DNS listener status (enabled / listen / running) |
| `/api/server/config`     | POST     | start/stop or rebind the proxy & DNS listeners live (persisted) |
| `/api/proxy`             | GET      | proxy settings: egress policy                  |
| `/api/proxy/config`      | POST     | set `resolver_only`, `disable_ipv6`            |
| `/api/dns`               | GET      | resolver status: upstreams + health, cache, settings |
| `/api/dns/flush`         | POST     | clear the DNS response cache                   |
| `/api/dns/test`          | POST     | what the DNS server answers for a domain: `outcome` (`allowed`, `blocked`, `rewritten`, `failed`) and `detail` (`{domain}`) |
| `/api/dns/rewrites`      | GET/POST | operator-defined local records (add / delete / enable / disable) |
| `/api/dns/upstreams`     | POST     | add / delete / enable / disable an upstream server |
| `/api/dns/config`        | POST     | live upstream/cache/ECH/IPv6/network protection settings; `{"reset": true}` returns to defaults |
| `/api/dns/ech-probe`     | POST     | probe now whether ECH is reachable             |
| `/api/certs`             | GET/POST | managed CAs: list / import, generate, activate, delete |
| `/api/cert?name=`        | GET      | download one managed CA                        |
| `/ca-cert.pem`           | GET      | download the active CA                         |

Bind it to `127.0.0.1` only (the default) — it exposes controls. Set
`WEB_SERVER_LISTEN=""` to disable it entirely.

The dashboard answers only to an IP address, a name without a dot (`localhost`,
`nas`), and names ending in `.localhost`, `.local`, `.lan`, `.home`, `.internal`,
`.home.arpa` or `.test`. Any other name gets a `403`. This stops a website from
pointing its own name at this machine and using the dashboard through your browser.
To open it by a real domain name, list the name in `WEB_SERVER_HOSTS`, for example
`WEB_SERVER_HOSTS=dash.example.com,adblock.example.com`. The tester pages under
`/test` work on any name.

The dashboard serves at most 256 connections at once, and closes one that sends no
request for 30 seconds.

Every `POST` needs the header `content-type: application/json`, also when it has no
body. Without it the answer is `415`. This stops other websites open in your browser
from changing settings here.

Every endpoint here is same-origin, for the dashboard only. The questions a
filtered page asks do not come here at all: they go to the page's own address,
under a path adblock reserves, and adblock answers them as the request passes
through the proxy. See [Adblock's own endpoints](#adblocks-own-endpoints).

---

### Capturing requests

The live log keeps no headers or bodies. **Capture**, on the Requests tab,
records requests and responses in full, with both versions of anything the proxy
changed.

Click **Capture**, fill in any of the filter fields, and click **Start capture**.
Click **Stop capture** to end it. Every field is optional, and a request has to
match all the ones you fill in:

- **Site** — the site and its subdomains. By default this includes what its pages
  load from other sites.
- **URL contains**, **Type**, **Method**.
- **Stop after first match** — ends the capture when the first matching request
  is complete.

DNS queries are only matched on the site name. They are left out when a URL, type
or method is set.

What a capture holds:

- Every matching request: forwarded, blocked, failed, and answered by adblock.
  Domains kept out of the logs are included.
- WebSocket messages, DNS queries, and timings.
- For an excluded host: the name, the time and the amount of data. That traffic is
  not decrypted.

Rows say when the request or the response was changed. Clicking one shows added
and removed text in the URL, the headers and the body. Images, video, audio, PDFs
and fonts are shown if the browser can show them. HTML is only shown as text.
Anything else is shown as hex. Every body can be downloaded. **Download HAR** saves
the whole capture as a file.

There is no size limit, and nothing is written to disk. A body compressed more than
four times over is shown still packed. The server sends each piece
to the page and forgets it. If the page is slower than the traffic, what is still to
be sent waits in server memory; the page shows how much. Closing or reloading the
page ends the capture and it is gone. Only one page can capture at a time.

A saved login's real token is never shown. The capture only says that it was put in.

Limits:

- With several tabs open and a hidden referer, a request can be linked to the wrong
  page.
- What a frame or stylesheet from another site loads is linked to that other site.
- Requests already running when the capture starts are not in it.
- Stopping drops what was still waiting on the server.
- If a client refuses the proxy's certificate there is no request to capture. It is
  listed under **Errors**.
- On Linux, a page whose connection is lost is noticed after about a minute. On other
  systems it can take longer.

### Network protection

Two switches under **DNS → Settings**, both on by default.

- **Answer only my own network.** A device outside your network gets no answer. Your
  own network means this computer, the private address ranges, Tailscale addresses
  (`100.64.0.0/10`), and public IPv6 addresses in the same `/64` as this computer.
  The first refused device is named in the activity log. Docker can replace a
  client's address with its own; an outside device then looks like one at home, so
  don't open port 53 to the internet.
- **Block private addresses in answers.** A website can point its name at a device in
  your home and then talk to it from your browser (DNS rebinding). An answer with a
  private address is blocked, for the proxy too. These still work: names without a
  dot, names ending in `.local`, `.lan`, `.home`, `.home.arpa`, `.internal`,
  `.intranet`, `.localdomain`, `.localhost`, `.private` or `.test`, and Plex's
  `plex.direct`. If a name of your own points at a private address, add it under
  **Rewrites**.

## Adblock's own endpoints

The scripts adblock puts into a page have questions it has to answer after the
page was served. They ask the page's own address, under a reserved path:

| Path                          | Method | What it answers                                        |
| ----------------------------- | ------ | ------------------------------------------------------ |
| `/__abx/cosmetic`             | POST   | generic cosmetic CSS for class/id names a live page grew (`{url,classes,ids}`) |
| `/__abx/blur-model/<file>`    | GET    | one file of the picture detector's model (`model.json`, `*.bin`) |
| `/__abx/blur-worker.js`       | GET    | the script that runs the picture detector |
| `/__abx/tfjs-4.22.0.min.js`   | GET    | TensorFlow.js, which the detector needs; built into the program, so pages don't load it from another company's server |

So on `https://example.com` the runtime fetches
`https://example.com/__abx/cosmetic`. The request goes back through the proxy
like any other, adblock recognises the path and answers it, and it never reaches
the site.

Why not the admin server, which is where these used to live:

- **Safari and Firefox refused it.** An `https://` page fetching
  `http://127.0.0.1:8081` is mixed content. Chromium allows it as a special case
  for loopback; the others do not.
- **CORS.** A cross-origin answer needs `access-control-allow-origin`. A
  same-origin one needs nothing.
- **Other machines.** The old URL was built from the configured admin address,
  so a phone or laptop using the proxy asked *its own* loopback and found
  nothing. The page's own address is right for whoever is browsing.

Matching happens before any filter rule is consulted, so no blocklist can shadow
one of these, and no `$redirect` can stand in for it. It happens whether adblock
is switched on or off too: a page served while it was on can still ask
afterwards, and that question carries the page's own class and id names, so it
must not reach the site.

`src/adblock/routes.rs` holds the prefix and the table. Adding an endpoint is a
line in `ROUTES` and the function it names; the proxy does not change.

---

## Blocking behavior

- **A blocked whole host drops the connection**, so the client sees a network
  error — how real ad blockers behave, and what block-tester pages score as
  blocked. A blocked *path* on an otherwise-fine host gets an empty 403
  instead, so the other requests sharing that connection survive. There is no
  live on/off toggle.
- **`$redirect` rules answer 200 with a stand-in body** rather than blocking
  outright. The bodies are the uBO resources already in
  `data/scriptlets/scriptlets.json`, so nothing extra is downloaded, and they
  load whether or not scriptlet injection is switched on. A `$redirect-rule`
  only supplies a body — it never blocks on its own, so the stand-in is used
  only once something else has decided to block. Every type uBO ships is
  served, not only the JavaScript ones: the transparent pixel, the silent mp4
  and mp3, the empty frame, stylesheet and text file.
- **`$csp` rules add a Content-Security-Policy header** to the page. It is
  appended rather than substituted, so the site's own policy keeps applying
  alongside it — two CSP headers are enforced together. A page that gets an
  inline script from us has its own CSP stripped or edited first, so a `$csp` rule that
  bans inline scripts will also stop our scriptlets on that page.
- **`$removeparam` rewrites the forwarded URL only.** The site receives the
  cleaned URL; the browser is never told, so the parameter stays in its address
  bar. (uBO redirects the browser instead, which also fixes the address bar but
  turns a misfiring rule into a redirect loop.)
- All three have a switch in the adblocker **Settings** tab, on by default.
  They are adblock's own, not the proxy's: the proxy hands over the request and
  the response and forwards what adblock makes of them, so it never asks for a
  rule to be applied and has nothing to switch off. Off, a `$redirect` rule
  blocks plainly, a `$removeparam` rule leaves the URL alone, and a `$csp` rule
  adds no header.
- **A master switch turns all of it off**, on the **Proxy → Settings** tab under
  **Ad blocking** — that is where you go to stop filtering for a moment. Off,
  nothing is matched: no blocking, no stand-in bodies, no cosmetic rules and no
  scriptlets, while the proxy keeps running, forwarding and logging. It is
  adblock's switch like the rest and persists to the same file; it sits with the
  proxy settings only because that is where it is looked for.
- **Beacons are matched twice.** A `navigator.sendBeacon()` call is a POST with
  `Sec-Fetch-Mode: no-cors` and `Sec-Fetch-Dest: empty` — byte-for-byte what a
  no-cors `fetch()` sends, with no header separating them (uBO is simply told
  which is which by the browser). A request of exactly that shape is matched as
  the fetch it appears to be, and if nothing matched, asked about once more as a
  `ping`, so `$ping` rules apply without `$xhr` rules losing anything. The
  tradeoff: a genuine no-cors `fetch` POST can also be caught by a `$ping` rule.
- **Cosmetic (`##`) rules** apply to HTML sent plain or as gzip, deflate or
  br. Adblock takes everything else, such as zstd, out of `Accept-Encoding` on
  the requests whose answer it may have to read. A page it changes is unpacked and
  goes to the browser unpacked; anything it does not change stays compressed. A page
  over 4 MiB unpacked, or sent as zstd anyway, is not changed. Text *encoding* is not a
  constraint — splicing happens on raw bytes, so a windows-1252 or Shift_JIS
  page, or one with a single bad byte, is filtered like any other.
- **Cert-pinned / bypassed hosts.** Some hosts (e.g. Apple's own `*.apple.com`)
  are pinned by the client, so MITM fails; `||host^` rules are enforced at the
  CONNECT stage instead. A rule that answers differently depending on whether the
  browser is navigating to the host or fetching from it — `$third-party` and
  `$domain=` both do — is deliberately not enforced there, because refusing early
  on a guess means a site that will not load at all. Such a host is only blocked
  once it can be read inside the tunnel, so on a pinned host it gets through.
  Traffic that skips the proxy entirely (HTTP/3/QUIC, OS proxy-bypass lists)
  can't be filtered here — block those via DNS, `/etc/hosts`, or an app-layer
  firewall on the client.

---

## Cosmetic filtering

Cosmetic rules hide the leftovers that request blocking can't: the empty ad
slot, the placeholder, the "disable your ad blocker" overlay. Three kinds come
out of the engine, and they need different amounts of work.

**Hide rules** (`example.com##.ad-banner`) become one `display:none !important`
line each. Site-specific ones ship in full, because the URL says which site it
is.

**Unbreak rules** (`example.com##body:style(overflow: auto !important)`) are
pure CSS too, and go in right after the hide rules so they win on a shared
element. These matter more than their small count suggests: hiding a modal
without restoring the page's scroll leaves it frozen, which is worse than not
filtering at all.

**Operator rules** (`:has-text()`, `:upward()`, `:xpath()`, `:matches-css()`,
`:matches-attr()`, `:matches-path()`, `:min-text-length()`) select by something
a stylesheet cannot express, and **action rules** (`:remove()`,
`:remove-attr()`, `:remove-class()`) do something CSS cannot do — CSS can make
an element invisible, it cannot take it out of the document, and some
anti-adblock code checks for presence rather than visibility. An operator can
come first (`:matches-path(/search) .ad`), and more CSS can follow one
(`.ad:upward(2) > .label`).

Both need a live page, so adblock puts a small evaluator
(`src/adblock/injected/procedural_runtime.js`) into the page with the page's own rules
already in it — like the cosmetic CSS and the scriptlets, this happens inside
adblock and the proxy only forwards the result. What a rule means is adblock's
to decide. The evaluator walks each rule's operator chain against the real DOM, applies
the action, and re-runs on
a debounced `MutationObserver` for content that arrives later. Every action
checks the page's current state before changing anything, so a pass with
nothing to do makes no edit — which is both what stops its own edits from
waking it in a loop, and what lets it re-apply a rule the page has undone.
Unlike the class/id lookup below it asks the admin server nothing, so it works
in every browser.

The engine is built with its `css-validation` feature on so it classifies these
correctly — without it the engine treats them as plain CSS and they end up
emitted into pages as invalid rules. Rules the evaluator is injected for count
as an inline script, so those pages have their CSP stripped or edited like any
other injection.

### Generic rules and pages that build themselves

Generic rules (`##.adsbox`, matching anywhere) number in the hundreds of
thousands, so they can't all be sent. Instead adblock scans the served HTML
for class and id names and sends only the generic rules that match one.

That works on a page that arrives as finished HTML. It fails on a page that
arrives nearly empty and builds itself in JavaScript, which is most large sites
now — by the time the ad container exists, the one chance to look has passed.

So adblock also puts in a small script that watches for new elements, batches
up any class or id name it hasn't asked about, posts them to `/__abx/cosmetic`
on the page's own address, and applies the CSS that comes back. Names are deduplicated,
sent at most 500 per request, and the whole thing stops after 20 rounds so a
page that rewrites itself forever can't ask forever.

Two things to know about it:

- It has its own switch, **Live-DOM runtime**, next to the cosmetic-CSS one and
  on by default — it costs a script tag and a request per page, so it is worth
  turning off separately from the CSS.
- Because it is an inline script, it strips or edits CSP on the pages it goes
  into, the same way scriptlet injection does. That happens with scriptlet
  injection switched off too.

---

## Scriptlet injection

uBlock Origin neutralizes many ads/anti-adblock with **scriptlets** — small JS
snippets invoked by `##+js(name, args…)` filter rules (e.g.
`##+js(set-constant, adConfig, {})`). Network + cosmetic filtering can't do this;
it needs code running in the page.

It's **on by default**. Because it strips or edits Content-Security-Policy, it
has its own switch in the dashboard's adblocker **Settings** tab, next to the
cosmetic-CSS and live-DOM runtime switches; all three persist to
`data/settings/adblock.json`. Both the rules and the decision to apply them are
adblock's; the proxy only forwards the page that comes back.

Adblock loads the library from `data/scriptlets/scriptlets.json` — a JSON array
of `adblock::resources::Resource` objects (the adblock-rust format). A
pre-generated copy ships in the repo and in the Docker image, so scriptlets work
out of the box. If the file is missing or damaged, the proxy starts without
scriptlets and logs a warning.

The same file holds the `$redirect` stand-in bodies, which apply whether or not
scriptlet injection is on. So the file is loaded whenever it exists; the
**Scriptlet injection** switch controls injection, not loading.

### Trusted scriptlets

Scriptlets named `trusted-*` can do more to a page, such as set cookies or change
what it receives. Only your own rules and uBlock Origin's own lists can use them,
the same as in uBlock Origin. In any other list, a rule that uses one does nothing.
Copy the rule into your own rules if you want it.

### Refreshing the library

The library is uBO-derived and updates over time. It's regenerated from a
uBlock Origin checkout by `tools/convert-ubo-scriptlets.mjs`, which *evaluates*
uBO's ESM modules (importing them fires each `registerScriptlet(...)`), reads
every scriptlet's canonical source via `fn.toString()`, and emits the full
library — scriptlets, their `.fn` dependencies, trusted scriptlets, and
web-accessible stubs. The stubs include the non-JavaScript stand-ins
`$redirect` serves (`1x1.gif`, `noop-1s.mp4`, `noop.txt`, …), read as bytes so
the binary ones survive. Two ways to run it:

- **From the CLI** (any machine with Node):

  ```bash
  git clone --depth 1 --branch 1.78.2 https://github.com/gorhill/uBlock.git /tmp/ubo
  node tools/convert-ubo-scriptlets.mjs /tmp/ubo data/scriptlets/scriptlets.json
  ```

- **At runtime**, from the dashboard's **Scriptlets → "Update from uBO"** button,
  or automatically by the hourly auto-updater (when `data/scriptlets/scriptlets.json` is
  older than `adblock.auto_update_hours`). The proxy asks GitHub for the newest uBO
  release (not a beta, and not the unfinished main branch), downloads its tarball
  through its own HTTP client, extracts it with `tar`, and runs the converter.
  That last step needs a JS runtime: the proxy uses **[LLRT](https://github.com/awslabs/llrt)**
  (AWS's ~14 MB QuickJS runtime, shipped in the Docker image) if it's on `PATH`,
  otherwise **Node**.

  > uBO's scriptlets are self-registering ESM modules — the name→source→dependency
  > catalog only exists *after the JS runs* — so this conversion step is
  > inherently a JS job; there's no static file to read. LLRT lets it happen
  > inside a slim container without bundling full Node.

How injection works:

- For each HTML page, matching `##+js(…)` rules are resolved to JS (dependencies
  inlined, args substituted) and injected as a `<script>` right after `<head>`,
  so it runs before the page's own scripts.
- **CSP is stripped** on every HTML response an inline script goes into, because
  a strict `Content-Security-Policy` would otherwise refuse it. This is a real,
  site-wide security downgrade — the tradeoff for the feature being on by
  default. Only `frame-ancestors` is kept, which says who may put the page in a
  frame. Note it is keyed on *any* injected script, so the live-DOM cosmetic
  runtime triggers it too; turning **Scriptlet injection** off no longer
  guarantees the CSP survives. A policy in a `<meta>` tag is emptied too, and so
  is one that comes with a "not changed" answer for a page the browser saved. The
  next section is how to keep it.
- The **Scriptlets** dashboard tab and the `scriptlets injected` log lines show
  which scriptlets fired into which page, for debugging.

### Keeping the site's security policy

**Keep the site's security policy**, in the adblocker **Settings** tab, edits a
site's CSP instead of stripping it. It is off by default. The site stays protected
from scripts that someone else puts into it.

- Our `<script>` and `<style>` tags carry a nonce, and the policy is made to name
  it. Each site has its own, made from a secret in `data/settings/script-nonce.key`.
  It stays the same, so a page the browser saved still works. That also means a
  script already running on the site could read it and use it again.
- A policy that already lets every inline script run gets no nonce, because adding
  one would stop the site's own.
- The policy also gets the addresses our scripts ask under `/__abx/`. With
  **HaramBlur — In Browser** on, it gets the blur's worker file and `data:` pictures
  too, and a `sandbox` gets `allow-scripts` and `allow-same-origin`. Otherwise
  `sandbox` is left alone.
- The Trusted Types rules are removed. They would stop our scripts.
- A policy in a `<meta>` tag gets the same edits. So does a report-only one.
- A policy that can't be read is stripped as before.

Some scriptlets add more script to the page later, and a kept policy can stop that.
If ads come back on a site, turn the switch off.

---

## Rule-type tester

`http://127.0.0.1:8081/test` runs one probe per rule type and reports which ones
your blocker actually enforced. It is deliberately independent of everything
else here: every verdict is reached inside the browser, so the same page works
with this proxy, with uBlock Origin and the proxy switched off, or with no
blocker at all. Use it to check the claims in
[docs/UBO_PARITY.html](docs/UBO_PARITY.html) against a real browser.

It has an on/off switch under **Settings → Setup**. It is on by default; off,
nothing under `/test` is served — no page, no filter list, no test assets. The
choice is persisted to `data/settings/tester.json` and applies immediately.

The run is paced, one group at a time. While a group runs the page shows that
group's name and the rule types in it, replacing the previous line rather than
stacking up a transcript. A group is the smallest thing the page can name as it
runs: its probes have to be in flight together, because the server is asked once
at the end which of them arrived. A full run takes about fifteen seconds.

**Every row is enforced or not enforced.** There is no third verdict and no
gate. Each rule type stands on its own probe, so a rule missing from the list
fails its own row and no other. A row whose probe could not be made — a
third-party host that never reached the server, a frame that never reported —
reads as not enforced, and the *What happened* column says which.

**The last two columns are not results.** *This project* and *uBO* are what
[docs/UBO_PARITY.html](docs/UBO_PARITY.html) says each of the two supports, so a
row that is meant to be red reads differently from a regression. uBO is the
parity target in that document, so every rule type on the page is one uBO has
and the column reads `full` unless the support is conditional: `firefox` means
only uBO on Firefox has it, because Chrome exposes no API for it; `trusted`
means uBO drops the rule unless **Trust my filters** is ticked. The *No setup
needed* rows are hosts and selectors rather than rule types, so there the column
means uBO's default lists cover them.

**Copy result** turns the finished run into plain text — the two counts, the
page address, the browser, then one line per row, each carrying both columns.
Paste it into a bug report instead of the table.

How a verdict is reached:

- **Network rules** — the page requests one asset per type (`$script` from a
  `<script>`, `$font` through `FontFace`, `$ping` from `sendBeacon`, `$other`
  from a prefetch, and so on) and then asks the server which of them arrived. An
  asset that never arrived was stopped. Each probe has to be the request type the
  rule names — a `fetch()` is an `$xmlhttprequest` whatever it asks for. The
  fiddly kinds have an unfiltered twin, so "nothing arrived" cannot be mistaken
  for a block when the browser never issued the request.
- **Options decided after the request goes out** — `$header=` and
  `$requestheader=` cannot be read off the server, which sees the request either
  way. They are judged on the response never arriving, against a twin sent to the
  same URL without the header.
- **Cosmetic rules** — a fixture per operator, checked with `getComputedStyle`
  or for the node still being there. `:others()` gets a frame of its own: it
  hides every sibling up to `<body>`, so on a shared page it hid most of the
  other fixtures and turned their rows green for the wrong reason.
- **Scriptlets** — a `set-constant` rule the page reads back, plus
  `abort-on-property-read` and `nowebrtc`.
- **URL and body rewrites** — the server reports the URL it actually received,
  so `$removeparam`, `$uritransform` and friends are read off that.
- **Header rules** — `$csp` and `$inline-script` are probed with an iframe whose
  inline script reports back. Silence is the block.

The last section needs no setup: it requests real ad hosts that every general
list carries. Those requests are sent `no-cors`, because a cross-origin request
to an ad host fails for want of an allow-origin header whether a blocker is
there or not — reading that failure as a block made all eight rows pass with
nothing installed. With `no-cors` the only thing that can stop the request is
the browser itself, and `redirect: "error"` catches the other kind of block, the
stand-in a blocker swaps in by redirecting. The trade is that a host which
legitimately redirects reads as blocked, and that a machine with no route to
those hosts reads the same as a machine that is blocking them.

Everything else needs rules aimed at the page, so it serves its
own list at `/test/rules.txt`. The list only touches `/test/a/` paths and the
page's own classes, and is written for the host that asked for it — take it from
the address you open the tester on, because a copy made on `localhost` does
nothing on a LAN address.

To load it into uBlock Origin: press **Copy the list** on the test page, click
the uBO toolbar icon, click the gears icon to open the dashboard, open the **My
filters** tab, paste into the box, tick **Trust my filters**, press **Apply
changes**, then reload the test page. Do it that way rather than subscribing —
uBO only trusts that box, and it discards `$replace`, `$urlskip` and
`$uritransform` from any list it does not trust. In this project's own
dashboard, add the same URL as a blocklist.

`$document` and `$popup` need a tab or a window, so they sit behind buttons
below the table.

Four rule types are awkward enough to be worth naming:

- **`$permissions=`** is probed with fullscreen. The frame is embedded with
  `allow="fullscreen"`, so `document.fullscreenEnabled` is true in it unless the
  header takes that away. Fullscreen is the one policy-gated feature a page can
  read without asking the user for anything.
- **`##^responseheader()`** is probed with a cookie. `respheader.html` is the one
  asset served with a `Set-Cookie`, named after the run so no earlier run can
  fake it. If the rule stripped the header the frame finds no cookie.
- **`$ipaddress=`** has two rules, one for `loopback` and one for `lan`.
  Whichever describes the address you opened the page at should block and the
  other should not, so a blocker that drops the option and one that reads it as
  a plain block are both told apart from one that honours it.
- **`:if()`** is scoped to the third-party host and probed in a frame served
  from there. uBO throws while compiling `:if()`, and the throw takes down every
  other procedural rule compiled alongside it — eighteen rows for one. Blockers
  compile per host, so keeping it off the page's own host keeps the damage
  inside that frame. If the third-party host does not reach this server the row
  says so instead.

`$cname` is the one type with no probe at all: it needs a real CNAME record
pointing a first-party name at an ad host, which this server cannot create. It
still has a row, and the row says that.

Three things about the host you open it on:

- **Testing this project's proxy needs a name, not loopback.** Browsers send
  loopback addresses straight to the server and never to a proxy, so a page
  opened on `localhost` or `127.0.0.1` never passes through it and every row
  reports not enforced. Add a DNS rewrite of `*.test` to
  `127.0.0.1` and open the page at `http://tester.test:8081/test` instead. The
  browser hands the name to the proxy, the proxy resolves it through the DNS
  module, and the request comes back to the admin server. Keep the port in the
  URL — a rewrite changes the address, not the port.
- **Generic cosmetic rules need a registrable domain.** Blockers switch generic
  cosmetic filtering off on a bare IP or a single-label name like `localhost`.
  On such a host those rows cannot pass, and say so in the *What happened*
  column — the `*.test` rewrite above fixes this too.
- **uBO needs the list trusted.** Paste `/test/rules.txt` into *My filters* and
  tick *Trust my filters*; uBO discards `$replace`, `$urlskip` and
  `$uritransform` from an untrusted list, whichever list it is.

Third-party rows need a second host with a different registrable domain that
still reaches this server. On `localhost` the page uses `127.0.0.1` and the
other way round. On any other name it uses `thirdparty.test`, which the same
`*.test` rewrite already covers.

**Testing the proxy over plain HTTP understates it.** Browsers attach
`Sec-Fetch-Dest` only to a potentially trustworthy origin, so on an `http://`
page the proxy never learns what a request was for and has to guess from
`Accept`, which separates pages from images and little else. Every rule that
names a type other than `$image` or `$document` — `$script`, `$stylesheet`,
`$font`, `$media`, `$subdocument`, `$xmlhttprequest`, `$object`, `$other`,
`$ping` — reads as not enforced there, and does match once the same request
arrives over HTTPS. Read the plain-HTTP run as a floor, not a score.

A few rows cannot go green in a given browser, for reasons that are not this
page's doing. `$replace` needs `webRequest.filterResponseData`, which is
Firefox-only, and `##^` HTML filtering is Firefox-only for the same reason — on
Chromium both are red however good the blocker is. `$ghide` is commonly honoured
only on a top-level document, which the probe frame cannot be, so that row is
usually red against a blocker that does implement it. `:if()` is not probed at
all: uBO throws while compiling one and the throw takes every other procedural
rule on the page with it, so testing it would cost eighteen other rows. It is a
deprecated alias for `:has()`, which is tested.

A score on its own says little. Read it against a run of the same browser with
the blocker switched off — the gap between the two is the part that means
something.

One caveat when testing **this project** rather than an extension: the page has
to reach you *through* the proxy. Browsers and OS proxy settings bypass loopback,
so open the dashboard on the machine's LAN address and keep that address out of
the excluded hosts. Testing an extension needs none of that — turn the proxy off
and the page still works, which is the point of the module calling nothing.

---

## Testing

```bash
cargo nextest run             # unit + integration + the boundary lint
./scripts/check-boundaries.sh # just the boundary lint
```

Covers ad-block match/allow/disabled, `$redirect` body decoding and
`$removeparam` URL rewriting, runtime list add/rebuild, list-store
reconciliation (in-memory store), the blocklist fetch flow (canned downloader,
no network), the request/response/CONNECT pipeline decisions (target, type,
cosmetic injectability, deny/tunnel/MITM), which page a request is judged
against (a navigation as its own source, the page a client was last on, and the
stand-in used when there is none),
the IO shell driven in-process through its seams (canned
upstream/DNS/clock), request-log recording, captures (buffered and streaming),
on-demand capture (filter, unpacking, WebSocket messages, both sides of a changed
page, blocked and failed requests, excluded tunnels, one page at a time),
DNS upstream parsing/health and listener control, the admin API end-to-end
in-process, the upstream HTTP client (loopback, redirects, HTTP/2 over TLS with connection reuse and first requests sharing a connection, an address that does not answer, WebSocket upgrades, header-name case), cosmetic CSS
generation (hide, `:style()`, and splitting operator rules out to the
procedural evaluator), `$csp` header application, beacon re-matching, injection
into non-UTF-8 pages, the live-DOM runtime and its endpoint, scriptlet
resolution + naming, and config validation/exclusions.

`tests/boundaries.rs` is the module-boundary lint: it fails on any cross-module
`use` that skips a module's `api` facade or takes an edge the architecture
doesn't allow. CI runs it on every push and PR alongside the build and tests.

`.github/workflows/audit.yml` checks the packages in `Cargo.lock` for known
security problems with `cargo audit`, on every push to `main`, every PR, and every
Monday. It fails when it finds one.

## License

MIT OR Apache-2.0.
