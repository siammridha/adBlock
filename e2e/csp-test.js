#!/usr/bin/env node
// Opens pages with strict security policies through the already-running proxy, in
// a real browser, with "Keep the site's security policy" off and on. On each one
// our script, our styles, the live-DOM request and the blur must all work. With
// the switch on, a script that the site did not allow must not run.
//
// Needs agent-browser, the system Chromium, the picture detector's files in
// data/blur-model, and the internet, because the blur loads TensorFlow.js from a
// CDN. Set ADMIN and PROXY for a proxy on other ports. Every setting it changes
// is put back at the end. Name pages to open only those: node e2e/csp-test.js self none
const { execFile } = require("child_process");
const fs = require("fs");
const http = require("http");
const path = require("path");

const ADMIN = process.env.ADMIN || "http://127.0.0.1:8081";
const PROXY = process.env.PROXY || "http://127.0.0.1:8080";
const CHROMIUM = process.env.CHROMIUM || "/usr/bin/chromium";
// Not 127.0.0.1, where EasyList switches off the rules the live-DOM check needs.
const HOST = "127.0.0.2";
const SESSION = "adblock-csp";
const ONLY = process.argv.slice(2);
const WAIT_MS = 20000;

const MODEL = path.join(__dirname, "..", "data", "blur-model");
const PERSON = fs.readFileSync(path.join(MODEL, "test-person.jpg"));

// `strict`: the policy forbids the inline script nobody allowed. `keptOnly`: a policy
// that only the switch deals with, so the page is skipped with the switch off.
const PAGES = {
  self: { strict: true, headers: { "content-security-policy": "default-src 'self'; object-src 'none'" } },
  none: { strict: true, headers: { "content-security-policy": "default-src 'none'; img-src 'self'; base-uri 'none'" } },
  dynamic: {
    strict: true,
    headers: {
      "content-security-policy":
        "script-src 'nonce-site' 'strict-dynamic' 'unsafe-inline' https:; require-trusted-types-for 'script'; " +
        "trusted-types site, style-src 'self'; connect-src 'self'; worker-src 'self'",
    },
  },
  inline: { strict: false, headers: { "content-security-policy": "default-src 'self' 'unsafe-inline'" } },
  meta: { strict: true, keptOnly: true, meta: "default-src &#39;self&#39;" },
  sandbox: { strict: true, headers: { "content-security-policy": "sandbox allow-forms; default-src 'self'" } },
  isolated: {
    strict: true,
    headers: {
      "content-security-policy": "default-src 'self'",
      "cross-origin-embedder-policy": "require-corp",
      "cross-origin-opener-policy": "same-origin",
    },
  },
  // Answers "not changed" the second time, with its policy in the answer.
  saved: {
    strict: true,
    keptOnly: true,
    etag: '"1"',
    headers: { "content-security-policy": "default-src 'self'" },
  },
};

const site = http.createServer((req, res) => {
  const name = req.url.split("?")[0].slice(1);
  if (name === "person.jpg") {
    res.writeHead(200, { "content-type": "image/jpeg" });
    return res.end(PERSON);
  }
  const page = PAGES[name];
  if (!page) {
    res.writeHead(404);
    return res.end();
  }
  const headers = { "content-type": "text/html", ...page.headers };
  if (page.etag) Object.assign(headers, { etag: page.etag, "cache-control": "no-cache" });
  if (page.etag && req.headers["if-none-match"] === page.etag) {
    page.again = true;
    res.writeHead(304, headers);
    return res.end();
  }
  res.writeHead(200, headers);
  res.end(`<!doctype html><html><head>
${page.meta ? `<meta http-equiv="Content-Security-Policy" content="${page.meta}">` : ""}
<script nonce="site">window.siteRan = true</script>
<script>window.strangerRan = true</script></head>
<body><div class="csp-test-ad">ad</div><img id="p" src="/person.jpg" width="400"></body></html>`);
});

const browser = (...args) =>
  new Promise((done) => {
    const all = ["--session", SESSION, "--executable-path", CHROMIUM];
    // The blur's worker does not get agent-browser's own way of accepting our CA.
    all.push("--args", "--no-sandbox,--disable-dev-shm-usage,--ignore-certificate-errors,--proxy-bypass-list=<-loopback>");
    all.push("--proxy", PROXY);
    execFile("agent-browser", [...all, ...args], { timeout: 60000 }, (_, out) => done(out.trim()));
  });

async function api(route, body) {
  const answer = await fetch(ADMIN + route, {
    method: body ? "POST" : "GET",
    headers: body ? { "content-type": "application/json" } : {},
    body: body && JSON.stringify(body),
  });
  if (!answer.ok) throw new Error(`${route}: ${answer.status} ${await answer.text()}`);
  return answer.json();
}

// The element with the second class is added late, so only a rule fetched by the
// live-DOM script can hide it.
const LOOK = `(() => {
  let late = document.querySelector(".csp-test-late");
  if (!late) {
    late = document.createElement("div");
    late.className = "csp-test-late";
    late.textContent = "ad";
    document.body.appendChild(late);
  }
  const hidden = (el) => getComputedStyle(el).display === "none";
  return [
    hidden(document.querySelector(".csp-test-ad")) && "styles",
    hidden(late) && "live",
    document.getElementById("p").src.startsWith("data:") && "blur",
    window.strangerRan && "stranger",
  ].filter(Boolean).join(" ");
})()`;

async function look(url, want) {
  await browser("open", url);
  const end = Date.now() + WAIT_MS;
  let seen;
  do {
    seen = (await browser("eval", LOOK)).replace(/"/g, "");
    if (seen === want) break;
    await new Promise((r) => setTimeout(r, 500));
  } while (Date.now() < end);
  return seen;
}

(async () => {
  const saved = await api("/api/adblock");
  const custom = (await api("/api/blocklist?name=custom")).text || "";
  let failed = 0;
  await new Promise((r) => site.listen(0, HOST, r));
  const origin = `http://${HOST}:${site.address().port}`;
  try {
    await api("/api/blocklists", {
      name: "custom",
      rules: `${custom}\n${HOST}##.csp-test-ad\n##.csp-test-late`,
      replace: true,
    });
    for (const keep_csp of [false, true]) {
      await api("/api/adblock/config", {
        enabled: true, keep_csp, cosmetic: true, runtime: true, blur: true,
        blur_women: true, blur_men: true, blur_images: true, blur_regions: true, blur_marks: false,
      });
      for (const [name, page] of Object.entries(PAGES)) {
        if ((ONLY.length && !ONLY.includes(name)) || (page.keptOnly && !keep_csp)) continue;
        const stranger = !(keep_csp && page.strict);
        const want = "styles live blur" + (stranger ? " stranger" : "");
        const url = `${origin}/${name}?${keep_csp}`;
        let seen = await look(url, want);
        if (page.etag && seen === want) {
          page.again = false;
          await browser("open", "about:blank");
          seen = await look(url, want);
          if (!page.again) seen += " (the page was not asked for again)";
        }
        const ok = seen === want;
        failed += !ok;
        console.log(`${ok ? "ok  " : "FAIL"} switch ${keep_csp ? "on " : "off"} ${name}: ${seen}${ok ? "" : ` (want ${want})`}`);
      }
    }
  } finally {
    await browser("close");
    site.close();
    const back = {};
    for (const key of ["enabled", "keep_csp", "cosmetic", "runtime", "blur", "blur_women", "blur_men", "blur_images", "blur_regions", "blur_marks"]) {
      back[key] = saved[key];
    }
    await api("/api/adblock/config", back);
    await api("/api/blocklists", { name: "custom", rules: custom, replace: true });
  }
  process.exit(failed ? 1 : 0);
})().catch((e) => {
  console.error(e.message);
  process.exit(1);
});
