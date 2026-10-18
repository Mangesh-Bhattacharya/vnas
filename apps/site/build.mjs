// Builds the public website: the landing page plus docs/*.md rendered to HTML.
// Markdown is rendered by GitHub's own API (same output as github.com), so there is no
// site generator to maintain. Usage: node apps/site/build.mjs [outDir]   (GITHUB_TOKEN optional)
import { copyFile, mkdir, readdir, readFile, rm, writeFile } from "node:fs/promises";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..", "..");
const out = process.argv[2] ?? join(root, "apps", "site", "dist");
const docsDir = join(root, "docs");

const titles = {
  OPERATOR_MANUAL: "Operator manual", DEPLOYMENT: "Deployment", SECURITY: "Security model",
  ARCHITECTURE: "Architecture", API: "API", SYNC: "Sync & offline", AI: "AI assistant", ROADMAP: "Roadmap",
};
const order = Object.keys(titles);

// GitHub-style heading ids ("9. Reporting vulnerabilities" -> "9-reporting-vulnerabilities"), de-duplicated.
function addHeadingIds(html) {
  const seen = new Map();
  return html.replace(/<h([1-6])>([\s\S]*?)<\/h\1>/g, (_, level, inner) => {
    const base = inner.replace(/<[^>]+>/g, "").toLowerCase().trim().replace(/[^\p{L}\p{N}\s-]/gu, "").replace(/\s/g, "-");
    const n = seen.get(base) ?? 0;
    seen.set(base, n + 1);
    return `<h${level} id="${n ? `${base}-${n}` : base}">${inner}</h${level}>`;
  });
}

async function render(text) {
  const headers = { Accept: "application/vnd.github+json", "Content-Type": "application/json", "User-Agent": "vnas-site-build" };
  if (process.env.GITHUB_TOKEN) headers.Authorization = `Bearer ${process.env.GITHUB_TOKEN}`;
  const res = await fetch("https://api.github.com/markdown", { method: "POST", headers, body: JSON.stringify({ text, mode: "gfm" }) });
  if (!res.ok) throw new Error(`GitHub markdown API: ${res.status} ${await res.text()}`);
  return addHeadingIds(await res.text())
    .replaceAll('id="user-content-', 'id="') // GitHub prefixes footnote ids; plain ids make #anchors work here
    .replace(/href="(?:\.\/)?([A-Z_]+)\.md(#[^"]*)?"/g, (_, name, hash = "") => `href="${name}.html${hash}"`)
    .replace(/href="\.\.\/README\.md"/g, 'href="../"');
}

const page = (name, body) => `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${titles[name] ?? name} · vNAS</title>
<meta name="color-scheme" content="light dark">
<link rel="icon" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 16 16'%3E%3Crect x='3' y='3' width='10' height='10' rx='3' fill='%23d36000'/%3E%3C/svg%3E">
<link rel="preconnect" href="https://fonts.googleapis.com">
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link href="https://fonts.googleapis.com/css2?family=IBM+Plex+Mono:wght@400;500&family=IBM+Plex+Sans:wght@400;500;600&display=swap" rel="stylesheet">
<script>try { var t = localStorage.getItem("vnas-theme"); if (t === "light" || t === "dark") document.documentElement.dataset.theme = t; } catch (e) {}</script>
<link rel="stylesheet" href="docs.css">
</head>
<body>
<header class="bar"><div class="wrap">
  <a class="logo" href="../"><i></i>vNAS</a>
  <nav aria-label="Documentation">${order.map((n) => `<a href="${n}.html"${n === name ? ' aria-current="page"' : ""}>${titles[n]}</a>`).join("")}</nav>
</div></header>
<main class="wrap"><article class="doc">${body}</article></main>
<footer class="wrap foot">Licensed AGPL-3.0-or-later · vNAS is pre-1.0 software. Keep backups. · <a href="../">Home</a></footer>
</body>
</html>
`;

const css = `:root{--surface:#fbfaf9;--raised:#fff;--sunken:#f0eeec;--text:#13110f;--text-muted:#656360;--border:#dfdedc;--primary:#d36000;--primary-text:#b35100;
--sans:"IBM Plex Sans",-apple-system,BlinkMacSystemFont,"Segoe UI",system-ui,sans-serif;--mono:"IBM Plex Mono",ui-monospace,"SF Mono",Menlo,monospace;color-scheme:light}
@media (prefers-color-scheme:dark){:root:not([data-theme="light"]){--surface:#0a0907;--raised:#13110f;--sunken:#050403;--text:#f0eeec;--text-muted:#918f8c;--border:#2a2926;--primary-text:#ff9a3d;color-scheme:dark}}
:root[data-theme="dark"]{--surface:#0a0907;--raised:#13110f;--sunken:#050403;--text:#f0eeec;--text-muted:#918f8c;--border:#2a2926;--primary-text:#ff9a3d;color-scheme:dark}
*{box-sizing:border-box}body{margin:0;background:var(--surface);color:var(--text);font:16px/1.65 var(--sans)}
.wrap{max-width:52rem;margin:0 auto;padding-inline:max(16px,4vw)}
.bar{position:sticky;top:env(safe-area-inset-top,0px);background:var(--surface);border-bottom:1px solid var(--border);z-index:1}
.bar .wrap{display:flex;flex-wrap:wrap;align-items:center;gap:.5rem 1.25rem;padding-block:.75rem}
.logo{display:inline-flex;align-items:center;gap:.5rem;font-weight:600;color:var(--text);text-decoration:none}
.logo i{width:12px;height:12px;border-radius:3px;background:var(--primary)}
nav{display:flex;flex-wrap:wrap;gap:.25rem .9rem;font-size:.875rem}nav a{color:var(--text-muted);text-decoration:none}
nav a:hover,nav a[aria-current]{color:var(--text)}nav a[aria-current]{text-decoration:underline;text-underline-offset:4px;text-decoration-color:var(--primary)}
.doc{padding-block:2rem 3rem}.doc h1{font-size:2rem;line-height:1.2;letter-spacing:-.01em;margin:0 0 1rem}
.doc h2{font-size:1.35rem;margin:2.2rem 0 .6rem;padding-top:.6rem;border-top:1px solid var(--border)}.doc h3{font-size:1.1rem;margin:1.6rem 0 .4rem}
.doc a{color:var(--primary-text)}.doc .anchor{display:none}
.doc code{font:.875em var(--mono);background:var(--sunken);padding:.1em .35em;border-radius:5px}
.doc pre{overflow-x:auto;background:var(--sunken);border:1px solid var(--border);border-radius:8px;padding:1rem;line-height:1.45}.doc pre code{background:none;padding:0}
.doc .markdown-heading{position:relative}
.doc table{display:block;overflow-x:auto;border-collapse:collapse;margin:1rem 0;font-size:.925rem}
.doc th,.doc td{border:1px solid var(--border);padding:.45rem .7rem;text-align:left;vertical-align:top}.doc th{background:var(--raised)}
.doc blockquote{margin:1rem 0;padding:.2rem 1rem;border-left:3px solid var(--primary);color:var(--text-muted)}
.doc img{max-width:100%}.foot{padding-block:1.5rem 2.5rem;border-top:1px solid var(--border);color:var(--text-muted);font-size:.85rem}.foot a{color:inherit}
`;

await rm(out, { recursive: true, force: true });
await mkdir(join(out, "docs"), { recursive: true });
await copyFile(join(root, "apps", "site", "index.html"), join(out, "index.html"));
await writeFile(join(out, ".nojekyll"), "");
await writeFile(join(out, "README.md"), `# vNAS website

Live at https://mangesh-bhattacharya.github.io/vnas-site/

This repository is generated: the landing page and docs are built and pushed here automatically
from the vNAS source. Changes made directly here are overwritten on the next deploy.

- Feedback and bugs: [open an issue](https://github.com/Mangesh-Bhattacharya/vnas-site/issues)
- Security problems: [report privately](https://github.com/Mangesh-Bhattacharya/vnas-site/security/advisories/new), not in a public issue
`);
await writeFile(join(out, "docs", "docs.css"), css);
const names = (await readdir(docsDir)).filter((f) => f.endsWith(".md")).map((f) => f.slice(0, -3));
for (const name of names) {
  const html = await render(await readFile(join(docsDir, `${name}.md`), "utf8"));
  await writeFile(join(out, "docs", `${name}.html`), page(name, html));
  console.log(`docs/${name}.html`);
}
await writeFile(join(out, "docs", "index.html"), `<!doctype html><meta http-equiv="refresh" content="0; url=OPERATOR_MANUAL.html"><a href="OPERATOR_MANUAL.html">Operator manual</a>`);
console.log(`site built in ${out}`);
