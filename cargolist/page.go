package cargolist

import (
	"bytes"
	"fmt"
	"html/template"
	"strings"
)

const (
	site       = "https://rattlery.dev"
	pageFile   = "index.html"
	searchFile = "search.json"
	example    = ownerLogin + "__hex"
)

// The files host takes no script or outside file, and shows this style only if its policy allows it.
const pageText = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light dark">
<title>Rattlery for cargo rattle</title>
<style>
:root { color-scheme: light dark; --bg: #fff; --text: #383838; --muted: #5b5b56;
  --line: #e2ddcd; --code: #f1f2ee; --link: #0a7d63; }
@media (prefers-color-scheme: dark) {
  :root { --bg: #1c1c1b; --text: #f1eee3; --muted: #c2bfb5; --line: #403e3a; --code: #282827; --link: #2fdc9a; }
}
body { margin: 0; background: var(--bg); color: var(--text); font: 1rem/1.55 system-ui, sans-serif; }
main { max-width: 60rem; margin: 0 auto; padding: 2rem 1rem 4rem; }
h1 { font-size: 1.75rem; line-height: 1.2; margin: 0 0 1rem; }
h2 { font-size: 1.25rem; margin: 2.5rem 0 .75rem; }
a { color: var(--link); text-decoration: none; }
a:hover { text-decoration: underline; }
code { font-family: ui-monospace, Consolas, "DejaVu Sans Mono", monospace; font-size: .875rem; }
.cmd { margin: .5rem 0 1rem; padding: .75rem 1rem; background: var(--code); border-radius: 6px;
  overflow-wrap: anywhere; }
.cmd code { user-select: all; }
p:not(.cmd) code { white-space: nowrap; }
table { width: 100%; border-collapse: collapse; }
th, td { text-align: left; vertical-align: top; padding: .6rem 1rem .6rem 0; border-bottom: 1px solid var(--line); }
th { font-size: .8125rem; font-weight: 600; color: var(--muted); }
td:first-child { font-weight: 600; white-space: nowrap; }
td:last-child { padding-right: 0; }
@media (max-width: 40rem) {
  thead { display: none; }
  tr { display: flex; flex-wrap: wrap; justify-content: space-between; column-gap: 1rem;
    padding: .75rem 0; border-bottom: 1px solid var(--line); }
  td { padding: 0; border: 0; }
  td:first-child { white-space: normal; overflow-wrap: anywhere; }
  td:last-child { flex-basis: 100%; color: var(--muted); }
}
</style>
</head>
<body>
<main>
<h1>Rattlery for cargo rattle</h1>
<p>Rattle packages you can add with the foundation's <code>cargo rattle</code>. They come from Rattlery,
the package hub for Rattle. Rattlery publishes these libraries from
<a href="https://github.com/rattlery/seeds">public source</a>.
It re-checks their proofs on its own servers, and each package's page shows the result so far.</p>
<h2>First try</h2>
<p>On x86-64 Linux with AVX2, with cargo and Python 3.11 or newer installed.</p>
<p class="cmd"><code>curl -fsSL https://rattlefoundation.org/install.sh | sh &amp;&amp; . ~/.rattle/env</code></p>
<p class="cmd"><code>cargo rattle new app &amp;&amp; cd app</code></p>
<p class="cmd"><code>cargo rattle add {{.Example}} --index {{.Base}}</code></p>
<p>Then add <code>hex</code> to the deps of <code>app</code> in <code>Rattle.json</code>:</p>
<p class="cmd"><code>"deps": ["std", "hex"]</code></p>
<p>For another package, use its name from the table. In deps, leave out <code>rattlery__</code>
and write <code>-</code> as <code>_</code>.</p>
<h2>Packages</h2>
<p>With rtly, Rattlery's own package manager, you do not need the steps above.
See <a href="{{.Site}}">rattlery.dev</a>.</p>
<table>
<thead>
<tr><th>Package</th><th>Version</th><th>Description</th></tr>
</thead>
<tbody>
{{- range .Rows}}
<tr><td><a href="{{$.Site}}/{{.Full}}">{{.Name}}</a></td>
<td>{{.Version}}{{if .Yanked}} (yanked){{end}}</td><td>{{.Description}}</td></tr>
{{- end}}
</tbody>
</table>
</main>
</body>
</html>
`

type row struct {
	found

	Full string
}

func page(base string, entries []found) ([]byte, error) {
	rows := make([]row, len(entries))
	for i, entry := range entries {
		full := addressOf(entry.Description)
		rows[i] = row{found: entry, Full: full}
		rows[i].Description = strings.TrimSuffix(entry.Description, " ("+full+")")
	}

	parsed, err := template.New(pageFile).Parse(pageText)
	if err != nil {
		return nil, fmt.Errorf("cargolist: parse the page: %w", err)
	}

	var buf bytes.Buffer

	err = parsed.Execute(&buf, struct {
		Base, Site, Example string
		Rows                []row
	}{Base: base, Site: site, Example: example, Rows: rows})
	if err != nil {
		return nil, fmt.Errorf("cargolist: fill the page: %w", err)
	}

	return buf.Bytes(), nil
}
