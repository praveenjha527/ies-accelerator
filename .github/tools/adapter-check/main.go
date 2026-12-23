// adapter-check validates every example in schemas/<Class>/<version>/examples
// the way an ONIX adapter's extended schema validation does, checks that every
// pack's attributes.yaml loads, and compares the findings with a baseline of
// known failures.
//
// The adapter (beckn-onix pkg/plugin/implementation/schemav2validator/
// extended_schema.go, v1.9.5) walks the message and selects every object,
// nested ones included, whose @context and @type are both strings. For each
// one it loads the @context URL with context.jsonld replaced by
// attributes.yaml, with kin-openapi following every $ref; picks the component
// named by @type, or else the one whose x-jsonld.@type is @type; removes
// @context and @type; and validates the rest. This tool does the same, with
// the kin-openapi version beckn-onix pins (go.mod), and reports every selected
// object, not only the first refusal. When several components share an
// x-jsonld.@type, ONIX picks one at random, so the tool validates against each
// of them. It follows the @context URL, as an adapter does unless it is
// configured with a local schema directory. ONIX up to v1.9.5 always removes
// @context and @type before validating; revisit that step when networks move
// to the release that validates them when the schema declares them
// (beckn/beckn-onix#975).
//
// ONIX selects nothing at the top level of an example whose @context is an
// array (the credentials) or absent (most MeterData v0.6 examples). The tool
// validates each such top-level object against the component named after its
// pack folder, with @context and @type removed. That check is stricter than
// ONIX and is reported as STRICT-FAIL.
//
// URLs under https://india-energy-stack.github.io/ies-accelerator/ are read
// from the checkout, limited to what scripts/stage_publication.sh publishes,
// so a pull request is checked with its own files. Every other URL
// (schema.nfh.global and the rest) is fetched live, which is why the check
// also runs on a schedule: a change on another site can break a pack here
// without any change in this repository.
//
// Findings, one per line. LOAD-FAIL, CONTEXT-FAIL, NO-TYPE and EXAMPLE-FAIL
// are refusals by ONIX; STRICT-FAIL is stricter than ONIX; FOLDER-REF,
// NO-COMPONENT and EXAMPLE-READ are repository checks.
//
//	FOLDER-REF    a $ref in attributes.yaml names a folder, not a file; the
//	              host answers a folder with an HTML page (a 404 on the IES
//	              site, a Jekyll page on schema.nfh.global) that the adapter
//	              cannot parse
//	LOAD-FAIL     the pack's attributes.yaml does not load, so the adapter
//	              refuses every object whose @context names the pack
//	NO-COMPONENT  attributes.yaml has no component named after its folder
//	CONTEXT-FAIL  an object the adapter selects names a schema, through its
//	              @context, that does not load (SCH_SCHEMA_ADAPTATION_FAILED)
//	NO-TYPE       an object the adapter selects has an @type that names no
//	              component in that schema (SCH_INVALID_ENTITY_TYPE)
//	EXAMPLE-FAIL  an object the adapter selects does not validate
//	STRICT-FAIL   a top-level object the adapter does not select does not
//	              validate against its pack's folder-named component
//	EXAMPLE-READ  an example file is not JSON, or its top level is not an
//	              object or an array of objects
//
// A fetch that still fails after the retries (a connection error, a 429 or a
// 5xx) makes the run inconclusive: the findings are printed, but the exit
// code is 2, so an outage is never mistaken for a refusal or added to the
// baseline.
//
// Usage: adapter-check <repoRoot> <baseline.tsv>
// Exit 1 when a finding is not in the baseline, 2 on a usage or baseline
// error, no packs, or an inconclusive run. A markdown summary goes to stdout
// and, when set, to $GITHUB_STEP_SUMMARY.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/getkin/kin-openapi/openapi3"
	"github.com/oasdiff/yaml"
)

const (
	site       = "https://india-energy-stack.github.io/ies-accelerator/"
	siteHost   = "india-energy-stack.github.io"
	sitePrefix = "/ies-accelerator/"
)

var (
	root   string
	client = &http.Client{Timeout: 30 * time.Second}
	mu     sync.Mutex
	remote = map[string][]byte{}
	rerr   = map[string]error{}
	// netErrs are fetches that still failed after the retries.
	netErrs = map[string]error{}
	// unpublished are the names scripts/stage_publication.sh leaves off the
	// site. Its rsync patterns have no leading slash, so they match at any
	// depth.
	unpublished = map[string]bool{".git": true, ".github": true, "build": true, "public": true, "qaqc": true, "index.md": true}
	// fields is the number of key fields of each finding kind in the baseline.
	fields = map[string]int{
		"FOLDER-REF": 3, "LOAD-FAIL": 2, "NO-COMPONENT": 2, "CONTEXT-FAIL": 3,
		"NO-TYPE": 3, "EXAMPLE-FAIL": 3, "STRICT-FAIL": 3, "EXAMPLE-READ": 3,
	}
	opts = []openapi3.SchemaValidationOption{openapi3.VisitAsRequest(), openapi3.EnableFormatValidation()}
)

// read serves this repository's site from the checkout and fetches the rest.
func read(_ *openapi3.Loader, u *url.URL) ([]byte, error) {
	if u.Scheme == "https" && u.Host == siteHost {
		if rel, ok := strings.CutPrefix(path.Clean(u.Path), sitePrefix); ok {
			return readSite(rel, u.String())
		}
	}
	nu := *u
	nu.Fragment = ""
	s := nu.String()
	mu.Lock()
	if b, ok := remote[s]; ok {
		mu.Unlock()
		return b, nil
	}
	if e, ok := rerr[s]; ok {
		mu.Unlock()
		return nil, e
	}
	mu.Unlock()
	b, err := fetch(s)
	mu.Lock()
	if err != nil {
		rerr[s] = err
	} else {
		remote[s] = b
	}
	mu.Unlock()
	return b, err
}

// readSite reads a path of the IES site from the checkout. The site ignores
// query strings, so the file depends on the path alone.
func readSite(rel, s string) ([]byte, error) {
	for _, seg := range strings.Split(rel, "/") {
		if unpublished[seg] {
			return nil, fmt.Errorf("404 on the site (not published): %s", s)
		}
	}
	p := filepath.Join(root, filepath.FromSlash(rel))
	st, err := os.Stat(p)
	if err != nil {
		return nil, fmt.Errorf("404 on the site: %s", s)
	}
	if st.IsDir() {
		return nil, fmt.Errorf("ref to a folder (the site answers it with an HTML 404 page): %s", s)
	}
	return os.ReadFile(p)
}

// fetch retries a failed connection, a 429 and a 5xx, so one slow response
// from another site does not fail the check. What still fails after the
// retries is recorded in netErrs.
func fetch(s string) ([]byte, error) {
	var err error
	for attempt := 0; attempt < 3; attempt++ {
		if attempt > 0 {
			time.Sleep(time.Duration(attempt*2) * time.Second)
		}
		var resp *http.Response
		resp, err = client.Get(s)
		if err != nil {
			continue
		}
		b, readErr := io.ReadAll(resp.Body)
		resp.Body.Close()
		switch {
		case resp.StatusCode == 429 || resp.StatusCode >= 500:
			err = fmt.Errorf("HTTP %d fetching %s", resp.StatusCode, s)
		case resp.StatusCode < 200 || resp.StatusCode >= 300:
			return nil, fmt.Errorf("HTTP %d fetching %s", resp.StatusCode, s)
		case readErr != nil:
			err = readErr
		default:
			return b, nil
		}
	}
	mu.Lock()
	netErrs[s] = err
	mu.Unlock()
	return nil, err
}

type finding struct{ kind, pack, detail, key string }

// result is one pack's findings and how many objects each check covered.
type result struct {
	findings         []finding
	selected, strict int
}

func newFinding(kind, pack, id, detail string) finding {
	key := kind + "\t" + pack
	if id != "" {
		key += "\t" + id
		detail = id + ": " + detail
	}
	return finding{kind, pack, detail, key}
}

func oneLine(s string, max int) string {
	s = strings.Join(strings.Fields(strings.ReplaceAll(s, "\n", " | ")), " ")
	if len(s) > max {
		s = s[:max] + "..."
	}
	return s
}

// folderRefs finds absolute $refs that do not name a schema file, such as
// https://schema.nfh.global/EnergyCredential/v2.0. It reads the $ref values
// of the parsed YAML, so comments are ignored. A version folder has a dot in
// its name, so the test is the file suffix, not the presence of a dot.
func folderRefs(pack string, src []byte) []finding {
	j, err := yaml.YAMLToJSON(src)
	if err != nil {
		return nil // LOAD-FAIL reports it
	}
	var doc any
	if err := json.Unmarshal(j, &doc); err != nil {
		return nil
	}
	var refs []string
	var walk func(any)
	walk = func(v any) {
		switch t := v.(type) {
		case map[string]any:
			if r, ok := t["$ref"].(string); ok {
				refs = append(refs, r)
			}
			for _, x := range t {
				walk(x)
			}
		case []any:
			for _, x := range t {
				walk(x)
			}
		}
	}
	walk(doc)
	sort.Strings(refs)

	var out []finding
	seen := map[string]bool{}
	for _, ref := range refs {
		ref = strings.SplitN(ref, "#", 2)[0]
		u, err := url.Parse(ref)
		if err != nil || seen[ref] || (u.Scheme != "http" && u.Scheme != "https") || schemaFile(path.Base(u.Path)) {
			continue
		}
		seen[ref] = true
		out = append(out, newFinding("FOLDER-REF", pack, ref, "names a folder; name the file and component, e.g. .../attributes.yaml#/components/schemas/<Name>"))
	}
	return out
}

func schemaFile(name string) bool {
	for _, ext := range []string{".yaml", ".yml", ".json", ".jsonld"} {
		if strings.HasSuffix(name, ext) {
			return true
		}
	}
	return false
}

// selected is an object the adapter validates: one whose @context and @type
// are both strings.
type selected struct {
	path, ctx, typ string
	data           map[string]any
}

// selectObjects walks data as ONIX's findReferencedObjects does, in a fixed
// order so findings are stable.
func selectObjects(data any, p string) []selected {
	var out []selected
	switch v := data.(type) {
	case map[string]any:
		if c, ok := v["@context"].(string); ok {
			if t, ok := v["@type"].(string); ok {
				out = append(out, selected{p, c, t, v})
			}
		}
		keys := make([]string, 0, len(v))
		for k := range v {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			out = append(out, selectObjects(v[k], p+"."+k)...)
		}
	case []any:
		for i, it := range v {
			out = append(out, selectObjects(it, fmt.Sprintf("%s[%d]", p, i))...)
		}
	}
	return out
}

// byType returns the components ONIX's findSchemaByType can pick: the one
// named typ, or else every one whose x-jsonld.@type is typ, in name order.
// ONIX picks among several of those at random.
func byType(doc *openapi3.T, typ string) []*openapi3.SchemaRef {
	if doc.Components == nil {
		return nil
	}
	if s := doc.Components.Schemas[typ]; s != nil {
		return []*openapi3.SchemaRef{s}
	}
	names := make([]string, 0, len(doc.Components.Schemas))
	for n := range doc.Components.Schemas {
		names = append(names, n)
	}
	sort.Strings(names)
	var out []*openapi3.SchemaRef
	for _, n := range names {
		s := doc.Components.Schemas[n]
		if s == nil || s.Value == nil {
			continue
		}
		if x, ok := s.Value.Extensions["x-jsonld"].(map[string]any); ok {
			if at, ok := x["@type"].(string); ok && at == typ {
				out = append(out, s)
			}
		}
	}
	return out
}

// stripped returns obj without its own @context and @type, leaving obj and
// any nested objects as they are, as ONIX does.
func stripped(obj map[string]any) map[string]any {
	out := make(map[string]any, len(obj))
	for k, v := range obj {
		if k != "@context" && k != "@type" {
			out[k] = v
		}
	}
	return out
}

// loader loads schemas by URL. Each pack's check has its own, so no loaded
// document is shared between goroutines.
type loader struct {
	docs map[string]*openapi3.T
	errs map[string]error
}

func (l *loader) load(s string) (*openapi3.T, error) {
	if d, ok := l.docs[s]; ok {
		return d, nil
	}
	if e, ok := l.errs[s]; ok {
		return nil, e
	}
	ld := openapi3.NewLoader()
	ld.IsExternalRefsAllowed = true
	ld.Context = context.Background()
	ld.ReadFromURIFunc = read
	u, err := url.Parse(s)
	var doc *openapi3.T
	if err == nil {
		doc, err = ld.LoadFromURI(u)
	}
	if err != nil {
		l.errs[s] = err
		return nil, err
	}
	l.docs[s] = doc
	return doc, nil
}

func check(pack string) result {
	dir := filepath.Join(root, "schemas", filepath.FromSlash(pack))
	src, err := os.ReadFile(filepath.Join(dir, "attributes.yaml"))
	if err != nil {
		return result{findings: []finding{newFinding("LOAD-FAIL", pack, "", err.Error())}}
	}
	var res result
	out := folderRefs(pack, src)

	l := &loader{map[string]*openapi3.T{}, map[string]error{}}
	class := strings.SplitN(pack, "/", 2)[0]
	var folder *openapi3.SchemaRef
	doc, err := l.load(site + "schemas/" + pack + "/attributes.yaml")
	if err != nil {
		out = append(out, newFinding("LOAD-FAIL", pack, "", oneLine(err.Error(), 400)))
	} else {
		if doc.Components != nil {
			folder = doc.Components.Schemas[class]
		}
		if folder == nil || folder.Value == nil {
			folder = nil
			out = append(out, newFinding("NO-COMPONENT", pack, "", "attributes.yaml has no component named "+class))
		}
	}

	files, _ := filepath.Glob(filepath.Join(dir, "examples", "*.json"))
	sort.Strings(files)
	for _, f := range files {
		name := filepath.Base(f)
		var raw any
		b, err := os.ReadFile(f)
		if err == nil {
			err = json.Unmarshal(b, &raw)
		}
		var top []map[string]any
		switch v := raw.(type) {
		case map[string]any:
			top = []map[string]any{v}
		case []any:
			for i, it := range v {
				m, ok := it.(map[string]any)
				if !ok && err == nil {
					err = fmt.Errorf("item %d is not an object", i)
				}
				top = append(top, m)
			}
		default:
			if err == nil {
				err = fmt.Errorf("top level is neither an object nor an array")
			}
		}
		if err != nil {
			out = append(out, newFinding("EXAMPLE-READ", pack, name, oneLine(err.Error(), 200)))
			continue
		}

		for _, o := range selectObjects(raw, "$") {
			res.selected++
			id := name + ":" + o.path
			su := strings.Replace(o.ctx, "context.jsonld", "attributes.yaml", 1)
			d, err := l.load(su)
			if err != nil {
				out = append(out, newFinding("CONTEXT-FAIL", pack, id, su+": "+oneLine(err.Error(), 300)))
				continue
			}
			comps := byType(d, o.typ)
			if len(comps) == 0 {
				out = append(out, newFinding("NO-TYPE", pack, id, fmt.Sprintf("@type %q names no component in %s", o.typ, su)))
				continue
			}
			for _, s := range comps {
				if err := s.Value.VisitJSON(stripped(o.data), opts...); err != nil {
					msg := oneLine(err.Error(), 300)
					if len(comps) > 1 {
						msg = fmt.Sprintf("@type %q matches %d components by x-jsonld.@type and ONIX picks one at random; one of them refuses it: %s", o.typ, len(comps), msg)
					}
					out = append(out, newFinding("EXAMPLE-FAIL", pack, id, msg))
					break
				}
			}
		}

		// The stricter check, for top-level objects the adapter does not select.
		for i, obj := range top {
			_, c := obj["@context"].(string)
			_, t := obj["@type"].(string)
			if (c && t) || folder == nil {
				continue
			}
			res.strict++
			id := name
			if _, isArray := raw.([]any); isArray {
				id = fmt.Sprintf("%s[%d]", name, i)
			}
			if err := folder.Value.VisitJSON(stripped(obj), opts...); err != nil {
				out = append(out, newFinding("STRICT-FAIL", pack, id, oneLine(err.Error(), 300)))
			}
		}
	}
	res.findings = out
	return res
}

// loadBaseline reads keys: <KIND><TAB><Class>/<version>[<TAB><detail>], where
// detail is the $ref (FOLDER-REF), the example file (STRICT-FAIL,
// EXAMPLE-READ) or <file>:<JSON path> (CONTEXT-FAIL, NO-TYPE, EXAMPLE-FAIL).
// Text after a further tab is a free-form reason. Any other line is an error.
func loadBaseline(p string) map[string]bool {
	b := map[string]bool{}
	f, err := os.Open(p)
	if err != nil {
		fmt.Fprintf(os.Stderr, "baseline %s: %v\n", p, err)
		os.Exit(2)
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.Split(line, "\t")
		want := fields[parts[0]]
		ok := want > 0 && len(parts) >= want
		for i := 1; ok && i < want; i++ {
			ok = parts[i] != "" && !strings.ContainsAny(parts[i], " ")
		}
		if !ok {
			fmt.Fprintf(os.Stderr, "%s:%d: malformed (an unknown kind, a missing or empty field, or spaces for tabs): %q\n", p, n, line)
			os.Exit(2)
		}
		b[strings.Join(parts[:want], "\t")] = true
	}
	if err := sc.Err(); err != nil {
		fmt.Fprintf(os.Stderr, "baseline %s: %v\n", p, err)
		os.Exit(2)
	}
	return b
}

func main() {
	if len(os.Args) != 3 {
		fmt.Fprintln(os.Stderr, "usage: adapter-check <repoRoot> <baseline.tsv>")
		os.Exit(2)
	}
	// Keep validation errors to the reason and path, without schema dumps.
	openapi3.SchemaErrorDetailsDisabled = true
	root = os.Args[1]
	baseline := loadBaseline(os.Args[2])
	files, _ := filepath.Glob(filepath.Join(root, "schemas", "*", "*", "attributes.yaml"))
	if len(files) == 0 {
		fmt.Fprintf(os.Stderr, "no schemas/<Class>/<version>/attributes.yaml under %s\n", root)
		os.Exit(2)
	}
	sort.Strings(files)
	packs := make([]string, len(files))
	for i, f := range files {
		rel, _ := filepath.Rel(filepath.Join(root, "schemas"), filepath.Dir(f))
		packs[i] = filepath.ToSlash(rel)
	}
	results := make([]result, len(packs))
	sem := make(chan struct{}, 8)
	var wg sync.WaitGroup
	for i, p := range packs {
		wg.Add(1)
		go func(i int, p string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			results[i] = check(p)
		}(i, p)
	}
	wg.Wait()

	var fresh, known []finding
	var selected, strict int
	seen := map[string]bool{}
	for _, r := range results {
		selected += r.selected
		strict += r.strict
		for _, f := range r.findings {
			seen[f.key] = true
			if baseline[f.key] {
				known = append(known, f)
			} else {
				fresh = append(fresh, f)
			}
		}
	}
	var gone []string
	for k := range baseline {
		if !seen[k] {
			gone = append(gone, strings.ReplaceAll(k, "\t", " "))
		}
	}
	sort.Strings(gone)
	var failed []string
	for u, e := range netErrs {
		failed = append(failed, u+": "+oneLine(e.Error(), 200))
	}
	sort.Strings(failed)

	var md strings.Builder
	fmt.Fprintf(&md, "## Adapter check\n\n%d packs checked; %d objects validated the way ONIX selects them, and %d top-level objects validated by the stricter check: %d new findings, %d known (baseline), %d baseline entries now clean.\n\n", len(packs), selected, strict, len(fresh), len(known), len(gone))
	if len(failed) > 0 {
		md.WriteString("### Inconclusive: fetches that failed after retries\n\nRerun the check. Findings below may come from these failures; do not add them to baseline.tsv.\n\n")
		for _, f := range failed {
			fmt.Fprintf(&md, "- %s\n", f)
		}
		md.WriteString("\n")
	}
	section := func(title string, fs []finding) {
		if len(fs) == 0 {
			return
		}
		fmt.Fprintf(&md, "### %s\n\n", title)
		for _, f := range fs {
			fmt.Fprintf(&md, "- %s `%s`: %s\n", f.kind, f.pack, f.detail)
		}
		md.WriteString("\n")
	}
	section("New findings (blocking). LOAD-FAIL, CONTEXT-FAIL, NO-TYPE and EXAMPLE-FAIL are refusals by ONIX; STRICT-FAIL is stricter than ONIX; FOLDER-REF, NO-COMPONENT and EXAMPLE-READ are repository checks", fresh)
	section("Known findings (in baseline.tsv)", known)
	if len(gone) > 0 {
		md.WriteString("### Baseline entries that now pass (remove them from baseline.tsv)\n\n")
		for _, g := range gone {
			fmt.Fprintf(&md, "- %s\n", g)
		}
		md.WriteString("\n")
	}
	fmt.Print(md.String())
	if os.Getenv("GITHUB_ACTIONS") == "true" {
		for _, g := range gone {
			fmt.Printf("::warning title=Stale adapter-check baseline entry::%s now passes; remove it from baseline.tsv\n", g)
		}
	}
	if p := os.Getenv("GITHUB_STEP_SUMMARY"); p != "" {
		if f, err := os.OpenFile(p, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644); err == nil {
			f.WriteString(md.String())
			f.Close()
		}
	}
	switch {
	case len(failed) > 0:
		os.Exit(2)
	case len(fresh) > 0:
		os.Exit(1)
	}
}
