package errormaps

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"golang.org/x/sys/unix"
)

const (
	desktopID = "11111111-2222-4333-8444-555555555555"
	webID     = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
	mainFile  = "dist-electron/main/index.js"
	webFile   = "js/main.1234abcd.js"
)

type fields = map[string]any

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func encode(t *testing.T, v any) []byte {
	t.Helper()
	raw, err := json.Marshal(v)
	must(t, err)
	return raw
}

type fixture struct {
	root, dir, path               string
	frame                         Frame
	source, manifest, entry, info fields
}

func sample(t *testing.T, file string) fixture {
	t.Helper()
	// macOS may expose the temporary directory through /var -> /private/var.
	root, err := filepath.EvalSymlinks(t.TempDir())
	must(t, err)
	f := fixture{root: root, frame: Frame{Brand: "zenmind", Version: "1.2.3", BuildID: desktopID, Process: "main", File: file, Line: 1, Column: 2}}
	product, id, brand, ver, src := "desktop", desktopID, "zenmind", "1.2.3", "src/app/sample.ts"
	commit := strings.Repeat("a", 40)
	if strings.HasPrefix(file, "js/") {
		product, id, brand, ver, src = "webclient", webID, "webclient", "v3.4.5", "webpack://agent-webclient/./"+src
		f.frame.Process, f.frame.WebclientBuildID = "webclient", webID
		f.info = fields{"id": id, "commit": commit, "version": ver, "builtAt": "2026-12-12T00:00:00.000Z"}
	}
	f.dir = filepath.Join(root, product, id)
	f.path = filepath.Join(f.dir, file+".map")
	must(t, os.MkdirAll(filepath.Dir(f.path), 0700))
	// Generated columns 2..4 map to 3:9, 5..6 unmapped, 7..8 vendor,
	// 9..10 map to 1:8. The next line is empty; line 3 starts at 2:1.
	f.source = fields{"version": 3, "file": file, "sources": []string{src, ""}, "names": []string{"internalName"},
		"mappings": "CAEQA,G,ECAA,EDFD;;AACP", "x_buildId": id, "x_lineLengths": []int{10, 4, 3}}
	sha := digest([]byte("0123456789\n1234\nabc"))
	f.entry = fields{"file": file, "sha256": sha}
	scripts := [][2]string{{file, sha}}
	f.manifest = fields{"schemaVersion": 1, "buildId": id, "brand": brand, "version": ver, "commit": commit,
		"files": []fields{f.entry}, "scriptsSha256": digest(encode(t, []any{id, commit, brand, ver, scripts}))}
	f.save(t, encode(t, f.source))
	return f
}

func (f fixture) save(t *testing.T, raw []byte) {
	t.Helper()
	must(t, os.WriteFile(f.path, raw, 0600))
	f.entry["mapSha256"] = digest(raw)
	if f.info != nil {
		data := encode(t, f.info)
		must(t, os.WriteFile(filepath.Join(f.dir, "build.json"), data, 0600))
		f.manifest["buildSha256"] = digest(data)
	}
	f.saveManifest(t)
}

func (f fixture) saveManifest(t *testing.T) {
	t.Helper()
	must(t, os.WriteFile(filepath.Join(f.dir, "manifest.json"), encode(t, f.manifest), 0600))
}

func (f fixture) check(t *testing.T, want Location) {
	t.Helper()
	got := New(f.root).Resolve(t.Context(), []Frame{f.frame})
	if len(got) != 1 || got[0] != want {
		t.Fatalf("got %+v, want %+v", got, want)
	}
}

func TestProducts(t *testing.T) {
	for _, file := range []string{mainFile, "dist-electron/preload/index.js", "dist-electron/preload/webapp-auth.js",
		"dist-electron/main/workers/new.cjs", "dist-electron/preload/work-panel-floating-chat.js", "dist-electron/main/attachment-worker.js", "dist-electron/main/local-document-pdf/viewer.mjs",
		"dist-renderer/assets/index-2W_2ac-T.js", webFile, "js/123.8650ffab.chunk.js"} {
		t.Run(file, func(t *testing.T) {
			f := sample(t, file)
			want := Location{"src/app/sample.ts", 3, 9}
			f.check(t, want)
			f.frame.File = strings.TrimPrefix(strings.TrimPrefix(file, "dist-electron/"), "dist-renderer/")
			f.check(t, want)
		})
	}
}

func TestColumnAndLineBoundaries(t *testing.T) {
	f := sample(t, mainFile)
	first, last, third := Location{"src/app/sample.ts", 3, 9}, Location{"src/app/sample.ts", 1, 8}, Location{"src/app/sample.ts", 2, 1}
	cases := []struct {
		line, col int32
		want      Location
	}{
		{3, 3, third}, {1, 10, last}, {1, 1, Location{}}, {1, 2, first}, {1, 3, first}, {1, 4, first}, {1, 5, Location{}},
		{1, 6, Location{}}, {1, 7, Location{}}, {1, 8, Location{}}, {1, 9, last}, {1, 11, Location{}}, {2, 1, Location{}},
		{3, 1, third}, {4, 1, Location{}}, {0, 1, Location{}}, {1, 0, Location{}}, {1, -1, Location{}}, {1, 2, first},
		{1, 2147483647, Location{}}, {2147483647, 1, Location{}},
	}
	var frames []Frame
	for _, c := range cases {
		frame := f.frame
		frame.Line, frame.Column = c.line, c.col
		frames = append(frames, frame)
	}
	for i, loc := range New(f.root).Resolve(t.Context(), frames) {
		c := cases[i]
		if loc != c.want {
			t.Errorf("%d:%d got %+v, want %+v", c.line, c.col, loc, c.want)
		}
	}
	if s := string(encode(t, []Location{first, {}})); s != `[{"sourceFile":"src/app/sample.ts","sourceLine":3,"sourceColumn":9},{}]` {
		t.Fatal(s)
	}
}

func TestUntrustedFrame(t *testing.T) {
	f := sample(t, mainFile)
	frame := f.frame
	for _, file := range []string{"../main/index.js", "main/../main/index.js", "main//index.js", "/main/index.js",
		"main/./index.js", `main\index.js`, "file:///main/index.js", "main/index.js?secret", "main/index.js#x",
		"main/%2e%2e/index.js", "main/not-found.js", "assets/index-12345678.js", "src/app/sample.ts", ""} {
		f.frame.File = file
		f.check(t, Location{})
	}
	for _, id := range []string{"unknown", "", webID, "../" + desktopID, desktopID + "/."} {
		f.frame = frame
		f.frame.BuildID = id
		f.check(t, Location{})
	}
	f.frame = frame
	f.frame.Brand = "cutej"
	f.check(t, Location{})
	f.frame = frame
	f.frame.Version = "1.2.4"
	f.check(t, Location{})
	f.frame = frame
	f.frame.WebclientBuildID = webID
	f.check(t, Location{})
	f.frame.Process = "webclient"
	f.check(t, Location{})
	w := sample(t, webFile)
	w.frame.BuildID = "unknown"
	w.check(t, Location{"src/app/sample.ts", 3, 9})
	for _, id := range []string{"", desktopID, "unknown", "../" + webID} {
		w.frame.WebclientBuildID = id
		w.check(t, Location{})
	}
	w.frame.WebclientBuildID = webID
	w.frame.Process = "renderer"
	w.check(t, Location{})
}

func TestInvalidManifest(t *testing.T) {
	for name, change := range map[string]func(fixture){
		"schema":     func(f fixture) { f.manifest["schemaVersion"] = 2 },
		"build":      func(f fixture) { f.manifest["buildId"] = webID },
		"revision":   func(f fixture) { f.manifest["commit"] = strings.Repeat("c", 40) },
		"scripts":    func(f fixture) { f.manifest["scriptsSha256"] = strings.Repeat("d", 64) },
		"scriptHash": func(f fixture) { f.entry["sha256"] = strings.Repeat("e", 64) },
		"mapHash":    func(f fixture) { f.entry["mapSha256"] = strings.Repeat("f", 64) },
		"noMap":      func(f fixture) { delete(f.entry, "mapSha256") },
		"duplicate":  func(f fixture) { f.manifest["files"] = []fields{f.entry, f.entry} },
		"traversal":  func(f fixture) { f.entry["file"] = "../" + mainFile },
		"case":       func(f fixture) { f.manifest["BUILDID"] = desktopID },
	} {
		t.Run(name, func(t *testing.T) {
			f := sample(t, mainFile)
			change(f)
			f.saveManifest(t)
			f.check(t, Location{})
		})
	}
}

func TestWebclientBuild(t *testing.T) {
	for field, wrong := range (fields{"id": desktopID, "version": "v3.0.0", "builtAt": "invalid", "commit": strings.Repeat("f", 40)}) {
		t.Run(field, func(t *testing.T) {
			f := sample(t, webFile)
			f.info[field] = wrong
			f.save(t, encode(t, f.source))
			f.check(t, Location{})
		})
	}
	f := sample(t, webFile)
	f.manifest["buildSha256"] = strings.Repeat("f", 64)
	f.saveManifest(t)
	f.check(t, Location{})
}

func TestInvalidMap(t *testing.T) {
	for field, wrong := range (fields{"version": 2, "x_buildId": webID, "file": "main/index.js", "x_lineLengths": []int{10, -1, 3},
		"sourceRoot": "/private/", "sourcesContent": []string{"private text"}, "sections": []any{}, "names": []string{}}) {
		t.Run(field, func(t *testing.T) {
			f := sample(t, mainFile)
			f.source[field] = wrong
			f.save(t, encode(t, f.source))
			f.check(t, Location{})
		})
	}
	f := sample(t, mainFile)
	valid := encode(t, f.source)
	for _, raw := range [][]byte{valid[:len(valid)-1], append(valid, '0'),
		[]byte(`{"\u0066ile":"untrusted",` + string(valid[1:])),
		[]byte(strings.Replace(string(valid), "[10,4,3]", "[10,null,3]", 1))} {
		f.save(t, raw)
		f.check(t, Location{})
	}
}

func TestInvalidMappings(t *testing.T) {
	f := sample(t, mainFile)
	for _, bad := range []string{"", "!", "g", "AAAA,", "AAAA,,CAAA", "AAAA,CA", "AAAA,CAA", "AAAA,CAAAAA", "AAAA,AAAA",
		"AAAA,DAAA", "AAAA,CAAD", "AAAA,CADA", "AAAA,CDAA", "AAAA,CEAA", "AAAA,CAAAC", "AAAA,CAAAA,CAAA!",
		"AAAA;;;AAAA", "AAAA,WAAA", "AAAA,ggggggggA", "AAAA,//////E", "AAAA,gA", "AAAA,B"} {
		f.source["mappings"] = bad
		f.save(t, encode(t, f.source))
		if loc := New(f.root).Resolve(t.Context(), []Frame{f.frame})[0]; loc.OK() {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestNoVendorOrPrivatePaths(t *testing.T) {
	for _, file := range []string{mainFile, webFile} {
		f := sample(t, file)
		for _, source := range []string{"", "/Users/name/src/a.ts", `C:\src\a.ts`, "../src/a.ts", "src/./a.ts", "src/../a.ts",
			"src/%2e%2e/a.ts", "src/secret.ts?token", "src/secret.ts#hash", "src/secret.json", "src//a.ts", "src/vendor/lib.js",
			"src/node_modules/a.ts", "src/app/third-party/q.js", "src/foo\na.ts", "node_modules/react/index.js"} {
			if file == webFile {
				source = "webpack://agent-webclient/./" + source
			}
			f.source["sources"] = []string{source, ""}
			f.save(t, encode(t, f.source))
			f.check(t, Location{})
		}
	}
	for _, name := range []string{"src/app/a.ts", "webpack://another/./src/app/a.ts", "webpack:///./src/app/a.ts"} {
		f := sample(t, webFile)
		f.source["sources"] = []string{name, ""}
		f.save(t, encode(t, f.source))
		f.check(t, Location{})
	}
}

func TestArchiveFiles(t *testing.T) {
	for _, item := range []string{"map", "manifest", "build", "parent", "root"} {
		t.Run(item, func(t *testing.T) {
			f := sample(t, webFile)
			p := map[string]string{"map": f.path, "manifest": f.dir + "/manifest.json", "build": f.dir + "/build.json",
				"parent": filepath.Dir(f.path), "root": f.root}[item]
			// Use another directory inside this test's temporary tree.
			if item == "root" {
				link := filepath.Join(t.TempDir(), "link")
				must(t, os.Symlink(p, link))
				f.root = link
			} else {
				must(t, os.Rename(p, p+".backup"))
				f.check(t, Location{})
				must(t, os.Symlink(p+".backup", p))
			}
			f.check(t, Location{})
		})
	}
	f := sample(t, mainFile)
	must(t, os.Remove(f.path))
	must(t, unix.Mkfifo(f.path, 0600))
	f.check(t, Location{})
	must(t, os.Remove(f.path))
	must(t, os.WriteFile(f.path, []byte("x"), 0600))
	must(t, os.Truncate(f.path, maxMap+1))
	f.check(t, Location{})
}

func TestBoundedDetail(t *testing.T) {
	f := sample(t, mainFile)
	r := New(f.root)
	frames := make([]Frame, maxFrames)
	for i := range frames {
		frames[i] = f.frame
	}
	for _, loc := range r.Resolve(t.Context(), frames) {
		if !loc.OK() {
			t.Fatal("failed repeated lookup")
		}
	}
	if r.Resolve(t.Context(), append(frames, f.frame)) != nil {
		t.Fatal("accepted oversized batch")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if r.Resolve(ctx, frames)[0].OK() {
		t.Fatal("resolved cancelled request")
	}
	r.slots <- struct{}{}
	r.slots <- struct{}{}
	if r.Resolve(t.Context(), frames)[0].OK() {
		t.Fatal("unbounded concurrency")
	}
	<-r.slots
	<-r.slots
	// Replacing the bytes must invalidate even a previously successful read.
	must(t, os.WriteFile(f.path, append(encode(t, f.source), ' '), 0600))
	if r.Resolve(t.Context(), frames)[0].OK() {
		t.Fatal("stale map")
	}
	if New("").Resolve(t.Context(), frames)[0].OK() {
		t.Fatal("empty root")
	}
}

func TestExplicitEndAfterSurrogatePair(t *testing.T) {
	// For "🙂abc" the first two UTF-16 code units form one emoji.
	// "E" explicitly ends the mapping before c, even on the last line.
	f := sample(t, webFile)
	f.source["mappings"] = "EAAA,E"
	f.source["x_lineLengths"] = []int{5}
	f.entry["sha256"] = digest([]byte("🙂abc"))
	f.manifest["scriptsSha256"] = digest(encode(t, []any{webID, f.info["commit"], "webclient", f.info["version"], [][]any{{webFile, f.entry["sha256"]}}}))
	f.save(t, encode(t, f.source))
	for col := int32(1); col <= 6; col++ {
		f.frame.Column = col
		var want Location
		if col == 3 || col == 4 {
			want = Location{"src/app/sample.ts", 1, 1}
		}
		f.check(t, want)
	}
}

func TestReadBudget(t *testing.T) {
	f := sample(t, mainFile)
	r := New(f.root)
	frames := make([]Frame, maxFiles+1)
	for i := range frames {
		frames[i] = f.frame
		frames[i].File = fmt.Sprintf("assets/index-%08d.js", i)
	}
	frames[maxFiles] = f.frame
	if r.Resolve(t.Context(), frames)[maxFiles].OK() {
		t.Fatal("file limit ignored")
	}
	frames[maxFiles-1] = f.frame
	if !r.Resolve(t.Context(), frames)[maxFiles].OK() {
		t.Fatal("duplicate skipped despite available budget")
	}
	archive := reader{root: f.root, remaining: 1}
	if archive.read("desktop/"+desktopID+"/manifest.json", maxMetadata) != nil {
		t.Fatal("byte limit ignored")
	}
}

func TestConcurrentDetails(t *testing.T) {
	f := sample(t, mainFile)
	r := New(f.root)
	var wg sync.WaitGroup
	for range 2 {
		wg.Go(func() {
			for range 10 {
				result := r.Resolve(t.Context(), []Frame{f.frame})
				if len(result) != 1 || !result[0].OK() {
					t.Error("concurrent read failed")
				}
			}
		})
	}
	wg.Wait()
}
