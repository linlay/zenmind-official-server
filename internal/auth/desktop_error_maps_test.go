package auth

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/linlay/zenmind-official-server/internal/desktoperrors"
	"github.com/linlay/zenmind-official-server/internal/errormaps"
)

const (
	mapBuild = "11111111-2222-4333-8444-555555555555"
	mapFile  = "dist-electron/main/index.js"
)

// TypeScript 5.9.3, ES2022, removeComments, with a leading comment line and
// "const phase: string = ...". Generated 1:82 and 1:238 map to 2:89 and 2:245.
func privateErrorMaps(t *testing.T) string {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(root, "desktop", mapBuild)
	if err := os.MkdirAll(filepath.Join(dir, filepath.Dir(mapFile)), 0700); err != nil {
		t.Fatal(err)
	}
	encode := func(value any) []byte {
		data, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	hash := func(data []byte) string { return fmt.Sprintf("%x", sha256.Sum256(data)) }
	script := "const phase = '" + strings.Repeat("s", 61) + "' + '" + strings.Repeat("u", 151) + "' + 'end';"
	raw := encode(map[string]any{
		"version": 3, "file": mapFile, "x_buildId": mapBuild, "x_lineLengths": []int{len(script)},
		"sources": []string{"src/main/sample.ts"}, "names": []string{},
		"mappings": "AACA,MAAM,KAAK,GAAW,+DAA+D,GAAG,yJAAyJ,GAAG,KAAK,CAAC",
	})
	commit, sha := strings.Repeat("a", 40), hash([]byte(script))
	manifest := encode(map[string]any{
		"schemaVersion": 1, "buildId": mapBuild, "commit": commit, "brand": "zenmind", "version": "0.5.83",
		"files":         []map[string]string{{"file": mapFile, "sha256": sha, "mapSha256": hash(raw)}},
		"scriptsSha256": hash(encode([]any{mapBuild, commit, "zenmind", "0.5.83", [][2]string{{mapFile, sha}}})),
	})
	for file, data := range map[string][]byte{"manifest.json": manifest, mapFile + ".map": raw} {
		if err := os.WriteFile(filepath.Join(dir, file), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func (f *errorFixture) useErrorMaps(root string) {
	f.server.resolveErrorFrames = errormaps.New(root).Resolve
	f.handler = f.server.Routes()
}

func TestDesktopErrorsMappedDetail(t *testing.T) {
	f := newErrorFixture(t)

	root := privateErrorMaps(t)
	f.useErrorMaps(root)
	r := f.sample
	r.Frames = append(r.Frames, desktoperrors.Frame{File: mapFile, Line: 1, Column: 82},
		desktoperrors.Frame{File: "dist-electron/preload/index.js", Line: 1, Column: 82})
	f.send(t, r)
	for i, mismatch := range []string{"version", "build", "unknown"} {
		other := r
		other.EventID = fmt.Sprintf("%032x", i+2)
		switch mismatch {
		case "version":
			other.Version = "0.5.84"
		case "build":
			other.BuildID = "22222222-3333-4444-8555-123456789abc"
		case "unknown":
			other.BuildID = "unknown"
		}
		f.send(t, other)
	}
	id := f.page(t, "").Items[0].ID
	path := issuesPath + "/" + id
	// The latest issue has no usable build. Resolve each event by its own identity.
	rec := f.request("GET", path, "", "admin")
	body := rec.Body.String()
	if rec.Code != 200 || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatal(rec.Code, rec.Header())
	}
	for _, secret := range []string{root, "deviceId", r.DeviceID, "manifest", "mappings", "sourcesContent", "x_buildId"} {
		if strings.Contains(body, secret) {
			t.Fatal("detail exposed private metadata")
		}
	}
	var result struct {
		Events []struct {
			EventID string           `json:"eventId"`
			Frames  []map[string]any `json:"frames"`
		} `json:"events"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &result); err != nil || len(result.Events) != 4 {
		t.Fatal(err, body)
	}
	for i, event := range result.Events {
		if event.EventID != fmt.Sprintf("%032x", 4-i) || len(event.Frames) != len(r.Frames) {
			t.Fatal(event)
		}
		for j, frame := range event.Frames {
			packaged := r.Frames[j]
			want := map[string]any{"file": packaged.File, "line": float64(packaged.Line), "column": float64(packaged.Column)}
			if event.EventID == r.EventID && j < 2 {
				want["sourceFile"], want["sourceLine"], want["sourceColumn"] = "src/main/sample.ts", float64(2), []float64{245, 89}[j]
			}
			if !reflect.DeepEqual(frame, want) {
				t.Fatalf("event %d frame %d: got %v, want %v", i, j, frame, want)
			}
		}
	}
	// Neither the read nor a subsequent retry should store any source fields.
	f.send(t, r)
	f.server.resolveErrorFrames = nil
	f.detail(t, id+"?eventId="+r.EventID)
	f.useErrorMaps(root)
	if err := os.Remove(filepath.Join(root, "desktop", mapBuild, mapFile+".map")); err != nil {
		t.Fatal(err)
	}
	if got := f.detail(t, id+"?eventId="+r.EventID); !reflect.DeepEqual(got.Events, []desktoperrors.Event{r.Event}) {
		t.Fatal(got)
	}
}

func TestDesktopErrorsMapsOnlyOnAdminDetail(t *testing.T) {
	f := newErrorFixture(t)
	root := privateErrorMaps(t)
	f.useErrorMaps(root)
	resolve := f.server.resolveErrorFrames
	calls := 0
	f.server.resolveErrorFrames = func(ctx context.Context, frames []errormaps.Frame) []errormaps.Location {
		calls++
		return resolve(ctx, frames)
	}
	for _, field := range []string{`"sourceFile":"src/fake.ts"`, `"sourceLine":2`, `"sourceColumn":8`, `"mapRoot":"private"`} {
		data := strings.Replace(sampleReport, `"file"`, field+`,"file"`, 1)
		checkDesktopResponse(t, f.request("POST", collectPath, data, ""), 400)
	}
	f.send(t, f.sample)
	f.send(t, f.sample)
	path := issuesPath + "/" + f.page(t, "").Items[0].ID
	for role, code := range map[string]int{"": 401, "user": 403} {
		for _, target := range []string{issuesPath, path + "?eventId=" + f.sample.EventID} {
			body := checkDesktopResponse(t, f.request("GET", target, "", role), code)
			if strings.Contains(body, f.sample.EventID) || strings.Contains(body, "index.js") {
				t.Fatal("disclosed report to unauthorized caller")
			}
		}
	}
	for _, role := range []string{"", "admin"} {
		for _, file := range []string{"manifest.json", mapFile + ".map"} {
			if rec := f.request("GET", "/desktop/"+mapBuild+"/"+file, "", role); rec.Code != 404 {
				t.Fatal("private file reachable", rec.Code)
			}
		}
	}
	checkDesktopResponse(t, f.request("GET", path+"?mapRoot="+root, "", "admin"), 400)
	checkDesktopResponse(t, f.request("GET", path+"?eventId="+strings.Repeat("e", 32), "", "admin"), 404)
	checkDesktopResponse(t, f.request("PUT", path, `{"status":"investigating"}`, "admin"), 200)
	if calls != 0 {
		t.Fatal("resolver reached outside a successful admin detail read")
	}
	rec := f.request("GET", path+"?eventId="+f.sample.EventID, "", "administrator")
	if calls != 1 || rec.Code != 200 || !strings.Contains(rec.Body.String(), `"sourceColumn":245`) {
		t.Fatal(calls, rec.Code, rec.Body)
	}
}
