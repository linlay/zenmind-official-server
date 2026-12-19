package auth

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/linlay/zenmind-official-server/internal/desktoperrors"
	"github.com/linlay/zenmind-official-server/internal/release"
)

const (
	collectPath  = "/api/desktop/errors"
	issuesPath   = "/api/admin/desktop-errors"
	sampleReport = `{
		"schemaVersion":1,"eventId":"00000000000000000000000000000001",
		"deviceId":"11111111111111111111111111111111","occurredAt":1797060720000,
		"brand":"zenmind","version":"0.5.83","buildId":"11111111-2222-4333-8444-555555555555",
		"platform":"win32","arch":"x64","process":"main","module":"updates",
		"action":"verify-package","code":"UPDATE_CHECKSUM_MISMATCH","severity":"error","errorType":"Error",
		"frames":[{"file":"main/index.js","line":1,"column":238}],
		"breadcrumbs":["check-update","download","verify-package"]
	}`
)

type errorFixture struct {
	handler http.Handler
	server  *Server
	now     time.Time
	sample  desktoperrors.Report
}

func newErrorFixture(t *testing.T) *errorFixture {
	t.Helper()
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "monitor.sqlite")
	store, err := desktoperrors.Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	f := &errorFixture{now: time.UnixMilli(1797060720000).UTC()}
	if err := json.Unmarshal([]byte(sampleReport), &f.sample); err != nil {
		t.Fatal(err)
	}
	sessions := newMemoryStore()
	for i, role := range []string{"admin", "administrator", "user", "disabled"} {
		id := int64(i + 1)
		user := User{ID: id, Role: role, Enabled: true}
		if role == "disabled" {
			user.Role, user.Enabled = "admin", false
		}
		sessions.users[id] = user
		if err := sessions.CreateSession(ctx, id, tokenHash(role), "csrf", f.now.Add(time.Hour), "", ""); err != nil {
			t.Fatal(err)
		}
	}
	sessions.nextID = 5
	f.server = NewServer(sessions, ServerOptions{CookieSecure: true, DesktopErrors: store, TrustedProxyCIDRs: []string{"10.0.0.0/8"}})
	f.server.now = func() time.Time { return f.now }
	f.handler = f.server.Routes()
	return f
}

func (f *errorFixture) request(method, path, body, role string, options ...func(*http.Request)) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, "https://example.test"+path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json; charset=utf-8")
	req.Header.Set("User-Agent", "untrusted-test-marker")
	if role != "" {
		req.AddCookie(&http.Cookie{Name: f.server.cookieName, Value: role})
		req.Header.Set("X-CSRF-Token", "csrf")
		req.Header.Set("Origin", "https://example.test")
	}
	for _, option := range options {
		option(req)
	}
	rec := httptest.NewRecorder()
	f.handler.ServeHTTP(rec, req)
	return rec
}

func checkDesktopResponse(t *testing.T, rec *httptest.ResponseRecorder, status int) string {
	t.Helper()
	body := rec.Body.String()
	if rec.Code != status || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("expected %d no-store, got %d %v %s", status, rec.Code, rec.Header(), body)
	}
	for _, s := range []string{"deviceId", "11111111111111111111111111111111", "untrusted-test-marker", "sourceFile", "sourceColumn", "sourceLine"} {
		if strings.Contains(body, s) {
			t.Fatalf("unexpected data %q in response", s)
		}
	}
	if status >= 400 && !strings.Contains(body, `"error":{"code":`) {
		t.Fatalf("missing site error envelope: %s", body)
	}
	if status == 204 && body != "" {
		t.Fatal("collector exposed a body")
	}
	return body
}

func (f *errorFixture) send(t *testing.T, r desktoperrors.Report) {
	t.Helper()
	body, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	checkDesktopResponse(t, f.request("POST", collectPath, string(body), ""), 204)
}

func (f *errorFixture) page(t *testing.T, query string) desktoperrors.Page {
	t.Helper()
	var page desktoperrors.Page
	data := checkDesktopResponse(t, f.request("GET", issuesPath+query, "", "admin"), 200)
	if err := json.Unmarshal([]byte(data), &page); err != nil || page.Items == nil || page.Trend == nil {
		t.Fatal(data, err)
	}
	return page
}

func (f *errorFixture) detail(t *testing.T, id string) desktoperrors.Detail {
	t.Helper()
	var detail desktoperrors.Detail
	data := checkDesktopResponse(t, f.request("GET", issuesPath+"/"+id, "", "administrator"), 200)
	if err := json.Unmarshal([]byte(data), &detail); err != nil || len(detail.Events) == 0 {
		t.Fatal(data, err)
	}
	return detail
}

func TestDesktopErrorsSampleAndFilters(t *testing.T) {
	f := newErrorFixture(t)
	checkDesktopResponse(t, f.request("POST", collectPath, sampleReport, ""), 204)
	f.send(t, f.sample)
	r := f.sample
	r.Brand = "cutej"
	f.send(t, r) // same event ID must not create a second issue
	first := f.page(t, "")
	if first.Total != 1 || first.Page != 1 || first.PageSize != 20 || len(first.Items) != 1 || first.Summary.Events != 1 {
		t.Fatal(first)
	}
	item := first.Items[0]
	detail := f.detail(t, item.ID)
	if item.ID == "" || item.Status != "open" || detail.Issue != item || !reflect.DeepEqual(detail.Events, []desktoperrors.Event{f.sample.Event}) {
		t.Fatal(item, detail)
	}

	r.EventID = fmt.Sprintf("%032x", 2)
	r.OccurredAt -= 24 * 60 * 60 * 1000
	r.Severity = "fatal"
	f.send(t, r)
	r.Brand = "zenmind"
	r.EventID = fmt.Sprintf("%032x", 3)
	r.DeviceID = strings.Repeat("b", 32)
	r.Version, r.Platform, r.Arch, r.BuildID = "0.5.82", "darwin", "arm64", "unknown"
	r.Frames = []desktoperrors.Frame{{File: "dist-electron/main/index.js", Line: 1, Column: 238}}
	f.send(t, r) // arrived last, occurred first
	all := f.page(t, "?pageSize=1")
	if all.Total != 2 || len(all.Items) != 1 || all.Items[0].ID != item.ID || all.Items[0].Events != 2 || all.Items[0].Devices != 2 ||
		all.Items[0].Version != "0.5.83" || all.Items[0].Platform != "win32" || all.Items[0].Severity != "error" ||
		all.Items[0].FirstSeen != r.OccurredAt || all.Items[0].LastSeen != f.sample.OccurredAt ||
		all.Summary != (desktoperrors.Summary{Events: 3, Devices: 2, Issues: 2, Fatal: 2}) ||
		!reflect.DeepEqual(all.Trend, []desktoperrors.Day{{Day: "2026-12-11", Events: 2}, {Day: "2026-12-12", Events: 1}}) {
		t.Fatal(all)
	}
	second := f.page(t, "?page=2&pageSize=1")
	if second.Items[0].Brand != "cutej" || second.Summary != all.Summary || !reflect.DeepEqual(second.Trend, all.Trend) {
		t.Fatal(second)
	}
	for _, query := range []string{"?brand=zenmind&module=updates&platform=darwin&severity=fatal&version=0.5.82&status=open", "?eventId=" + r.EventID} {
		p := f.page(t, query)
		if p.Total != 1 || len(p.Items) != 1 || p.Summary != (desktoperrors.Summary{Events: 1, Devices: 1, Issues: 1, Fatal: 1}) ||
			p.Items[0].ID != item.ID || p.Items[0].Version != r.Version || p.Items[0].Severity != "fatal" || p.Items[0].Platform != "darwin" ||
			len(p.Trend) != 1 || p.Trend[0].Day != "2026-12-11" || p.Trend[0].Events != 1 {
			t.Fatal(query, p)
		}
	}
	for _, q := range []string{"?module=startup", "?status=resolved", "?brand=cutej&platform=darwin", "?version=0.5.81", "?severity=warning"} {
		if p := f.page(t, q); p.Total != 0 || len(p.Items) != 0 || p.Summary != (desktoperrors.Summary{}) || len(p.Trend) != 0 {
			t.Fatal(q, p)
		}
	}
	if p := f.page(t, "?pageSize=101&page=999999"); p.PageSize != 100 || len(p.Items) != 0 || p.Total != 2 {
		t.Fatal(p)
	}
	for _, q := range []string{"?unknown=id", "?brand=CuteJ", "?module=test", "?page=0", "?pageSize=-1", "?eventId=123", "?page=2&page=1", "?status=open%27", "?version=%zz"} {
		checkDesktopResponse(t, f.request("GET", issuesPath+q, "", "admin"), 400)
	}
}

func TestDesktopErrorsStatusAndLateDelivery(t *testing.T) {
	f := newErrorFixture(t)
	f.send(t, f.sample)
	id := f.page(t, "").Items[0].ID
	update := func(status string) {
		t.Helper()
		body := `{"status":"` + status + `"}`
		if got := checkDesktopResponse(t, f.request("PUT", issuesPath+"/"+id, body, "admin"), 200); strings.TrimSpace(got) != body {
			t.Fatal(got)
		}
		if f.page(t, "?status="+status).Total != 1 || f.detail(t, id).Issue.Status != status {
			t.Fatal(status)
		}
	}
	update("investigating")
	update("resolved")
	f.now = f.now.Add(time.Minute)
	f.send(t, f.sample)
	r := f.sample
	r.EventID = fmt.Sprintf("%032x", 2)
	r.OccurredAt--
	f.send(t, r)
	r.EventID = fmt.Sprintf("%032x", 3)
	r.OccurredAt++
	f.send(t, r)
	if d := f.detail(t, id); d.Issue.Status != "resolved" || d.Issue.Events != 3 {
		t.Fatal(d)
	}
	update("resolved") // a retried PUT must not hide a new event already queued
	r.EventID = fmt.Sprintf("%032x", 4)
	r.OccurredAt = f.now.Add(-time.Second).UnixMilli()
	f.send(t, r)
	if d := f.detail(t, id); d.Issue.Status != "regressed" || d.Issue.Events != 4 || f.page(t, "?status=regressed").Total != 1 {
		t.Fatal(d)
	}
	update("resolved")
	f.now = f.now.Add(time.Second)
	r.OccurredAt = f.now.UnixMilli()
	f.send(t, r) // even changed duplicate metadata must not re-open
	if d := f.detail(t, id); d.Issue.Status != "resolved" || d.Issue.Events != 4 {
		t.Fatal(d)
	}
	update("open")
}

func TestDesktopErrorsSessionsAndCSRF(t *testing.T) {
	f := newErrorFixture(t)
	f.send(t, f.sample)
	path := issuesPath + "/" + f.page(t, "").Items[0].ID
	const status = `{"status":"resolved"}`
	for role, code := range map[string]int{"": 401, "no-session": 401, "user": 403, "disabled": 403} {
		checkDesktopResponse(t, f.request("GET", issuesPath, "", role), code)
		checkDesktopResponse(t, f.request("GET", path, "", role), code)
		checkDesktopResponse(t, f.request("PUT", path, status, role), code)
	}
	checkDesktopResponse(t, f.request("GET", path, "", "admin", func(r *http.Request) { r.TLS = nil }), 403)
	for _, option := range []func(*http.Request){
		func(r *http.Request) { r.Header.Del("X-CSRF-Token") },
		func(r *http.Request) { r.Header.Del("Origin") },
		func(r *http.Request) { r.Header.Add("Origin", "https://elsewhere.test") },
		func(r *http.Request) { r.Header.Add("X-CSRF-Token", "wrong") },
		func(r *http.Request) { r.TLS = nil; r.Header.Set("X-Forwarded-Proto", "https") },
		func(r *http.Request) { r.Header.Set("X-CSRF-Token", "bad") },
		func(r *http.Request) { r.Header.Set("Origin", "https://elsewhere.test") },
	} {
		checkDesktopResponse(t, f.request("PUT", path, status, "admin", option), 403)
	}
	for _, body := range []string{`{"status":"regressed"}`, `{"Status":"open"}`, `{"status":null}`, status + " {}", `{"status":"open","status":"resolved"}`, `{"status":"resolved","note":"untrusted-test-marker"}`} {
		checkDesktopResponse(t, f.request("PUT", path, body, "admin"), 400)
	}
	checkDesktopResponse(t, f.request("PUT", path, strings.Repeat(" ", 257), "admin"), 413)
	checkDesktopResponse(t, f.request("PUT", issuesPath+"/missing", status, "admin"), 404)
	checkDesktopResponse(t, f.request("GET", issuesPath+"/missing", "", "admin"), 404)
	if f.page(t, "").Items[0].Status != "open" {
		t.Fatal("rejected change persisted")
	}
	f.now = f.now.Add(time.Hour)
	checkDesktopResponse(t, f.request("GET", path, "", "admin"), 401)
}

func TestDesktopErrorsOlderEventLookup(t *testing.T) {
	f := newErrorFixture(t)
	for i := 1; i <= 23; i++ {
		r := f.sample
		r.EventID = fmt.Sprintf("%032x", i)
		r.OccurredAt -= int64(24 - i)
		f.send(t, r)
	}
	id := f.page(t, "").Items[0].ID
	d := f.detail(t, id)
	if len(d.Events) != 20 || d.Events[0].EventID != fmt.Sprintf("%032x", 23) || d.Events[19].EventID != fmt.Sprintf("%032x", 4) {
		t.Fatal(d)
	}
	found := f.detail(t, id+"?eventId="+f.sample.EventID)
	if len(found.Events) != 1 || found.Events[0].EventID != f.sample.EventID || found.Issue.Events != 1 {
		t.Fatal(found)
	}
	path := issuesPath + "/" + id
	checkDesktopResponse(t, f.request("GET", path+"?eventId=bad", "", "admin"), 400)
	checkDesktopResponse(t, f.request("GET", path+"?eventId="+strings.Repeat("a", 32), "", "admin"), 404)
}

func TestDesktopErrorsConcurrentRetries(t *testing.T) {
	f := newErrorFixture(t)
	var wg sync.WaitGroup
	for range 24 {
		wg.Go(func() {
			if rec := f.request("POST", collectPath, sampleReport, ""); rec.Code != 204 {
				t.Errorf("unexpected response %d %s", rec.Code, rec.Body.String())
			}
		})
	}
	wg.Wait()
	if page := f.page(t, ""); page.Summary.Events != 1 || page.Total != 1 || page.Items[0].Devices != 1 {
		t.Fatal(page)
	}
}

func TestDesktopErrorsUnavailable(t *testing.T) {
	f := newErrorFixture(t)
	if err := f.server.desktopErrors.Close(); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		checkDesktopResponse(t, f.request("POST", collectPath, sampleReport, ""), 503)
		checkDesktopResponse(t, f.request("GET", issuesPath, "", "admin"), 503)
		checkDesktopResponse(t, f.request("GET", issuesPath, "", ""), 401)
		checkDesktopResponse(t, f.request("PUT", issuesPath+"/"+strings.Repeat("a", 32), `{"status":"open"}`, "admin"), 503)
		for _, path := range []string{"/api/health", "/api/downloads/stats", "/api/auth/me"} {
			if got := f.request("GET", path, "", "admin"); got.Code != 200 {
				t.Fatal("unavailable official route", path, got.Code)
			}
		}
		f.server.desktopErrors = nil
	}
}

func TestDesktopErrorsRejectUnexpectedFields(t *testing.T) {
	f := newErrorFixture(t)
	const frame = `{"file":"main/index.js","line":1,"column":238}`
	const crumbs = `["check-update","download","verify-package"]`
	for _, tc := range []struct{ name, find, replacement string }{
		{"version", `"schemaVersion":1`, `"schemaVersion":2`},
		{"case", `"eventId"`, `"EventId"`},
		{"duplicate", `"brand"`, `"br\u0061nd":"untrusted-test-marker","brand"`},
		{"top-level", `"schemaVersion"`, `"url":"untrusted-test-marker","schemaVersion"`},
		{"local-summary", `"schemaVersion"`, `"summary":"untrusted-test-marker","schemaVersion"`},
		{"debug", `"schemaVersion"`, `"stack":"untrusted-test-marker","schemaVersion"`},
		{"event-id", f.sample.EventID, strings.Repeat("A", 32)},
		{"device-id", f.sample.DeviceID, strings.Repeat("a", 31)},
		{"seconds", "1797060720000", "1797060720"},
		{"future", "1797060720000", "1797061080000"},
		{"old", "1797060720000", "1794468720000"},
		{"brand", "zenmind", "example"},
		{"release", "0.5.83", "0.5.83+untrusted-test-marker"},
		{"bad-build", f.sample.BuildID, "untrusted-test-marker"},
		{"missing-build", `"buildId":"` + f.sample.BuildID + `",`, ""},
		{"web-field", `"buildId"`, `"webclientBuildId":null,"buildId"`},
		{"os", "win32", "linux"},
		{"arch", "x64", "x86"},
		{"process", `"main"`, `"unknown"`},
		{"module", "updates", "private"},
		{"action", "verify-package", "untrusted-test-marker"},
		{"code", "UPDATE_CHECKSUM_MISMATCH", "ARBITRARY_TEXT"},
		{"severity", `"severity":"error"`, `"severity":"warn"`},
		{"class", `"Error"`, `"PrivateError"`},
		{"crumb", crumbs, `["untrusted-test-marker"]`},
		{"null-crumb", crumbs, `[null]`},
		{"no-crumbs", crumbs, `null`},
		{"crumb-count", crumbs, `[` + strings.Repeat(`"download",`, 20) + `"download"]`},
		{"no-frames", "[" + frame + "]", "null"},
		{"frame-count", frame, strings.Repeat(frame+",", 20) + frame},
		{"fake-source", `"file"`, `"sourceFile":"untrusted-test-marker","file"`},
		{"duplicate-frame", `"line"`, `"line":1,"line"`},
		{"zero", `"column":238`, `"column":0`},
		{"negative", `"line":1`, `"line":-1`},
		{"fraction", `"line":1`, `"line":1.5`},
		{"overflow", `"line":1`, `"line":2147483648`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data := strings.Replace(sampleReport, tc.find, tc.replacement, 1)
			if data == sampleReport {
				t.Fatal("fixture not changed")
			}
			checkDesktopResponse(t, f.request("POST", collectPath, data, ""), 400)
		})
	}
	for _, data := range []string{"", "[]", "null", sampleReport + "{}", sampleReport + " garbage"} {
		checkDesktopResponse(t, f.request("POST", collectPath, data, ""), 400)
	}
	if page := f.page(t, ""); page.Total != 0 {
		t.Fatal(page)
	}
}

func TestDesktopErrorsPackagePaths(t *testing.T) {
	f := newErrorFixture(t)
	for _, file := range []string{"/Users/test/main/index.js", `C:\\Users\\test\\main\\index.js`, "../main/index.js",
		"main/../index.js", "main/%2e%2e/index.js", "main/index.js?token=value", "main/index.js#id", "file:///main/index.js",
		"https://example.test/index.js", "main/users/private.js", "src/main/index.ts", "dist-electron/preload/" + strings.Repeat("a", 240) + ".js",
		"dist-renderer/assets/secret.js", "dist-renderer/assets/a..b-12345678.js", "js/main.1234abcd.js"} {
		checkDesktopResponse(t, f.request("POST", collectPath, strings.Replace(sampleReport, "main/index.js", file, 1), ""), 400)
	}
	web := f.sample
	web.Code = "UNKNOWN_ERROR"
	web.Process, web.Module = "webclient", "agent-webclient"
	web.Frames = []desktoperrors.Frame{{File: "js/main.1234abcd.js", Line: 1, Column: 1}, {File: "js/10056.0be8ee7d.chunk.js", Line: 2, Column: 9}}
	reject := func(r desktoperrors.Report) {
		t.Helper()
		data, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		checkDesktopResponse(t, f.request("POST", collectPath, string(data), ""), 400)
	}
	reject(web)
	bad := "unknown"
	web.WebclientBuildID = &bad
	reject(web)
	build := "22222222-3333-4444-8555-123456789abc"
	web.WebclientBuildID = &build
	notWeb := web
	notWeb.Process = "renderer"
	reject(notWeb)
	notWeb.Frames = []desktoperrors.Frame{}
	reject(notWeb)
	mixed := web
	mixed.Frames = f.sample.Frames
	reject(mixed)
	f.send(t, web)
	issue := f.page(t, "").Items[0]
	if got := f.detail(t, issue.ID).Events[0]; !reflect.DeepEqual(got, web.Event) {
		t.Fatal(got)
	}
	web.EventID = fmt.Sprintf("%032x", 2)
	web.Frames[0].File = "js/main.5678deaf.js"
	f.send(t, web)
	web.EventID = fmt.Sprintf("%032x", 3)
	web.Frames = web.Frames[1:]
	f.send(t, web)
	web.EventID = fmt.Sprintf("%032x", 4)
	web.Frames[0].File = "js/10056.0a1b2c3d.chunk.js"
	f.send(t, web)
	page := f.page(t, "")
	if page.Total != 2 || page.Items[0].Events != 2 || page.Items[1].Events != 2 {
		t.Fatal(page)
	}
	r := f.sample
	r.Process = "renderer"
	r.Code = "UNCAUGHT_EXCEPTION"
	r.Frames = []desktoperrors.Frame{{File: "dist-renderer/assets/index-Ab10k_z2.js", Line: 1, Column: 238}}
	for i, file := range []string{"dist-renderer/assets/index-Ab10k_z2.js", "dist-renderer/assets/index-Yz01X456.js", "dist-electron/preload/index.js"} {
		r.EventID = fmt.Sprintf("%032x", i+5)
		r.Frames[0].File = file
		f.send(t, r)
	}
	r.EventID = fmt.Sprintf("%032x", 8)
	r.Frames[0].Column++
	f.send(t, r)
	if p := f.page(t, "?module=updates"); p.Total != 3 || p.Summary.Events != 4 {
		t.Fatal(p)
	}
}

func TestDesktopErrorsLimitsAndEmptyArrays(t *testing.T) {
	f := newErrorFixture(t)
	data := sampleReport + strings.Repeat(" ", desktoperrors.MaxBytes-len(sampleReport))
	checkDesktopResponse(t, f.request("POST", collectPath, data+" ", "", func(r *http.Request) { r.ContentLength = -1 }), 413)
	checkDesktopResponse(t, f.request("POST", collectPath, data, ""), 204)
	checkDesktopResponse(t, f.request("POST", collectPath+"?private=value", sampleReport, ""), 400)
	checkDesktopResponse(t, f.request("POST", collectPath, sampleReport, "", func(r *http.Request) { r.Header.Set("Content-Type", "text/plain") }), 415)
	checkDesktopResponse(t, f.request("POST", collectPath, sampleReport, "", func(r *http.Request) { r.Header.Set("Content-Encoding", "gzip") }), 415)
	r := f.sample
	r.EventID = fmt.Sprintf("%032x", 2)
	r.Frames = []desktoperrors.Frame{}
	r.Breadcrumbs = []string{}
	r.Process, r.Module, r.Action, r.Code, r.BuildID = "service", "unknown", "unknown", "UNKNOWN_ERROR", "unknown"
	f.send(t, r)
	p := f.page(t, "?module=unknown")
	d := f.detail(t, p.Items[0].ID)
	if !reflect.DeepEqual(r.Event, d.Events[0]) {
		t.Fatal(d)
	}
	r.EventID = fmt.Sprintf("%032x", 3)
	for range 20 {
		r.Frames = append(r.Frames, f.sample.Frames[0])
		r.Breadcrumbs = append(r.Breadcrumbs, "unknown")
	}
	f.send(t, r)
	if p := f.page(t, ""); p.Summary.Events != 3 {
		t.Fatal(p)
	}
}

func TestDesktopErrorsRateLimit(t *testing.T) {
	f := newErrorFixture(t)
	for i := range 61 {
		code := 400
		if i == 60 {
			code = 429
		}
		rec := f.request("POST", collectPath, "{}", "", func(r *http.Request) {
			r.Header.Set("X-Forwarded-For", fmt.Sprintf("192.0.2.%d", i))
			r.Header.Set("X-Real-IP", fmt.Sprintf("192.0.2.%d", i))
		})
		checkDesktopResponse(t, rec, code)
		if code == 429 && rec.Header().Get("Retry-After") == "" {
			t.Fatal("no backoff")
		}
	}
	for i := range 541 {
		code := 400
		if i == 540 {
			code = 429
		}
		rec := f.request("POST", collectPath, "{}", "", func(r *http.Request) {
			r.RemoteAddr = "10.0.0.1:1234"
			r.Header.Set("X-Real-IP", fmt.Sprintf("198.51.100.%d", i%200))
		})
		checkDesktopResponse(t, rec, code)
	}
	if p := f.page(t, ""); p.Total != 0 {
		t.Fatal(p)
	}
	f.now = f.now.Add(time.Minute)
	f.send(t, f.sample)
}

func TestDesktopErrorsWireContract(t *testing.T) {
	f := newErrorFixture(t)
	checkDesktopResponse(t, f.request("POST", collectPath, sampleReport, "", func(r *http.Request) {
		r.TLS = nil // synthetic in-process request, no transport or listener
		r.Header.Set("Referer", "https://example.test/untrusted-test-marker")
		r.Header.Set("Authorization", "Bearer untrusted-test-marker")
	}), 204)

	// Compare raw JSON keys independently of the Go response structs.
	object := func(data string) map[string]any {
		t.Helper()
		var result map[string]any
		if err := json.Unmarshal([]byte(data), &result); err != nil {
			t.Fatal(err)
		}
		return result
	}
	page := object(checkDesktopResponse(t, f.request("GET", issuesPath, "", "admin"), 200))
	id := f.page(t, "").Items[0].ID
	item := object(`{"brand":"zenmind","module":"updates","action":"verify-package","code":"UPDATE_CHECKSUM_MISMATCH",
		"errorType":"Error","severity":"error","status":"open","version":"0.5.83","platform":"win32",
		"firstSeen":1797060720000,"lastSeen":1797060720000,"events":1,"devices":1}`)
	item["id"] = id
	want := object(`{"total":1,"page":1,"pageSize":20,"summary":{"events":1,"devices":1,"issues":1,"fatal":0},
		"trend":[{"day":"2026-12-12","events":1}]}`)
	want["items"] = []any{item}
	if !reflect.DeepEqual(page, want) {
		t.Fatalf("unexpected list contract: %v", page)
	}
	event := object(sampleReport)
	delete(event, "deviceId")
	detail := object(checkDesktopResponse(t, f.request("GET", issuesPath+"/"+id, "", "admin"), 200))
	if !reflect.DeepEqual(detail, map[string]any{"issue": item, "events": []any{event}}) {
		t.Fatalf("unexpected detail contract: %v", detail)
	}
}

func TestDesktopErrorsDetailUsesListScopeBeforeLimit(t *testing.T) {
	f := newErrorFixture(t)
	old := f.sample
	old.Platform, old.Version, old.Severity = "darwin", "0.5.82", "warning"
	old.OccurredAt -= 100
	f.send(t, old)
	for i := 2; i <= 21; i++ {
		r := f.sample
		r.EventID = fmt.Sprintf("%032x", i)
		r.ErrorType = "TypeError"
		file := "dist-electron/preload/work-panel-floating-chat.js"
		if i%2 == 0 {
			file = "dist-electron/main/workers/new.cjs"
		}
		r.Frames = []desktoperrors.Frame{{File: file, Line: 1, Column: int32(i)}}
		f.send(t, r)
	}
	all := f.page(t, "")
	if all.Total != 1 || all.Summary.Events != 21 || all.Items[0].ErrorType != "TypeError" {
		t.Fatal(all)
	}
	id := all.Items[0].ID
	for _, q := range []string{"?platform=darwin", "?severity=warning", "?version=0.5.82", "?brand=zenmind&module=updates&version=0.5.82&status=open&platform=darwin&severity=warning&eventId=" + old.EventID} {
		d := f.detail(t, id+q)
		if d.Issue != f.page(t, q).Items[0] || d.Issue.Events != 1 || d.Issue.ErrorType != old.ErrorType || !reflect.DeepEqual(d.Events, []desktoperrors.Event{old.Event}) {
			t.Fatal(q, d)
		}
	}
	if d := f.detail(t, id); len(d.Events) != 20 || d.Issue.Events != 21 {
		t.Fatal(d)
	}
	other := f.sample
	other.EventID = fmt.Sprintf("%032x", 22)
	other.Process = "worker"
	f.send(t, other)
	path := issuesPath + "/" + id
	for _, q := range []string{"?status=resolved", "?brand=cutej", "?module=services", "?eventId=" + other.EventID, "?eventId=" + old.EventID + "&platform=win32"} {
		checkDesktopResponse(t, f.request("GET", path+q, "", "admin"), 404)
	}
	for _, q := range []string{"?page=1", "?pageSize=2", "?platform=darwin&platform=darwin", "?brand=invalid", "?q=x"} {
		checkDesktopResponse(t, f.request("GET", path+q, "", "admin"), 400)
	}
	checkDesktopResponse(t, f.request("PUT", path, `{"status":"resolved"}`, "admin"), 200)
	if f.detail(t, id+"?platform=win32").Issue.Status != "resolved" || f.detail(t, id+"?platform=darwin").Issue.Status != "resolved" || f.page(t, "?status=open").Summary.Events != 1 {
		t.Fatal("status must affect exactly one whole issue")
	}
}

func TestDesktopErrorsClockSkew(t *testing.T) {
	f := newErrorFixture(t)
	f.send(t, f.sample)
	id := f.page(t, "").Items[0].ID
	checkDesktopResponse(t, f.request("PUT", issuesPath+"/"+id, `{"status":"resolved"}`, "admin"), 200)
	for i, delta := range []time.Duration{time.Second, 5 * time.Minute} {
		r := f.sample
		r.EventID = fmt.Sprintf("%032x", i+2)
		r.OccurredAt = f.now.Add(delta).UnixMilli()
		f.send(t, r)
		d := f.detail(t, id+"?eventId="+r.EventID)
		want := []string{"resolved", "regressed"}[i]
		if d.Issue.Status != want || d.Events[0].OccurredAt != f.now.UnixMilli() || d.Issue.LastSeen != f.now.UnixMilli() {
			t.Fatal(d)
		}
		f.now = f.now.Add(time.Second)
	}
}

func TestDesktopErrorsOfficialSession(t *testing.T) {
	f := newErrorFixture(t)
	f.send(t, f.sample)
	path := issuesPath + "/" + f.page(t, "").Items[0].ID
	spoof := func(r *http.Request) { r.Header.Set("Authorization", "Bearer admin"); r.Header.Set("X-Role", "admin") }
	checkDesktopResponse(t, f.request("GET", issuesPath, "", "", spoof), 401)
	checkDesktopResponse(t, f.request("GET", issuesPath, "", "user", spoof), 403)
	checkDesktopResponse(t, f.request("GET", issuesPath, "", "admin", func(r *http.Request) { r.AddCookie(&http.Cookie{Name: f.server.cookieName, Value: "user"}) }), 401)
	token := f.request("GET", "/api/auth/csrf", "", "admin")
	var result struct {
		Token string `json:"csrfToken"`
	}
	if token.Code != 200 || json.Unmarshal(token.Body.Bytes(), &result) != nil || result.Token == "" {
		t.Fatal("missing session CSRF")
	}
	proxy := func(r *http.Request) {
		r.TLS = nil
		r.RemoteAddr = "10.0.0.1:1234"
		r.Header.Set("X-Forwarded-Proto", "https")
		r.Header.Set("X-CSRF-Token", result.Token)
	}
	checkDesktopResponse(t, f.request("PUT", path, `{"status":"resolved"}`, "admin", proxy), 200)
	if f.request("POST", "/api/auth/logout", "", "admin", proxy).Code != 200 {
		t.Fatal("logout failed")
	}
	checkDesktopResponse(t, f.request("GET", path, "", "admin"), 401)
	checkDesktopResponse(t, f.request("PUT", path, `{"status":"open"}`, "admin", proxy), 401)
	f.server.store = nil // no auth backend
	checkDesktopResponse(t, f.request("POST", collectPath, sampleReport, "admin"), 204)
}

func TestDesktopErrorsSiteDuringConcurrentReports(t *testing.T) {
	f := newErrorFixture(t)
	catalog, err := release.OpenSQLite(t.Context(), filepath.Join(t.TempDir(), "site.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer catalog.Close()
	if err := catalog.EnsureSchema(t.Context()); err != nil {
		t.Fatal(err)
	}
	f.server.desktopUpdates = catalog
	f.server.installerCatalog = catalog
	var wg sync.WaitGroup
	for i := range 24 {
		body := strings.Replace(sampleReport, f.sample.EventID, fmt.Sprintf("%032x", i), 1)
		wg.Go(func() {
			if rec := f.request("POST", collectPath, body, ""); rec.Code != 204 {
				t.Errorf("report %d", rec.Code)
			}
		})
		wg.Go(func() {
			if rec := f.request("GET", issuesPath, "", "admin"); rec.Code != 200 {
				t.Errorf("list %d", rec.Code)
			}
		})
	}
	checkSite := func() {
		t.Helper()
		start := time.Now()
		for _, path := range []string{"/api/auth/me", "/api/installers", "/api/downloads/stats", "/api/admin/updates", "/api/health"} {
			if rec := f.request("GET", path, "", "admin"); rec.Code != 200 {
				t.Errorf("%s: %d", path, rec.Code)
			}
		}
		t.Logf("site routes took %v", time.Since(start))
	}
	checkSite()
	wg.Wait()
	if f.page(t, "").Summary.Events != 24 {
		t.Fatal("lost reports")
	}
	if err := f.server.desktopErrors.Close(); err != nil {
		t.Fatal(err)
	}
	checkSite()
	if err := EnsureInitialAdmin(t.Context(), f.server.store, "local@example.test", "local-test"); err != nil {
		t.Fatal(err)
	}
	login := f.request("POST", "/api/auth/login", `{"email":"local@example.test","password":"local-test"}`, "")
	if login.Code != 200 || len(login.Result().Cookies()) != 1 {
		t.Fatal("login failed with error storage closed", login.Code)
	}
}
