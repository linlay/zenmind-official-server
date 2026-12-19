// Package desktoperrors implements the v1 anonymous Desktop report contract.
package desktoperrors

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"
	"time"
)

const (
	MaxBytes  = 32 << 10
	retention = 30 * 24 * time.Hour
)

var (
	ErrInvalid     = errors.New("invalid desktop error request")
	idPattern      = regexp.MustCompile("^[0-9a-f]{32}$")
	buildPattern   = regexp.MustCompile("^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")
	versionPattern = regexp.MustCompile(`^[0-9]{1,6}\.[0-9]{1,6}\.[0-9]{1,6}$`)
	// Only bundled entry points and chunks. No source paths, URLs or filenames from a user's filesystem.
	entryPattern = regexp.MustCompile(`^(dist-electron/(main|preload)/([\w-]+/)*[\w-][\w.-]*\.[cm]?js|(main|preload)/[\w-]+\.js|main/local-document-pdf/viewer\.mjs)$`)
	chunkPattern = regexp.MustCompile(`^(dist-renderer/assets/[\w-][\w.-]{0,200})-[\w-]{8}\.js$`)
	webPattern   = regexp.MustCompile(`^(js/(main|[0-9]{1,10}))\.[a-f0-9]{8}(\.chunk)?\.js$`)

	// Keep in sync with Desktop src/shared/error-monitor.ts. A plausible-looking
	// identifier alone is not enough to allow arbitrary client strings.
	brands     = []string{"zenmind", "cutej"}
	platforms  = []string{"darwin", "win32"}
	processes  = strings.Fields("main renderer preload webclient worker service plugin gpu utility")
	severities = strings.Fields("warning error fatal")
	modules    = strings.Fields(`startup shell identity services agent-platform agent-webclient work-panel
		browser-use plugins marketplace kanban tunnel updates conversation-share pet unknown`)
	actions = strings.Fields(`startup restore shutdown open-window navigate render ipc sign-in refresh-session
		start-service stop-service health-check connect request send-message open-document save-document
		browser-action install uninstall sync check-update download verify-package apply-update share export load-pet unknown`)
	codes = strings.Fields(`UNCAUGHT_EXCEPTION UNHANDLED_REJECTION RENDER_FAILED LOAD_FAILED PROCESS_CRASHED
		PROCESS_KILLED PROCESS_EXITED OUT_OF_MEMORY LAUNCH_FAILED UNRESPONSIVE SERVICE_UNAVAILABLE AUTHENTICATION_FAILED
		PERMISSION_DENIED NETWORK_FAILED UPDATE_CHECKSUM_MISMATCH TIMEOUT OPERATION_FAILED UNKNOWN_ERROR`)
	errorTypes = strings.Fields(`Error TypeError RangeError ReferenceError SyntaxError URIError EvalError
		AggregateError DOMException TimeoutError AbortError`)
	statuses = strings.Fields("open investigating resolved regressed")
)

type Frame struct {
	File   string `json:"file"`
	Line   int32  `json:"line"`
	Column int32  `json:"column"`
}

// Event is the only projection exposed in Admin. Device IDs are input-only.
type Event struct {
	SchemaVersion    int      `json:"schemaVersion"`
	EventID          string   `json:"eventId"`
	OccurredAt       int64    `json:"occurredAt"`
	Brand            string   `json:"brand"`
	Version          string   `json:"version"`
	BuildID          string   `json:"buildId"`
	WebclientBuildID *string  `json:"webclientBuildId,omitempty"`
	Platform         string   `json:"platform"`
	Arch             string   `json:"arch"`
	Process          string   `json:"process"`
	Module           string   `json:"module"`
	Action           string   `json:"action"`
	Code             string   `json:"code"`
	Severity         string   `json:"severity"`
	ErrorType        string   `json:"errorType"`
	Frames           []Frame  `json:"frames"`
	Breadcrumbs      []string `json:"breadcrumbs"`
}

type Report struct {
	Event
	DeviceID string `json:"deviceId"`
}

// Go's struct decoder accepts duplicate and case-insensitive keys. Check each
// object's keys exactly, including escaped duplicates, before decoding values.
func exactObject(data []byte, fields string, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	if start, err := dec.Token(); err != nil || start != json.Delim('{') {
		return ErrInvalid
	}
	allowed := strings.Fields(fields)
	for dec.More() {
		key, err := dec.Token()
		name, ok := key.(string)
		i := slices.Index(allowed, name)
		if err != nil || !ok || i < 0 {
			return ErrInvalid
		}
		allowed = slices.Delete(allowed, i, i+1)
		var value json.RawMessage
		if dec.Decode(&value) != nil || string(value) == "null" {
			return ErrInvalid
		}
	}
	if _, err := dec.Token(); err != nil {
		return ErrInvalid
	}
	if _, err := dec.Token(); err != io.EOF || json.Unmarshal(data, dst) != nil {
		return ErrInvalid
	}
	return nil
}

func (f *Frame) UnmarshalJSON(data []byte) error {
	type plain Frame
	if exactObject(data, "file line column", (*plain)(f)) != nil || f.Line <= 0 || f.Column <= 0 ||
		len(f.File) > 240 || strings.Contains(f.File, "..") || !(entryPattern.MatchString(f.File) || chunkPattern.MatchString(f.File) || webPattern.MatchString(f.File)) {
		return ErrInvalid
	}
	return nil
}

func DecodeReport(data []byte, now time.Time) (Report, error) {
	var r Report
	const fields = `schemaVersion eventId deviceId occurredAt brand version buildId webclientBuildId
		platform arch process module action code severity errorType frames breadcrumbs`
	if len(data) > MaxBytes || exactObject(data, fields, &r) != nil {
		return Report{}, ErrInvalid
	}
	if r.SchemaVersion != 1 || !idPattern.MatchString(r.EventID) || !idPattern.MatchString(r.DeviceID) ||
		r.OccurredAt <= now.Add(-retention).UnixMilli() || r.OccurredAt > now.Add(5*time.Minute).UnixMilli() ||
		!slices.Contains(brands, r.Brand) || !versionPattern.MatchString(r.Version) ||
		(r.BuildID != "unknown" && !buildPattern.MatchString(r.BuildID)) ||
		!slices.Contains(platforms, r.Platform) || (r.Arch != "arm64" && r.Arch != "x64") ||
		!slices.Contains(processes, r.Process) || !slices.Contains(modules, r.Module) ||
		!slices.Contains(actions, r.Action) || !slices.Contains(codes, r.Code) ||
		!slices.Contains(severities, r.Severity) || !slices.Contains(errorTypes, r.ErrorType) ||
		r.Frames == nil || len(r.Frames) > 20 || r.Breadcrumbs == nil || len(r.Breadcrumbs) > 20 {
		return Report{}, ErrInvalid
	}
	r.OccurredAt = min(r.OccurredAt, now.UnixMilli())
	if r.WebclientBuildID != nil && (r.Process != "webclient" || !buildPattern.MatchString(*r.WebclientBuildID)) {
		return Report{}, ErrInvalid
	}
	for _, frame := range r.Frames {
		isWeb := webPattern.MatchString(frame.File)
		if isWeb != (r.Process == "webclient") || (isWeb && r.WebclientBuildID == nil) {
			return Report{}, ErrInvalid
		}
	}
	for _, action := range r.Breadcrumbs {
		if !slices.Contains(actions, action) {
			return Report{}, ErrInvalid
		}
	}
	return r, nil
}

func (e Event) issueID() string {
	key := strings.Join([]string{e.Brand, e.Process, e.Module, e.Action, e.Code}, "|")
	// Only known business failures have a stable identity across call sites.
	switch e.Code {
	case "UPDATE_CHECKSUM_MISMATCH", "SERVICE_UNAVAILABLE", "AUTHENTICATION_FAILED", "PERMISSION_DENIED":
	default:
		var top Frame
		if len(e.Frames) != 0 {
			top = e.Frames[0]
			top.File = strings.TrimPrefix(top.File, "dist-electron/")
			// Ignore content hashes while keeping the chunk identity and coordinates.
			top.File = chunkPattern.ReplaceAllString(top.File, "$1")
			top.File = webPattern.ReplaceAllString(top.File, "$1")
		}
		key += fmt.Sprintf("|%s|%s|%d|%d", e.ErrorType, top.File, top.Line, top.Column)
	}
	digest := sha256.Sum256([]byte(key))
	return hex.EncodeToString(digest[:16])
}

func DecodeStatus(data []byte) (string, error) {
	var input struct {
		Status string `json:"status"`
	}
	if exactObject(data, "status", &input) != nil || !slices.Contains(statuses, input.Status) || input.Status == "regressed" {
		return "", ErrInvalid
	}
	return input.Status, nil
}
