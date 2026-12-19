// Package errormaps resolves packaged JS frames for authenticated detail reads.
// It has no dependency on the report receiver, database or HTTP handlers.
package errormaps

import (
	"context"
	"regexp"
	"strings"
)

const (
	maxFrames   = 20 * 20
	maxFiles    = 32
	maxBytes    = 64 << 20
	maxMap      = 24 << 20
	maxMetadata = 1 << 20
)

var (
	uuid     = regexp.MustCompile(`^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$`)
	version  = regexp.MustCompile(`^[0-9]{1,6}\.[0-9]{1,6}\.[0-9]{1,6}$`)
	electron = regexp.MustCompile(`^(main|preload)/([\w-]+/)*[\w-][\w.-]*\.[cm]?js$`)
	asset    = regexp.MustCompile(`^assets/[\w-][\w.-]{0,200}-[\w-]{8}\.js$`)
	webpack  = regexp.MustCompile(`^js/(main|[0-9]{1,10})\.[0-9a-f]{8}(\.chunk)?\.js$`)
)

// Frame is a validated event's identity and a one-based JS position.
type Frame struct {
	Brand, Version, BuildID, Process, WebclientBuildID string
	File                                               string
	Line, Column                                       int32
}

// Location is safe to embed in the admin response. Its zero value means unresolved.
type Location struct {
	SourceFile   string `json:"sourceFile,omitempty"`
	SourceLine   int32  `json:"sourceLine,omitempty"`
	SourceColumn int32  `json:"sourceColumn,omitempty"`
}

func (l Location) OK() bool { return l.SourceFile != "" }

type Resolver struct {
	root  string
	slots chan struct{}
}

// New takes an absolute private directory. Share one resolver across reads.
// An empty path disables resolution.
func New(root string) *Resolver {
	return &Resolver{root: strings.TrimRight(root, "/"), slots: make(chan struct{}, 2)}
}

type build struct {
	product, id, brand, version string
}

func (f Frame) target() (build, string) {
	if f.Line <= 0 || f.Column <= 0 || len(f.File) > 240 || strings.Contains(f.File, "..") ||
		!version.MatchString(f.Version) || (f.Brand != "zenmind" && f.Brand != "cutej") {
		return build{}, ""
	}
	if f.Process == "webclient" {
		if !uuid.MatchString(f.WebclientBuildID) || !webpack.MatchString(f.File) {
			return build{}, ""
		}
		// The embedded program ships independently of the Desktop version.
		return build{product: "webclient", id: f.WebclientBuildID}, f.File
	}
	if !uuid.MatchString(f.BuildID) || f.WebclientBuildID != "" {
		return build{}, ""
	}
	b := build{"desktop", f.BuildID, f.Brand, f.Version}
	if file := strings.TrimPrefix(f.File, "dist-electron/"); electron.MatchString(file) {
		return b, "dist-electron/" + file
	}
	if file := strings.TrimPrefix(f.File, "dist-renderer/"); asset.MatchString(file) {
		return b, "dist-renderer/" + file
	}
	return build{}, ""
}

// Resolve returns results in input order, or nil for more than one detail page.
// Overload, cancellation and invalid artifacts leave affected positions empty.
// Each map is read and scanned at most once per detail page.
func (r *Resolver) Resolve(ctx context.Context, frames []Frame) []Location {
	if len(frames) > maxFrames {
		return nil
	}
	out := make([]Location, len(frames))
	if r == nil || r.root == "" || ctx.Err() != nil {
		return out
	}
	select {
	case r.slots <- struct{}{}:
		defer func() { <-r.slots }()
	default:
		return out
	}
	type key struct {
		build
		file string
	}
	groups := make(map[key][]position)
	var order []key
	for i, f := range frames {
		b, file := f.target()
		if file == "" {
			continue
		}
		k := key{b, file}
		if _, exists := groups[k]; !exists {
			if len(order) == maxFiles {
				continue
			}
			order = append(order, k)
		}
		groups[k] = append(groups[k], position{f.Line - 1, f.Column - 1, i})
	}
	archive := reader{root: r.root, remaining: maxBytes}
	manifests := make(map[build]map[string]string)
	for _, k := range order {
		if ctx.Err() != nil {
			break
		}
		dir := k.product + "/" + k.id + "/"
		if _, seen := manifests[k.build]; !seen {
			manifests[k.build] = archive.manifest(dir, k.build)
		}
		hash := manifests[k.build][k.file]
		if hash == "" {
			continue
		}
		data := archive.read(dir+k.file+".map", maxMap)
		if data == nil || digest(data) != hash || ctx.Err() != nil {
			continue
		}
		var m sourceMap
		if !m.decode(data) || m.file != k.file || m.buildID != k.id {
			continue
		}
		m.resolve(ctx, k.product == "webclient", groups[k], out)
	}
	return out
}
