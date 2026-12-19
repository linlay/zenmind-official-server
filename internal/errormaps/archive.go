package errormaps

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"golang.org/x/sys/unix"
)

type reader struct {
	root      string
	remaining int64
}

// Open every component relative to its already opened parent. NOFOLLOW also
// excludes links pointing inside the tree. NONBLOCK prevents a FIFO from
// hanging a read before the regular-file check.
func (r *reader) read(name string, limit int64) []byte {
	path := strings.TrimPrefix(r.root, "/")
	if path == r.root || !fs.ValidPath(path) || path == "." || !fs.ValidPath(name) {
		return nil
	}
	const flags = unix.O_RDONLY | unix.O_NOFOLLOW | unix.O_CLOEXEC | unix.O_NONBLOCK
	fd, err := unix.Open("/", flags|unix.O_DIRECTORY, 0)
	if err != nil {
		return nil
	}
	rest := path + "/" + name
	for {
		part, tail, more := strings.Cut(rest, "/")
		mode := flags
		if more {
			mode |= unix.O_DIRECTORY
		}
		child, err := unix.Openat(fd, part, mode, 0)
		unix.Close(fd)
		if err != nil {
			return nil
		}
		fd, rest = child, tail
		if !more {
			break
		}
	}
	f := os.NewFile(uintptr(fd), "")
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > min(limit, r.remaining) {
		return nil
	}
	r.remaining -= info.Size()
	// Require EOF immediately after the recorded size, even if the file
	// changed while we were reading it.
	data := make([]byte, info.Size()+1)
	if n, err := f.ReadAt(data, 0); int64(n) != info.Size() || err != io.EOF {
		return nil
	}
	return data[:info.Size()]
}

func digest(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

var (
	badJSON  = errors.New("invalid private artifact")
	hash     = regexp.MustCompile(`^[a-f0-9]{64}$`)
	revision = regexp.MustCompile(`^[a-f0-9]{40}([a-f0-9]{24})?$`)
	script   = regexp.MustCompile(`^(dist-electron|dist-renderer)/([\w-]+/)*[\w.-]+\.[cm]?js$`)
)

// encoding/json normally accepts duplicate and case-insensitive field names.
// Consume each allowed key exactly once, including escaped spellings.
func object(raw []byte, fields map[string]any) bool {
	if !utf8.Valid(raw) {
		return false
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return false
	}
	for dec.More() {
		key, err := dec.Token()
		name, ok := key.(string)
		dst := fields[name]
		if err != nil || !ok || dst == nil || dec.Decode(dst) != nil {
			return false
		}
		end := dec.InputOffset()
		if string(raw[max(0, end-4):end]) == "null" {
			return false
		}
		delete(fields, name)
	}
	if t, err := dec.Token(); err != nil || t != json.Delim('}') {
		return false
	}
	_, err := dec.Token()
	return err == io.EOF
}

// Bound arrays before expanding them, even for malformed maps.
type array[T any] []T

func (a *array[T]) UnmarshalJSON(raw []byte) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	if t, err := dec.Token(); err != nil || t != json.Delim('[') {
		return badJSON
	}
	*a = array[T]{}
	for dec.More() {
		var item T
		if len(*a) >= 1<<19 || dec.Decode(&item) != nil {
			return badJSON
		}
		end := dec.InputOffset()
		if string(raw[max(0, end-4):end]) == "null" {
			return badJSON
		}
		*a = append(*a, item)
	}
	return nil // Decode already checked delimiters and trailing bytes.
}

type entry struct{ file, sha, mapSHA string }

func (e *entry) UnmarshalJSON(raw []byte) error {
	if !object(raw, map[string]any{"file": &e.file, "sha256": &e.sha, "mapSha256": &e.mapSHA}) ||
		len(e.file) > 256 || !fs.ValidPath(e.file) || strings.Contains(e.file, "..") ||
		!hash.MatchString(e.sha) || (e.mapSHA != "" && !hash.MatchString(e.mapSHA)) {
		return badJSON
	}
	return nil
}

func (r *reader) webBuild(dir, checksum, id, version, commit string) bool {
	data := r.read(dir+"build.json", maxMetadata)
	var webID, webCommit, webVersion, stamp string
	if data == nil || digest(data) != checksum || !object(data, map[string]any{
		"id": &webID, "commit": &webCommit, "version": &webVersion, "builtAt": &stamp,
	}) {
		return false
	}
	_, err := time.Parse(time.RFC3339Nano, stamp)
	return err == nil && webID == id && webVersion == version && webCommit == commit
}

func (r *reader) manifest(dir string, b build) map[string]string {
	var schema int
	var id, commit, brand, ver, checksum, buildSHA string
	var files []entry
	fields := map[string]any{
		"schemaVersion": &schema, "buildId": &id, "commit": &commit, "brand": &brand,
		"version": &ver, "scriptsSha256": &checksum, "files": &files,
	}
	web := b.product == "webclient"
	if web {
		fields["buildSha256"] = &buildSHA
	}
	if !object(r.read(dir+"manifest.json", maxMetadata), fields) || schema != 1 || id != b.id ||
		!revision.MatchString(commit) || len(files) == 0 || len(files) > 4096 {
		return nil
	}
	if web {
		if brand != "webclient" || !version.MatchString(strings.TrimPrefix(ver, "v")) ||
			!r.webBuild(dir, buildSHA, id, ver, commit) {
			return nil
		}
	} else if brand != b.brand || ver != b.version {
		return nil
	}

	result := make(map[string]string, len(files))
	scripts := make([][2]string, 0, len(files))
	for _, e := range files {
		if _, duplicate := result[e.file]; duplicate || (web && !webpack.MatchString(e.file)) ||
			(!web && !script.MatchString(e.file)) {
			return nil
		}
		result[e.file] = e.mapSHA
		scripts = append(scripts, [2]string{e.file, e.sha})
	}
	// scripts/lib/release-maps.mjs sorts pairs as JS strings ("file,sha256").
	slices.SortFunc(scripts, func(a, b [2]string) int { return strings.Compare(a[0]+",", b[0]+",") })
	encoded, _ := json.Marshal([]any{id, commit, brand, ver, scripts})
	if digest(encoded) != checksum {
		return nil
	}
	return result
}
