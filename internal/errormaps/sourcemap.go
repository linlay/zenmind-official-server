package errormaps

import (
	"cmp"
	"context"
	"math"
	"regexp"
	"slices"
	"strings"
)

type sourceMap struct {
	file, buildID, mappings string
	sources, names          array[string]
	lengths                 array[int32]
}

func (m *sourceMap) decode(data []byte) bool {
	var version int
	if !object(data, map[string]any{
		"version": &version, "file": &m.file, "x_buildId": &m.buildID,
		"sources": &m.sources, "names": &m.names, "mappings": &m.mappings,
		"x_lineLengths": &m.lengths,
	}) || version != 3 || m.mappings == "" || len(m.lengths) == 0 || len(m.sources) == 0 || m.names == nil {
		return false
	}
	for _, length := range m.lengths {
		if length < 0 {
			return false
		}
	}
	return true
}

var (
	owned  = regexp.MustCompile(`^src/([\w.-]+/)*[\w.-]+\.[cm]?[jt]sx?$`)
	vendor = regexp.MustCompile(`(?i)/([.]|node_modules|vendors?|third[-_]?party)/`)
)

func sourcePath(name string, web bool) string {
	if web {
		var ok bool
		name, ok = strings.CutPrefix(name, "webpack://agent-webclient/")
		if !ok {
			return ""
		}
		name = strings.TrimPrefix(name, "./")
	}
	if len(name) > 320 || strings.Contains(name, "..") || !owned.MatchString(name) || vendor.MatchString(name) {
		return ""
	}
	return strings.Clone(name)
}

type position struct {
	line, column int32
	index        int
}

// Source Map v3 stores Base64 VLQ deltas. Only the generated column resets
// on a new line. A one-field segment explicitly ends any prior mapping.
func (m *sourceMap) resolve(ctx context.Context, web bool, points []position, out []Location) {
	slices.SortFunc(points, func(a, b position) int {
		return cmp.Or(cmp.Compare(a.line, b.line), cmp.Compare(a.column, b.column))
	})
	for i, s := range m.sources {
		m.sources[i] = sourcePath(s, web)
	}
	// Commit only after checking the entire stream, including its suffix.
	matches := make([]Location, len(points))
	next := 0
	var source, line, column, name int64
	var row int32
	segments := 0
	for encoded := range strings.SplitSeq(m.mappings, ";") {
		if int(row) >= len(m.lengths) || ctx.Err() != nil {
			return
		}
		limit := m.lengths[row]
		var last Location
		flush := func(until int64) {
			for next < len(points) && points[next].line == row && int64(points[next].column) < until {
				if points[next].column < limit {
					matches[next] = last
				}
				next++
			}
		}
		var generated int64
		if encoded != "" {
			first := true
			for segment := range strings.SplitSeq(encoded, ",") {
				segments++
				if segments > 4_000_000 || (segments%4096 == 0 && ctx.Err() != nil) {
					return
				}
				delta, ok := vlq(&segment)
				if !ok || delta < 0 || (!first && delta == 0) {
					return
				}
				first = false
				generated += delta
				if generated > int64(limit) {
					return
				}
				flush(generated)
				last = Location{}
				if segment == "" {
					continue
				}
				if !advance(&segment, &source, int64(len(m.sources))) ||
					!advance(&segment, &line, math.MaxInt32) || !advance(&segment, &column, math.MaxInt32) {
					return
				}
				if segment != "" && (!advance(&segment, &name, int64(len(m.names))) || segment != "") {
					return
				}
				if file := m.sources[source]; file != "" {
					last = Location{file, int32(line + 1), int32(column + 1)}
				}
			}
		}
		flush(math.MaxInt32)
		row++
	}
	for i, p := range points {
		out[p.index] = matches[i]
	}
}

func advance(segment *string, value *int64, limit int64) bool {
	delta, ok := vlq(segment)
	*value += delta
	return ok && *value >= 0 && *value < limit
}

var alphabet = func() [256]byte {
	var table [256]byte
	for i := range table {
		table[i] = 0xff
	}
	for i, c := range "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/" {
		table[c] = byte(i)
	}
	return table
}()

func vlq(segment *string) (int64, bool) {
	var n int64
	for i := 0; i < len(*segment) && i < 7; i++ {
		digit := alphabet[(*segment)[i]]
		if digit == 0xff {
			return 0, false
		}
		n |= int64(digit&31) << (5 * i)
		if digit&32 == 0 {
			if n > math.MaxUint32 || n == 1 || (i > 0 && digit == 0) {
				return 0, false
			}
			*segment = (*segment)[i+1:]
			if n&1 != 0 {
				return -(n >> 1), true
			}
			return n >> 1, true
		}
	}
	return 0, false
}
