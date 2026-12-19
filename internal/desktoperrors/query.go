package desktoperrors

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/url"
	"slices"
	"strconv"
	"time"
)

type Issue struct {
	ID        string `json:"id"`
	Brand     string `json:"brand"`
	Module    string `json:"module"`
	Action    string `json:"action"`
	Code      string `json:"code"`
	ErrorType string `json:"errorType"`
	Severity  string `json:"severity"`
	Status    string `json:"status"`
	Version   string `json:"version"`
	Platform  string `json:"platform"`
	FirstSeen int64  `json:"firstSeen"`
	LastSeen  int64  `json:"lastSeen"`
	Events    int    `json:"events"`
	Devices   int    `json:"devices"`
}

type Summary struct {
	Events  int `json:"events"`
	Devices int `json:"devices"`
	Issues  int `json:"issues"`
	Fatal   int `json:"fatal"`
}

type Day struct {
	Day    string `json:"day"`
	Events int    `json:"events"`
}

type Page struct {
	Items    []Issue `json:"items"`
	Total    int     `json:"total"`
	Page     int     `json:"page"`
	PageSize int     `json:"pageSize"`
	Summary  Summary `json:"summary"`
	Trend    []Day   `json:"trend"`
}

type Detail struct {
	Issue  Issue   `json:"issue"`
	Events []Event `json:"events"`
}

const joinEvents = " FROM desktop_error_event e JOIN desktop_error_issue i ON i.id = e.issue_id WHERE 1=1"

func filters(q url.Values, page *Page) (string, []any, error) {
	from := joinEvents
	var args []any
	for key, values := range q {
		if len(values) != 1 || values[0] == "" {
			return "", nil, ErrInvalid
		}
		value := values[0]
		switch key {
		case "page", "pageSize":
			if page == nil {
				return "", nil, ErrInvalid
			}
			n, err := strconv.ParseUint(value, 10, 31)
			if err != nil || n == 0 {
				return "", nil, ErrInvalid
			}
			if key == "page" {
				page.Page = int(n)
			} else {
				page.PageSize = min(100, int(n))
			}
			continue
		case "brand", "module", "status", "platform", "severity":
			allowed := map[string][]string{
				"brand": brands, "module": modules, "status": statuses, "platform": platforms, "severity": severities,
			}
			if !slices.Contains(allowed[key], value) {
				return "", nil, ErrInvalid
			}
			from += " AND " + key + " = ?"
		case "version":
			if !versionPattern.MatchString(value) {
				return "", nil, ErrInvalid
			}
			from += " AND e.version = ?"
		case "eventId":
			if !idPattern.MatchString(value) {
				return "", nil, ErrInvalid
			}
			from += " AND e.event_id = ?"
		default:
			return "", nil, ErrInvalid
		}
		args = append(args, value)
	}
	return from, args, nil
}

// Rank only matching events. The latest type, severity, platform and version must
// come from the same row, with receipt order breaking ties within a millisecond.
func issues(ctx context.Context, tx *sql.Tx, from string, args []any, limit int, offset int64) ([]Issue, error) {
	rows, err := tx.QueryContext(ctx, `
		WITH ranked AS (
			SELECT i.id, e.rowid AS event_row, e.device_hash, e.occurred_at,
				row_number() OVER (PARTITION BY i.id ORDER BY e.occurred_at DESC, e.rowid DESC) AS rank
			`+from+`
		), page AS (
			SELECT id, max(event_row) FILTER (WHERE rank=1) AS latest,
				min(occurred_at) AS first_seen, max(occurred_at) AS last_seen,
				count(*) AS events, count(DISTINCT device_hash) AS devices
			FROM ranked GROUP BY id ORDER BY last_seen DESC, id LIMIT ? OFFSET ?
		)
		SELECT i.id, i.brand, i.module, i.action, i.code, json_extract(e.detail, '$.errorType'), i.status,
			e.severity, e.version, e.platform, p.first_seen, p.last_seen, p.events, p.devices
		FROM page p JOIN desktop_error_issue i ON i.id = p.id
		JOIN desktop_error_event e ON e.rowid = p.latest
		ORDER BY p.last_seen DESC, p.id`, append(args, limit, offset)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := []Issue{}
	for rows.Next() {
		var i Issue
		if err := rows.Scan(&i.ID, &i.Brand, &i.Module, &i.Action, &i.Code, &i.ErrorType, &i.Status,
			&i.Severity, &i.Version, &i.Platform, &i.FirstSeen, &i.LastSeen, &i.Events, &i.Devices); err != nil {
			return nil, err
		}
		result = append(result, i)
	}
	return result, rows.Err()
}

func (s *Store) List(ctx context.Context, q url.Values, now time.Time) (*Page, error) {
	result := &Page{Page: 1, PageSize: 20, Trend: []Day{}}
	from, args, err := filters(q, result)
	if err != nil {
		return nil, err
	}
	if err := s.expire(ctx, now); err != nil {
		return nil, err
	}
	// A single snapshot keeps summary, trend and paged results consistent.
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	summary := &result.Summary
	err = tx.QueryRowContext(ctx, `
		SELECT count(*), count(DISTINCT e.device_hash), count(DISTINCT i.id),
			count(*) FILTER (WHERE e.severity='fatal')`+from, args...).
		Scan(&summary.Events, &summary.Devices, &summary.Issues, &summary.Fatal)
	if err != nil {
		return nil, err
	}
	result.Total = summary.Issues
	offset := int64(result.Page-1) * int64(result.PageSize)
	result.Items, err = issues(ctx, tx, from, args, result.PageSize, offset)
	if err != nil {
		return nil, err
	}
	rows, err := tx.QueryContext(ctx, `
		SELECT date(e.occurred_at/1000, 'unixepoch') AS day, count(*)`+from+" GROUP BY day ORDER BY day", args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var day Day
		if err := rows.Scan(&day.Day, &day.Events); err != nil {
			return nil, err
		}
		result.Trend = append(result.Trend, day)
	}
	return result, rows.Err()
}

func (s *Store) Detail(ctx context.Context, id string, q url.Values, now time.Time) (*Detail, error) {
	if !idPattern.MatchString(id) {
		return nil, ErrNotFound
	}
	from, args, err := filters(q, nil)
	if err != nil {
		return nil, err
	}
	from += " AND i.id = ?"
	args = append(args, id)
	if err := s.expire(ctx, now); err != nil {
		return nil, err
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	items, err := issues(ctx, tx, from, args, 1, 0)
	if err != nil {
		return nil, err
	}
	if len(items) == 0 {
		return nil, ErrNotFound
	}
	result := &Detail{Issue: items[0]}
	rows, err := tx.QueryContext(ctx, "SELECT e.detail"+from+" ORDER BY e.occurred_at DESC, e.rowid DESC LIMIT 20", args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var detail []byte
		var event Event
		if err := rows.Scan(&detail); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(detail, &event); err != nil {
			return nil, err
		}
		result.Events = append(result.Events, event)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(result.Events) == 0 {
		return nil, ErrNotFound
	}
	return result, nil
}
