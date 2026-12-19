package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/linlay/zenmind-official-server/internal/config"
)

func TestOptionalDesktopErrorStore(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "reports.sqlite")
	cfg := config.Config{SQLiteDBPath: filepath.Join(dir, "site.sqlite"), DesktopErrorsDBPath: path}
	if openDesktopErrors(t.Context(), cfg) != nil {
		t.Fatal("disabled store opened")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("disabled store touched disk")
	}
	cfg.DesktopErrorsEnabled = true
	if err := os.WriteFile(cfg.SQLiteDBPath, nil, 0600); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(dir, "alias.sqlite")
	if err := os.Symlink(cfg.SQLiteDBPath, alias); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{alias, dir, cfg.SQLiteDBPath, "", path + "?mode=memory"} {
		cfg.DesktopErrorsDBPath = bad
		if openDesktopErrors(t.Context(), cfg) != nil {
			t.Fatal("unexpected store", bad)
		}
	}
	cfg.DesktopErrorsDBPath = path
	store := openDesktopErrors(t.Context(), cfg)
	if store == nil {
		t.Fatal("missing store")
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
}
