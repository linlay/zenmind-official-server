package release

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/linlay/zenmind-official-server/internal/config"
)

var testPolicy = config.ReleasePolicy{
	InstallerKeys: []string{"windows", "mac"}, Directory: "desktop", PublicBase: "/install/releases/desktop",
	ArtifactExtensions: map[string]string{"darwin-arm64": ".zip", "darwin-x64": ".zip", "win32-x64": ".exe", "win32-arm64": ".exe"},
}

func TestSQLiteCatalogUpsertListAndRejectsInvalidKey(t *testing.T) {
	ctx := context.Background()
	catalog, err := OpenSQLite(ctx, filepath.Join(t.TempDir(), "data.sqlite"), testPolicy)
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	defer catalog.Close()
	if err := catalog.EnsureSchema(ctx); err != nil {
		t.Fatalf("ensure schema: %v", err)
	}

	err = catalog.UpsertInstaller(ctx, Installer{Key: "linux", Available: true})
	if !errors.Is(err, ErrInvalidInstallerKey) {
		t.Fatalf("expected invalid key, got %v", err)
	}

	updatedAt := time.Date(2026, 6, 13, 1, 2, 3, 0, time.UTC)
	err = catalog.UpsertInstaller(ctx, Installer{
		Key:       "windows",
		Available: true,
		Version:   "0.2.4",
		Href:      "/install/releases/desktop/0.2.4/ZenMind-0.2.4-x64.exe",
		FileName:  "ZenMind-0.2.4-x64.exe",
		SizeBytes: 12,
		SHA256:    "abc123",
		UpdatedAt: updatedAt,
	})
	if err != nil {
		t.Fatalf("upsert installer: %v", err)
	}

	installers, err := catalog.ListInstallers(ctx)
	if err != nil {
		t.Fatalf("list installers: %v", err)
	}
	if len(installers) != 1 {
		t.Fatalf("expected one installer, got %#v", installers)
	}
	got := installers[0]
	if got.Key != "windows" || !got.Available || got.Version != "0.2.4" || got.FileName != "ZenMind-0.2.4-x64.exe" {
		t.Fatalf("unexpected installer: %#v", got)
	}
	if got.SizeBytes != 12 || got.SHA256 != "abc123" || !got.UpdatedAt.Equal(updatedAt) {
		t.Fatalf("unexpected metadata: %#v", got)
	}
}

func TestCustomInstallerPolicy(t *testing.T) {
	policy := config.ReleasePolicy{InstallerKeys: []string{"linux", "mac"}, Directory: "client", PublicBase: "/downloads", ArtifactExtensions: map[string]string{"linux-arm64": ".tar.gz"}}
	ctx := t.Context()
	db := filepath.Join(t.TempDir(), "catalog.db")
	catalog, err := OpenSQLite(ctx, db, policy)
	if err != nil {
		t.Fatal(err)
	}
	defer catalog.Close()
	if err := catalog.EnsureSchema(ctx); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"mac", "linux"} {
		if err := catalog.UpsertInstaller(ctx, Installer{Key: key}); err != nil {
			t.Fatal(err)
		}
	}
	if err := catalog.UpsertInstaller(ctx, Installer{Key: "windows"}); !errors.Is(err, ErrInvalidInstallerKey) {
		t.Fatal("unsupported platform")
	}
	list, err := catalog.ListInstallers(ctx)
	if err != nil || len(list) != 2 || list[0].Key != "linux" {
		t.Fatal("configured platform order ignored", err)
	}
	m := testDesktopManifest()
	a := m.Artifacts["darwin-arm64"]
	a.URL = "https://example.test/test.tar.gz"
	m.Artifacts = map[string]DesktopArtifact{"linux-arm64": a}
	if err := ValidateDesktopManifest(m, policy.ArtifactExtensions); err != nil {
		t.Fatal(err)
	}
	if err := ValidateDesktopManifest(m, testPolicy.ArtifactExtensions); err == nil {
		t.Fatal("unexpected platform allowed")
	}
}
