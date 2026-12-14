package main

import (
	"database/sql"
	"os"
	"path/filepath"
	"testing"

	_ "github.com/glebarez/sqlite"
)

func TestSQLiteAndLFSPointerDetection(t *testing.T) {
	tmpDir := t.TempDir()

	// 1. Missing file
	missingPath := filepath.Join(tmpDir, "missing.db")
	if isGitLFSPointer(missingPath) {
		t.Fatalf("expected missing file not to be detected as LFS pointer")
	}
	if isValidSQLiteDatabase(missingPath) {
		t.Fatalf("expected missing file not to be detected as valid SQLite DB")
	}

	// 2. 134-byte Git LFS pointer (as produced by GitHub "Download ZIP")
	lfsPointer := "version https://git-lfs.github.com/spec/v1\n" +
		"oid sha256:4e5aead72c9b58fc511883e271ee19f304f127037abeb7f6eb03f082493bbc36\n" +
		"size 119283712\n"
	lfsPath := filepath.Join(tmpDir, "lfs_pointer.db")
	if err := os.WriteFile(lfsPath, []byte(lfsPointer), 0644); err != nil {
		t.Fatalf("write LFS pointer fixture: %v", err)
	}
	if !isGitLFSPointer(lfsPath) {
		t.Errorf("expected 134-byte LFS pointer to be detected by isGitLFSPointer")
	}
	if isValidSQLiteDatabase(lfsPath) {
		t.Errorf("expected 134-byte LFS pointer to be rejected by isValidSQLiteDatabase")
	}

	// 3. Real SQLite database
	realDBPath := filepath.Join(tmpDir, "valid.db")
	db, err := sql.Open("sqlite", realDBPath)
	if err != nil {
		t.Fatalf("open sqlite db: %v", err)
	}
	if _, err := db.Exec(`CREATE TABLE websites (item TEXT, website TEXT, domain TEXT, PRIMARY KEY (item, website)); INSERT INTO websites VALUES ('Q1', 'https://example.com', 'example.com');`); err != nil {
		_ = db.Close()
		t.Fatalf("populate sqlite db: %v", err)
	}
	_ = db.Close()

	if isGitLFSPointer(realDBPath) {
		t.Errorf("expected real SQLite database not to be detected as LFS pointer")
	}
	if !isValidSQLiteDatabase(realDBPath) {
		t.Errorf("expected real SQLite database to pass isValidSQLiteDatabase")
	}
}
