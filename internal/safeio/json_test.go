package safeio

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestValidateJSONDepthCountsOnlyStructuralTokens(t *testing.T) {
	if err := ValidateJSONDepth([]byte(`{"quoted":"[[[[","escaped":"\\\"{}"}`), 2); err != nil {
		t.Fatalf("quotes and escaped delimiters are not nesting: %v", err)
	}
	if err := ValidateJSONDepth([]byte(`[[[0]]]`), 2); err == nil {
		t.Fatal("expected excessive nesting to fail")
	}
}

func TestReadLimitedRejectsOversizeInput(t *testing.T) {
	path := filepath.Join(t.TempDir(), "large.json")
	if err := os.WriteFile(path, []byte(strings.Repeat("x", 9)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadLimited(path, 8); err == nil {
		t.Fatal("expected oversized input to fail")
	}
}

func TestValidateJSONRejectsDuplicateKeysAndTrailingValues(t *testing.T) {
	for _, value := range []string{`{"after":{},"after":{"secret":"second"}}`, `{"ok":true} {"ignored":true}`} {
		if err := ValidateJSON([]byte(value)); err == nil {
			t.Fatalf("expected ambiguous JSON to fail: %s", value)
		}
	}
	if err := ValidateJSON([]byte(`{"quoted":"not a duplicate: \"key\""}`)); err != nil {
		t.Fatalf("valid escaped JSON rejected: %v", err)
	}
}

func TestWriteAtomicRejectsSymlinkTargetAndWritesRegularFile(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "report.json")
	if err := WriteAtomic(target, []byte("safe")); err != nil {
		t.Fatal(err)
	}
	if data, err := os.ReadFile(target); err != nil || string(data) != "safe" {
		t.Fatalf("unexpected atomic report contents %q, %v", data, err)
	}
	link := filepath.Join(dir, "report-link.json")
	outside := filepath.Join(t.TempDir(), "outside.json")
	if err := os.WriteFile(outside, []byte("unchanged"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, link); err != nil {
		t.Skipf("symlinks are unavailable: %v", err)
	}
	if err := WriteAtomic(link, []byte("unsafe")); err == nil {
		t.Fatal("expected symlink output to be rejected")
	}
	if data, err := os.ReadFile(outside); err != nil || string(data) != "unchanged" {
		t.Fatalf("symlink target changed: %q, %v", data, err)
	}
}

func TestWriteAtomicReplacesRegularFileAndRejectsSymlinkParent(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "report.json")
	if err := WriteAtomic(target, []byte("first")); err != nil {
		t.Fatal(err)
	}
	if err := WriteAtomic(target, []byte("second")); err != nil {
		t.Fatalf("atomic replacement of an ordinary report failed: %v", err)
	}
	if data, err := os.ReadFile(target); err != nil || string(data) != "second" {
		t.Fatalf("report replacement did not complete: %q, %v", data, err)
	}

	outside := t.TempDir()
	link := filepath.Join(dir, "linked-directory")
	if err := os.Symlink(outside, link); err != nil {
		t.Skipf("directory symlinks are unavailable: %v", err)
	}
	if err := WriteAtomic(filepath.Join(link, "report.json"), []byte("unsafe")); err == nil {
		t.Fatal("expected symlink parent directory to be rejected")
	}
	if _, err := os.Stat(filepath.Join(outside, "report.json")); !os.IsNotExist(err) {
		t.Fatalf("symlink parent unexpectedly redirected output: %v", err)
	}
}

func TestReadFileLimitAndReadLimitedBoundaries(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "input.json")
	if err := os.WriteFile(path, []byte(`{"ok":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	data, err := ReadFileLimit(path, int64(len(`{"ok":true}`)))
	if err != nil || string(data) != `{"ok":true}` {
		t.Fatalf("exact-size input should be accepted, got %q, %v", data, err)
	}
	if _, err := ReadFileLimit(path, int64(len(data)-1)); err == nil {
		t.Fatal("expected input beyond the limit to be rejected")
	}
	if _, err := ReadFileLimit(path, 0); err == nil {
		t.Fatal("expected a non-positive limit to be rejected")
	}
	if _, err := ReadFileLimit(filepath.Join(dir, "missing.json"), 8); err == nil {
		t.Fatal("expected missing input to return an error")
	}
	if _, err := ReadLimited(path, int64(len(data))); err != nil {
		t.Fatalf("valid exact-size JSON should be accepted, got %v", err)
	}
	if err := os.WriteFile(path, []byte(`{"ok":,}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadLimited(path, 64); err == nil {
		t.Fatal("expected malformed JSON to be rejected")
	}
}

func TestValidateJSONDepthAndMalformedTokenBoundaries(t *testing.T) {
	if err := ValidateJSONDepth([]byte(`{}`), 0); err == nil {
		t.Fatal("expected non-positive nesting limit to be rejected")
	}
	for _, input := range []string{`[`, `]`, `"unterminated`} {
		if err := ValidateJSONDepth([]byte(input), 8); err == nil {
			t.Fatalf("expected malformed JSON structure %q to be rejected", input)
		}
	}
	for _, input := range []string{`true`, `[1,2]`, `{"a":1,"b":[false,null]}`} {
		if err := ValidateJSON([]byte(input)); err != nil {
			t.Fatalf("valid JSON %q was rejected: %v", input, err)
		}
	}
	if err := ValidateJSON([]byte(`{"a":,}`)); err == nil {
		t.Fatal("expected malformed but balanced JSON to be rejected")
	}
	decoder := json.NewDecoder(strings.NewReader(`"not-an-object-key"`))
	if err := validateJSONToken(decoder, json.Delim('{'), 0); err == nil {
		t.Fatal("expected a non-string object key token to be rejected")
	}
}

func TestWriteAtomicRejectsInvalidDestinationsAndUsesPrivateFiles(t *testing.T) {
	if err := WriteAtomic("", []byte("report")); err == nil {
		t.Fatal("expected empty output path to be rejected")
	}
	dir := t.TempDir()
	parentFile := filepath.Join(dir, "not-a-directory")
	if err := os.WriteFile(parentFile, []byte("file"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := WriteAtomic(filepath.Join(parentFile, "report.json"), []byte("report")); err == nil {
		t.Fatal("expected a non-directory output parent to be rejected")
	}
	if err := WriteAtomic(filepath.Join(dir, "missing", "report.json"), []byte("report")); err == nil {
		t.Fatal("expected a missing output parent to be rejected")
	}
	if err := WriteAtomic(dir, []byte("report")); err == nil {
		t.Fatal("expected a directory target to be rejected")
	}
	target := filepath.Join(dir, "private.json")
	if err := WriteAtomic(target, []byte("private report")); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(target)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("report permissions = %o, want 600", info.Mode().Perm())
		}
	}
	leftovers, err := filepath.Glob(filepath.Join(dir, ".cloudattack-report-*"))
	if err != nil || len(leftovers) != 0 {
		t.Fatalf("atomic writer left temporary files behind: %v, %v", leftovers, err)
	}
}
