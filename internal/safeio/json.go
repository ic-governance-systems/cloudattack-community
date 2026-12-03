package safeio

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// MaxJSONBytes bounds memory and parser work for all scanner-controlled JSON
// inputs. It is a resource-safety limit, not a scan quota.
const MaxJSONBytes int64 = 128 << 20

// MaxJSONDepth bounds recursive decoding work. Terraform plans commonly have
// less than a dozen nested levels; 128 leaves ample room for generated plans.
const MaxJSONDepth = 128

func ReadLimited(path string, limit int64) ([]byte, error) {
	data, err := ReadFileLimit(path, limit)
	if err != nil {
		return nil, err
	}
	if err := ValidateJSON(data); err != nil {
		return nil, err
	}
	return data, nil
}

func ReadFileLimit(path string, limit int64) ([]byte, error) {
	if limit <= 0 {
		return nil, errors.New("input limit must be positive")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("input exceeds the %d-byte safety limit", limit)
	}
	return data, nil
}

func ValidateJSON(data []byte) error {
	if int64(len(data)) > MaxJSONBytes {
		return fmt.Errorf("input exceeds the %d-byte safety limit", MaxJSONBytes)
	}
	if err := ValidateJSONDepth(data, MaxJSONDepth); err != nil {
		return err
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	root, err := decoder.Token()
	if err != nil {
		return fmt.Errorf("invalid JSON: %w", err)
	}
	if err := validateJSONToken(decoder, root, 0); err != nil {
		return err
	}
	if _, err := decoder.Token(); err != io.EOF {
		return errors.New("JSON contains trailing data")
	}
	return nil
}

func validateJSONToken(decoder *json.Decoder, token json.Token, depth int) error {
	delim, ok := token.(json.Delim)
	if !ok {
		return nil
	}
	if depth >= MaxJSONDepth {
		return fmt.Errorf("JSON nesting exceeds the %d-level safety limit", MaxJSONDepth)
	}
	switch delim {
	case '{':
		keys := map[string]bool{}
		for decoder.More() {
			keyToken, err := decoder.Token()
			if err != nil {
				return errors.New("invalid JSON object")
			}
			key, ok := keyToken.(string)
			if !ok {
				return errors.New("JSON object key is not a string")
			}
			if keys[key] {
				return fmt.Errorf("JSON object contains duplicate key %q", key)
			}
			keys[key] = true
			valueToken, err := decoder.Token()
			if err != nil {
				return errors.New("invalid JSON object value")
			}
			if err := validateJSONToken(decoder, valueToken, depth+1); err != nil {
				return err
			}
		}
		end, err := decoder.Token()
		if err != nil || end != json.Delim('}') {
			return errors.New("invalid JSON object closure")
		}
	case '[':
		for decoder.More() {
			next, err := decoder.Token()
			if err != nil {
				return errors.New("invalid JSON array value")
			}
			if err := validateJSONToken(decoder, next, depth+1); err != nil {
				return err
			}
		}
		end, err := decoder.Token()
		if err != nil || end != json.Delim(']') {
			return errors.New("invalid JSON array closure")
		}
	default:
		return errors.New("invalid JSON structure")
	}
	return nil
}

// ValidateJSONDepth counts structural nesting outside JSON strings before
// encoding/json allocates decoded objects.
func ValidateJSONDepth(data []byte, maximum int) error {
	if maximum < 1 {
		return errors.New("JSON nesting limit must be positive")
	}
	depth, inString, escaped := 0, false, false
	for _, c := range data {
		if inString {
			if escaped {
				escaped = false
				continue
			}
			switch c {
			case '\\':
				escaped = true
			case '"':
				inString = false
			}
			continue
		}
		switch c {
		case '"':
			inString = true
		case '{', '[':
			depth++
			if depth > maximum {
				return fmt.Errorf("JSON nesting exceeds the %d-level safety limit", maximum)
			}
		case '}', ']':
			depth--
			if depth < 0 {
				return errors.New("invalid JSON structure")
			}
		}
	}
	if inString || depth != 0 {
		return errors.New("invalid JSON structure")
	}
	return nil
}

// WriteAtomic writes a report without following a pre-existing output symlink.
// The temporary file is created beside the destination so rename stays on the
// same filesystem and the destination is never partially written.
func WriteAtomic(path string, data []byte) error {
	if path == "" {
		return errors.New("output path is empty")
	}
	abs, err := filepath.Abs(filepath.Clean(path))
	if err != nil {
		return fmt.Errorf("resolve output path: %w", err)
	}
	dir := filepath.Dir(abs)
	if err := rejectSymlinkParents(dir); err != nil {
		return err
	}
	if info, err := os.Lstat(abs); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return errors.New("refusing to write report through a symbolic link")
		}
		if !info.Mode().IsRegular() {
			return errors.New("report output must be a regular file")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("inspect output path: %w", err)
	}
	tmp, err := os.CreateTemp(dir, ".cloudattack-report-*")
	if err != nil {
		return fmt.Errorf("create report temporary file: %w", err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return fmt.Errorf("protect report temporary file: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return fmt.Errorf("write report: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return fmt.Errorf("sync report: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close report: %w", err)
	}
	if err := os.Rename(tmpName, abs); err != nil {
		return fmt.Errorf("publish report file atomically: %w", err)
	}
	return nil
}

func rejectSymlinkParents(dir string) error {
	volume := filepath.VolumeName(dir)
	current := volume + string(os.PathSeparator)
	rest := dir[len(current):]
	for _, part := range splitPathComponents(rest) {
		if part == "" || part == "." {
			continue
		}
		current = filepath.Join(current, part)
		info, err := os.Lstat(current)
		if err != nil {
			return fmt.Errorf("inspect output directory %q: %w", current, err)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing output path with symbolic-link directory %q", current)
		}
		if !info.IsDir() {
			return fmt.Errorf("output parent %q is not a directory", current)
		}
	}
	return nil
}

func splitPathComponents(path string) []string {
	parts := []string{}
	for path != "" {
		part := filepath.Base(path)
		if part == path {
			parts = append([]string{part}, parts...)
			break
		}
		parts = append([]string{part}, parts...)
		path = filepath.Dir(path)
	}
	return parts
}
