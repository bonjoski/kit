// Package buildinfo provides single-source version metadata and VERSION-file checks.
package buildinfo

import (
	"fmt"
	"io"
	"os"
	"runtime"
	"runtime/debug"
	"strings"
)

const maxVersionFileBytes = 256

// Version is the semantic version of github.com/bonjoski/kit.
var Version = "0.1.0"

// Commit is the optional build-time VCS commit SHA injected via -ldflags.
var Commit = "none"

// Date is the optional build-time UTC timestamp injected via -ldflags.
var Date = "unknown"

// Info captures build metadata for a Go binary or library.
type Info struct {
	Name      string `json:"name,omitempty"`
	Version   string `json:"version"`
	Commit    string `json:"commit"`
	Date      string `json:"date"`
	GoVersion string `json:"go_version"`
}

// Resolve returns structured version metadata, falling back to runtime/debug
// VCS settings when commit or date still hold default placeholders.
func Resolve(name, ver, commit, date string) Info {
	if ver == "" {
		ver = "dev"
	}
	if commit == "" {
		commit = "none"
	}
	if date == "" {
		date = "unknown"
	}
	if commit == "none" || date == "unknown" {
		if bi, ok := debug.ReadBuildInfo(); ok {
			for _, s := range bi.Settings {
				switch s.Key {
				case "vcs.revision":
					if commit == "none" && s.Value != "" {
						commit = s.Value
					}
				case "vcs.time":
					if date == "unknown" && s.Value != "" {
						date = s.Value
					}
				}
			}
		}
	}
	return Info{
		Name:      name,
		Version:   ver,
		Commit:    commit,
		Date:      date,
		GoVersion: runtime.Version(),
	}
}

// CheckVersionFile verifies that the trimmed contents of versionFilePath equal compiledVersion.
// Reads are capped at 256 bytes to prevent unbounded allocation.
func CheckVersionFile(versionFilePath, compiledVersion string) error {
	f, err := os.Open(versionFilePath) // #nosec G304 -- caller/test supplies explicit VERSION path
	if err != nil {
		return fmt.Errorf("buildinfo: open %s: %w", versionFilePath, err)
	}
	defer func() { _ = f.Close() }()
	raw, err := io.ReadAll(io.LimitReader(f, maxVersionFileBytes+1))
	if err != nil {
		return fmt.Errorf("buildinfo: read %s: %w", versionFilePath, err)
	}
	if len(raw) > maxVersionFileBytes {
		return fmt.Errorf("buildinfo: %s exceeds %d byte cap", versionFilePath, maxVersionFileBytes)
	}
	got := strings.TrimSpace(string(raw))
	want := strings.TrimSpace(compiledVersion)
	if got == "" {
		return fmt.Errorf("buildinfo: %s is empty", versionFilePath)
	}
	if got != want {
		return fmt.Errorf("buildinfo: %s (%q) != compiled version (%q)", versionFilePath, got, want)
	}
	return nil
}
