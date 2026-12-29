# Use Case 01: Hardened Go Service Baseline

This guide shows how to wire all eight foundational `github.com/bonjoski/kit` packages into a minimal, testable, fail-closed Go CLI or local service with zero external dependencies.

## Complete Example

```go
package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/bonjoski/kit/epvp"
	"github.com/bonjoski/kit/fsconfine"
	"github.com/bonjoski/kit/logging"
	"github.com/bonjoski/kit/proc"
	"github.com/bonjoski/kit/redact"
	"github.com/bonjoski/kit/ux"
	"github.com/bonjoski/kit/buildinfo"
)

var policyManifest = []byte(`{
  "tool": "example",
  "schema": {
    "required": ["mode"],
    "additionalProperties": false,
    "properties": {
      "mode": { "type": "string", "enum": ["strict", "audit"] }
    }
  }
}`)

type Policy struct {
	Mode string `json:"mode"`
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	code := runCLI(ctx, os.Args[1:], ux.IOStreams{
		Stdin:  os.Stdin,
		Stdout: os.Stdout,
		Stderr: os.Stderr,
	})
	os.Exit(code)
}

func runCLI(ctx context.Context, args []string, streams ux.IOStreams) int {
	logger := logging.NewLogger(logging.Config{
		Format: "json",
		Level:  slog.LevelInfo,
		Writer: streams.Stderr,
	})
	info := buildinfo.Resolve("example", buildinfo.Version, buildinfo.Commit, buildinfo.Date)

	if len(args) > 0 && args[0] == "version" {
		_ = json.NewEncoder(streams.Stdout).Encode(info)
		return 0
	}

	validator, err := epvp.NewValidator("example", policyManifest)
	if err != nil {
		logger.Error("manifest initialization failed", "err", err)
		return 1
	}
	pol := Policy{Mode: "strict"}
	if _, err := validator.LoadEnvInto(&pol); err != nil {
		ferr := &ux.FixForwardError{
			Tool:           "example",
			Code:           "EXAMPLE_INVALID_POLICY",
			EnvVar:         validator.EnvVar(),
			Summary:        "startup policy failed validation",
			RemediationCmd: "unset " + validator.EnvVar(),
			WhyOneLiner:    "Fail-closed policy validation blocks malformed or unknown fields.",
			ExitCode:       2,
		}
		_ = ferr.Render(streams.Stderr, false, false)
		return ux.ExitCodeFromError(ferr)
	}

	// Never leak credentials through logs or fmt output.
	apiKey := redact.NewSecret(os.Getenv("EXAMPLE_API_KEY"))
	logger.Info("service configured", "mode", pol.Mode, "api_key", apiKey)

	// Write state atomically inside a confined 0700 directory.
	cfgDir, err := os.UserConfigDir()
	if err != nil {
		logger.Error("config dir lookup failed", "err", err)
		return 1
	}
	stateDir := filepath.Join(cfgDir, "example")
	if _, err := fsconfine.EnsureConfinedDir0700(stateDir, nil); err != nil {
		logger.Error("confined state dir failed", "err", err)
		return 1
	}
	if err := fsconfine.WriteAtomic(stateDir, "example-state.json", []byte(`{"ok":true}`), 0o600); err != nil {
		logger.Error("atomic state write failed", "err", err)
		return 1
	}

	// Run external tooling with context timeout, allowlisted env, and output caps.
	res, err := proc.Run(ctx, "git", []string{"--version"}, proc.Options{
		Timeout:        5 * time.Second,
		Setpgid:        true,
		MaxStdoutBytes: 64 << 10,
	})
	if err != nil && !errors.Is(err, context.Canceled) {
		logger.Error("subprocess failed", "err", err)
		return 1
	}
	_, _ = io.WriteString(streams.Stdout, string(res.Stdout))
	return 0
}
```

## Adversarial Testing with `testkit`

Combine `testkit` helpers in your package's `adversarial_test.go`:
- `testkit.AssertSymlinkEscapeBlocked(t, fn)` to confirm file helpers refuse symlinks.
- `testkit.AssertOversizedBodyRejected(t, handler, "POST", "/ingest", 64<<10)` to confirm bounded HTTP reads.
- `testkit.AssertSlowlorisTimedOut(t, srv, 2*time.Second)` to confirm server timeouts.
- `testkit.AssertStdoutPure(t, runFn, validateJSON)` to confirm stdio MCP purity.
- `testkit.RunConcurrent(t, 8, fn)` under `go test -race -count=1 ./...` to stress concurrency.
