package mcpstdio_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/bonjoski/kit/mcpstdio"
)

func TestTransportRequestNotificationAndStructuredErrors(t *testing.T) {
	t.Parallel()

	input := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"ping","params":{"ok":true}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":"req-2","method":"not_found"}`,
		`{"jsonrpc":"2.0","id":3,"method":"secret_fail"}`,
		``,
	}, "\n")

	var stdout bytes.Buffer
	tr, err := mcpstdio.NewTransport(mcpstdio.Config{
		Stdin:  strings.NewReader(input),
		Stdout: &stdout,
	})
	if err != nil {
		t.Fatalf("NewTransport: %v", err)
	}

	notifSeen := false
	err = tr.Serve(t.Context(), func(_ context.Context, req *mcpstdio.Request) (any, error) {
		switch req.Method {
		case "ping":
			return map[string]string{"pong": "yes"}, nil
		case "notifications/initialized":
			notifSeen = true
			return nil, nil
		case "not_found":
			return nil, &mcpstdio.RPCError{Code: mcpstdio.CodeMethodNotFound, Message: "unknown method"}
		case "secret_fail":
			return nil, errors.New("database password=super-secret-value")
		default:
			return nil, nil
		}
	})
	if err != nil {
		t.Fatalf("Serve: %v", err)
	}
	if !notifSeen {
		t.Fatal("expected notification handler to run")
	}

	lines := strings.Split(strings.TrimSpace(stdout.String()), "\n")
	// 3 requests + 1 notification -> strictly 3 response lines!
	if len(lines) != 3 {
		t.Fatalf("expected 3 response lines, got %d: %q", len(lines), stdout.String())
	}

	var r1, r2, r3 mcpstdio.Response
	if err := json.Unmarshal([]byte(lines[0]), &r1); err != nil || r1.Error != nil {
		t.Fatalf("unexpected r1: %+v err=%v", r1, err)
	}
	if err := json.Unmarshal([]byte(lines[1]), &r2); err != nil || r2.Error == nil || r2.Error.Code != mcpstdio.CodeMethodNotFound {
		t.Fatalf("unexpected r2: %+v err=%v", r2, err)
	}
	if err := json.Unmarshal([]byte(lines[2]), &r3); err != nil || r3.Error == nil || r3.Error.Code != mcpstdio.CodeInternalError {
		t.Fatalf("unexpected r3: %+v err=%v", r3, err)
	}
	if strings.Contains(lines[2], "super-secret-value") {
		t.Fatalf("internal error leaked secret onto stdout: %s", lines[2])
	}
}
