package epvp

import (
	"errors"
	"strings"
	"testing"
)

var testManifest = []byte(`{
  "tool": "demo-app",
  "schema": {
    "required": ["mode", "max_workers"],
    "additionalProperties": false,
    "properties": {
      "mode": { "type": "string", "enum": ["strict", "audit"] },
      "max_workers": { "type": "integer", "minimum": 1, "maximum": 16 },
      "ratio": { "type": "number", "minimum": 0, "maximum": 1 },
      "tag": { "type": "string", "minLength": 2, "maxLength": 16, "pattern": "^[a-z0-9-]+$" },
      "fail_closed_on_error": { "type": "boolean" },
      "tiers": {
        "type": "object",
        "additionalProperties": { "type": "string", "enum": ["low", "high"] }
      }
    }
  }
}`)

type demoPolicy struct {
	Mode       string            `json:"mode"`
	MaxWorkers int               `json:"max_workers"`
	Ratio      float64           `json:"ratio,omitempty"`
	Tag        string            `json:"tag,omitempty"`
	FailClosed bool              `json:"fail_closed_on_error,omitempty"`
	Tiers      map[string]string `json:"tiers,omitempty"`
}

func TestValidatorLifecycle(t *testing.T) {
	t.Parallel()
	v, err := NewValidator("demo-app", testManifest)
	if err != nil {
		t.Fatal(err)
	}
	if v.Tool() != "demo-app" || v.EnvVar() != "BONJOSKI_POLICY_DEMO_APP" {
		t.Fatalf("unexpected tool=%q env=%q", v.Tool(), v.EnvVar())
	}
	// Defensive copy check.
	m := v.ManifestBytes()
	m[0] = 'X'
	if v.ManifestBytes()[0] == 'X' {
		t.Fatal("ManifestBytes returned shared backing slice")
	}

	var pol demoPolicy
	set, err := v.LoadEnvValueInto("", false, &pol)
	if set || err != nil {
		t.Fatalf("unset env should succeed silently: set=%v err=%v", set, err)
	}

	raw := `{"mode":"strict","max_workers":8,"ratio":0.5,"tag":"prod-1","fail_closed_on_error":false,"tiers":{"git":"low"}}`
	set, err = v.LoadEnvValueInto(raw, true, &pol)
	if !set || err != nil {
		t.Fatalf("valid env failed: set=%v err=%v", set, err)
	}
	if pol.Mode != "strict" || pol.MaxWorkers != 8 || pol.Tiers["git"] != "low" {
		t.Fatalf("unexpected decoded policy: %+v", pol)
	}

	_, warnings := v.ValidatePolicyBlock([]byte(raw))
	if len(warnings) != 1 {
		t.Fatalf("expected fail_closed warning, got %v", warnings)
	}
}

func TestValidateReaderAndEnvelope(t *testing.T) {
	t.Parallel()
	v, err := NewValidator("demo-app", testManifest)
	if err != nil {
		t.Fatal(err)
	}
	req := `{"protocol_version":"1.0","tool":"demo-app","policy":{"mode":"audit","max_workers":4}}`
	resp := v.ValidateReader(strings.NewReader(req))
	if !resp.Valid || len(resp.Errors) != 0 {
		t.Fatalf("expected valid response, got %+v", resp)
	}

	resp = v.ValidateReader(nil)
	if resp.Valid {
		t.Fatal("expected nil reader rejection")
	}
	resp = v.ValidateReader(strings.NewReader("   "))
	if resp.Valid {
		t.Fatal("expected empty reader rejection")
	}
}

func TestNewValidatorRejectsBadManifests(t *testing.T) {
	t.Parallel()
	cases := []struct {
		tool     string
		manifest string
	}{
		{"BadTool", string(testManifest)},
		{"demo-app", ""},
		{"demo-app", `{"tool":"other","schema":{}}`},
		{"demo-app", `{"tool":"demo-app","schema":{"properties":{"x":{"type":"string","pattern":"[invalid"}}}}`},
		{"demo-app", `{"tool":"demo-app","tool":"demo-app"}`},
	}
	for _, tc := range cases {
		if _, err := NewValidator(tc.tool, []byte(tc.manifest)); err == nil {
			t.Errorf("expected error for tool=%q manifest=%q", tc.tool, tc.manifest)
		}
	}
}

func TestPolicyErrorUnwrap(t *testing.T) {
	t.Parallel()
	v, err := NewValidator("demo-app", testManifest)
	if err != nil {
		t.Fatal(err)
	}
	_, err = v.LoadEnvValueInto(`{}`, true, nil)
	if !errors.Is(err, ErrPolicyInvalid) {
		t.Fatalf("expected ErrPolicyInvalid, got %v", err)
	}
}
