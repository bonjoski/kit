package epvp

import (
	"fmt"
	"strings"
	"sync"
	"testing"
)

func TestAdversarialPolicyPayloads(t *testing.T) {
	t.Parallel()
	v, err := NewValidator("demo-app", testManifest)
	if err != nil {
		t.Fatal(err)
	}

	secret := "SUPER_SECRET_SENTINEL_998877"
	cases := []struct {
		name string
		raw  string
	}{
		{"oversized", `{"mode":"` + strings.Repeat("a", MaxEnvPolicyBytes+10) + `"}`},
		{"empty-set", "   "},
		{"dup-key-top", `{"mode":"strict","mode":"audit","max_workers":4}`},
		{"dup-key-nested", `{"mode":"strict","max_workers":4,"tiers":{"a":"low","a":"high"}}`},
		{"trailing-json", `{"mode":"strict","max_workers":4}{}`},
		{"unknown-field", `{"mode":"strict","max_workers":4,"extra":"` + secret + `"}`},
		{"bad-enum-no-echo", `{"mode":"` + secret + `","max_workers":4}`},
		{"bad-pattern-no-echo", `{"mode":"strict","max_workers":4,"tag":"` + secret + `"}`},
		{"control-chars", "{\"mode\":\"strict\\n\",\"max_workers\":4}"},
		{"float-as-int", `{"mode":"strict","max_workers":4.0}`},
		{"deep-nesting", strings.Repeat(`{"a":`, MaxNestingDepth+5) + `1` + strings.Repeat(`}`, MaxNestingDepth+5)},
	}
	for _, tc := range cases {
		_, err := v.LoadEnvValueInto(tc.raw, true, nil)
		if err == nil {
			t.Errorf("%s: expected rejection", tc.name)
			continue
		}
		if strings.Contains(err.Error(), secret) {
			t.Errorf("%s: error leaked raw policy secret: %v", tc.name, err)
		}
	}
}

func TestAdversarialEnvelopeCases(t *testing.T) {
	t.Parallel()
	v, err := NewValidator("demo-app", testManifest)
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name string
		raw  string
	}{
		{"oversized-req", strings.Repeat(" ", MaxRequestBytes+1)},
		{"case-variant-key", `{"Protocol_Version":"1.0","tool":"demo-app","policy":{"mode":"strict","max_workers":1}}`},
		{"trailing-data", `{"protocol_version":"1.0","tool":"demo-app","policy":{"mode":"strict","max_workers":1}} trailing`},
		{"wrong-tool", `{"protocol_version":"1.0","tool":"other","policy":{"mode":"strict","max_workers":1}}`},
		{"wrong-proto", `{"protocol_version":"2.0","tool":"demo-app","policy":{"mode":"strict","max_workers":1}}`},
		{"null-policy", `{"protocol_version":"1.0","tool":"demo-app","policy":null}`},
		{"dup-envelope-key", `{"protocol_version":"1.0","tool":"demo-app","tool":"demo-app","policy":{"mode":"strict","max_workers":1}}`},
	}
	for _, tc := range cases {
		resp := v.ValidateBytes([]byte(tc.raw))
		if resp.Valid {
			t.Errorf("%s: expected invalid response", tc.name)
		}
	}
}

func TestAdversarialPolicyCaseFoldKeyCollisionRejected(t *testing.T) {
	t.Parallel()
	manifest := []byte(`{
	  "tool": "fold-demo",
	  "schema": {
	    "required": ["mode"],
	    "additionalProperties": true,
	    "properties": {
	      "mode": { "type": "string", "enum": ["strict"] },
	      "key": { "type": "string" }
	    }
	  }
	}`)
	v, err := NewValidator("fold-demo", manifest)
	if err != nil {
		t.Fatal(err)
	}
	var dst struct {
		Mode string `json:"mode"`
		Key  string `json:"key"`
	}
	cases := []string{
		`{"mode":"strict","MODE":"audit"}`,
		`{"MODE":"audit","mode":"strict"}`,
		`{"mode":"strict","key":"safe","\u212aey":"evil"}`,
		`{"mode":"strict","\u212aey":"evil"}`,
	}
	for _, raw := range cases {
		if _, err := v.LoadEnvValueInto(raw, true, &dst); err == nil {
			t.Errorf("expected case-fold rejection for %s, got dst=%+v", raw, dst)
		}
	}
}

func TestAdversarialUnknownKeyNoSecretOrANSIEcho(t *testing.T) {
	t.Parallel()
	v, err := NewValidator("demo-app", testManifest)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		raw string
		ban []string
	}{
		{`{"\u001b[31mFAKE\u001b[0m":1}`, []string{"\x1b", "FAKE"}},
		{`{"safe\u202eevil":1}`, []string{"\u202e", "evil"}},
		{`{"\u009b31mred":1}`, []string{"\u009b"}},
		{`{"sk-proj-1234567890abcdefghijklmnop":1}`, []string{"sk-proj-1234567890"}},
		{`{"sk-short-secret":1}`, []string{"sk-short-secret"}},
	}
	for _, tc := range cases {
		_, err := v.LoadEnvValueInto(tc.raw, true, nil)
		if err == nil {
			t.Errorf("expected rejection for %s", tc.raw)
			continue
		}
		for _, b := range tc.ban {
			if strings.Contains(err.Error(), b) {
				t.Errorf("error leaked %q for %s: %v", b, tc.raw, err)
			}
		}
	}
}

func TestAdversarialUnsupportedSchemaTypeFailsClosed(t *testing.T) {
	t.Parallel()
	for _, typ := range []string{"array", "str", "unknown", ""} {
		manifest := fmt.Sprintf(`{"tool":"demo","schema":{"properties":{"roles":{"type":%q}}}}`, typ)
		if _, err := NewValidator("demo", []byte(manifest)); err == nil {
			t.Errorf("expected NewValidator to reject unsupported type %q", typ)
		}
	}
}

func TestAdversarialManyUniqueKeysLinearFoldCheck(t *testing.T) {
	t.Parallel()
	var b strings.Builder
	b.WriteByte('{')
	for i := range 2000 {
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, `"k%d":0`, i)
	}
	b.WriteString(`,"s":1,"\u017f":2}`) // Latin small s vs long s (\u017f)
	if err := rejectDuplicateJSONKeys([]byte(b.String())); err == nil {
		t.Fatal("expected Unicode simple-fold duplicate rejection for s vs \\u017f")
	}
}

func TestAdversarialConcurrentRace(t *testing.T) {
	t.Parallel()
	v, err := NewValidator("demo-app", testManifest)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for j := range 50 {
				raw := fmt.Sprintf(`{"mode":"strict","max_workers":%d}`, (id+j)%16+1)
				var pol demoPolicy
				if _, err := v.LoadEnvValueInto(raw, true, &pol); err != nil {
					t.Errorf("worker %d iter %d: %v", id, j, err)
				}
			}
		}(i)
	}
	wg.Wait()
}
