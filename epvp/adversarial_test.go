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
	for _, typ := range []string{"tuple", "str", "unknown", ""} {
		manifest := fmt.Sprintf(`{"tool":"demo","schema":{"properties":{"roles":{"type":%q}}}}`, typ)
		if _, err := NewValidator("demo", []byte(manifest)); err == nil {
			t.Errorf("expected NewValidator to reject unsupported type %q", typ)
		}
	}
}

func TestAdversarialArraySchemaValidation(t *testing.T) {
	t.Parallel()
	manifest := []byte(`{
	  "tool": "arr-demo",
	  "schema": {
	    "additionalProperties": false,
	    "properties": {
	      "paths": {
	        "type": "array",
	        "items": { "type": "string", "pattern": "^[a-z0-9_./-]+$" }
	      },
	      "modes": {
	        "type": "array",
	        "items": { "type": "string", "enum": ["strict", "audit"] }
	      },
	      "ports": {
	        "type": "array",
	        "items": { "type": "integer", "minimum": 1, "maximum": 65535 }
	      }
	    }
	  }
	}`)
	v, err := NewValidator("arr-demo", manifest)
	if err != nil {
		t.Fatalf("NewValidator: %v", err)
	}
	var dst struct {
		Paths []string `json:"paths"`
		Modes []string `json:"modes"`
		Ports []int    `json:"ports"`
	}
	if set, lErr := v.LoadEnvValueInto(`{"paths":["a/b","c.txt"],"modes":["strict"],"ports":[443,8443]}`, true, &dst); !set || lErr != nil {
		t.Fatalf("expected valid array policy, got set=%v err=%v", set, lErr)
	}
	if len(dst.Paths) != 2 || len(dst.Modes) != 1 || len(dst.Ports) != 2 {
		t.Fatalf("unexpected decoded arrays: %+v", dst)
	}

	secret := "SECRET_ARR_SENTINEL_77"
	tooMany := make([]string, MaxArrayItems+1)
	for i := range tooMany {
		tooMany[i] = `"a"`
	}
	cases := []struct {
		name string
		raw  string
	}{
		{"not-array", `{"paths":"a/b"}`},
		{"too-many", `{"paths":[` + strings.Join(tooMany, ",") + `]}`},
		{"bad-item-type", `{"paths":[123]}`},
		{"bad-pattern-no-echo", `{"paths":["` + secret + `!"]}`},
		{"bad-enum-no-echo", `{"modes":["` + secret + `"]}`},
		{"control-char-item", "{\"paths\":[\"ok\\n\"]}"},
		{"bidi-item", "{\"paths\":[\"ok\\u202e\"]}"},
		{"float-in-int-array", `{"ports":[443.0]}`},
		{"out-of-range-int-array", `{"ports":[70000]}`},
	}
	for _, tc := range cases {
		_, tcErr := v.LoadEnvValueInto(tc.raw, true, nil)
		if tcErr == nil {
			t.Errorf("%s: expected rejection", tc.name)
			continue
		}
		if strings.Contains(tcErr.Error(), secret) {
			t.Errorf("%s: leaked secret in error: %v", tc.name, tcErr)
		}
	}

	// Exact MaxArrayItems=256 boundary accepted; null array rejected.
	exact256 := make([]string, MaxArrayItems)
	for i := range exact256 {
		exact256[i] = `"ok"`
	}
	if set, lErr := v.LoadEnvValueInto(`{"paths":[`+strings.Join(exact256, ",")+`]}`, true, nil); !set || lErr != nil {
		t.Fatalf("expected exact MaxArrayItems=%d to pass, got set=%v err=%v", MaxArrayItems, set, lErr)
	}
	if _, lErr := v.LoadEnvValueInto(`{"paths":null}`, true, nil); lErr == nil {
		t.Error("expected null array to be rejected")
	}

	// Missing, null, or empty items schema rejected fail-closed.
	for _, badSchema := range []string{
		`{"tool":"x","schema":{"properties":{"roles":{"type":"array"}}}}`,
		`{"tool":"x","schema":{"properties":{"roles":{"type":"array","items":null}}}}`,
		`{"tool":"x","schema":{"properties":{"roles":{"type":"array","items":{}}}}}`,
	} {
		if _, vErr := NewValidator("x", []byte(badSchema)); vErr == nil {
			t.Errorf("expected array schema rejection for %s", badSchema)
		}
	}

	// Object-inside-array duplicate and Unicode case-fold keys rejected.
	objArrManifest := []byte(`{"tool":"oa","schema":{"properties":{"rules":{"type":"array","items":{"type":"object"}}}}}`)
	oav, err := NewValidator("oa", objArrManifest)
	if err != nil {
		t.Fatalf("NewValidator objArr: %v", err)
	}
	for _, raw := range []string{
		`{"rules":[{"k":1,"k":2}]}`,
		`{"rules":[{"key":1,"\u212aey":2}]}`,
	} {
		if _, lErr := oav.LoadEnvValueInto(raw, true, nil); lErr == nil {
			t.Errorf("expected object-in-array dup/fold rejection for %s", raw)
		}
	}

	// 2D nested array validation + MaxValidationErrors amplification cap.
	matManifest := []byte(`{"tool":"mat","schema":{"properties":{"m":{"type":"array","items":{"type":"array","items":{"type":"string"}}}}}}`)
	mv, err := NewValidator("mat", matManifest)
	if err != nil {
		t.Fatalf("NewValidator mat: %v", err)
	}
	if set, err := mv.LoadEnvValueInto(`{"m":[["a","b"],["c"]]}`, true, nil); !set || err != nil {
		t.Fatalf("expected valid 2D array, got set=%v err=%v", set, err)
	}
	row := "[" + strings.TrimSuffix(strings.Repeat("1,", MaxArrayItems), ",") + "]"
	rows := make([]string, 100)
	for i := range rows {
		rows[i] = row
	}
	errs, _ := mv.ValidatePolicyBlock([]byte(`{"m":[` + strings.Join(rows, ",") + `]}`))
	if len(errs) == 0 || len(errs) > MaxValidationErrors {
		t.Fatalf("expected bounded error count in (0, %d], got %d", MaxValidationErrors, len(errs))
	}

	// compilePropSchema depth check directly (bypassing JSON envelope nesting cap).
	deep := propSchema{Type: "string"}
	for range MaxNestingDepth + 2 {
		inner := deep
		deep = propSchema{Type: "array", Items: &inner}
	}
	if _, err := compilePropSchema(deep, 0); err == nil {
		t.Error("expected compilePropSchema to reject deeply nested array schema")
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

func TestAdversarialRejectsZeroWidthAndBOM(t *testing.T) {
	t.Parallel()
	manifest := []byte(`{
		"tool": "zw",
		"schema": {
			"additionalProperties": false,
			"properties": {
				"name": {"type": "string"},
				"labels": {"type": "object", "additionalProperties": {"type": "string"}}
			}
		}
	}`)
	v, err := NewValidator("zw", manifest)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name string
		raw  string
	}{
		{"zwsp-in-string", "{\"name\":\"ok\\u200bval\"}"},
		{"bom-in-string", "{\"name\":\"\\ufeffok\"}"},
		{"wj-in-string", "{\"name\":\"ok\\u2060val\"}"},
		{"shy-in-string", "{\"name\":\"ok\\u00adval\"}"},
		{"zwnj-in-string", "{\"name\":\"ok\\u200cval\"}"},
		{"zwj-in-string", "{\"name\":\"ok\\u200dval\"}"},
		{"zwsp-in-map-key", "{\"labels\":{\"a\\u200bb\":\"v\"}}"},
		{"bom-in-map-key", "{\"labels\":{\"\\ufeffa\":\"v\"}}"},
		{"wj-in-map-key", "{\"labels\":{\"a\\u2060b\":\"v\"}}"},
	}
	for _, tc := range cases {
		if _, err := v.LoadEnvValueInto(tc.raw, true, nil); err == nil {
			t.Errorf("%s: expected rejection for invisible control char", tc.name)
		}
	}
}

func TestAdversarialUnknownFieldAlwaysRedacted(t *testing.T) {
	t.Parallel()
	v, err := NewValidator("demo-app", testManifest)
	if err != nil {
		t.Fatal(err)
	}
	errs, _ := v.ValidatePolicyBlock([]byte(`{"extra": true, "mode": "strict", "max_workers": 2}`))
	if len(errs) != 1 {
		t.Fatalf("expected 1 validation error, got %d: %+v", len(errs), errs)
	}
	if errs[0].Code != "UNKNOWN_FIELD" {
		t.Fatalf("expected UNKNOWN_FIELD code, got %q", errs[0].Code)
	}
	if errs[0].Field != "<unknown>" {
		t.Fatalf("expected unconditionally redacted field '<unknown>', got %q", errs[0].Field)
	}
	if strings.Contains(errs[0].Message, "extra") {
		t.Fatalf("expected unknown key omitted from message, got %q", errs[0].Message)
	}
}

func TestAdversarialMapEntryKeyAlwaysRedacted(t *testing.T) {
	t.Parallel()
	v, err := NewValidator("demo-app", testManifest)
	if err != nil {
		t.Fatal(err)
	}
	const secretKey = "glpat-1234567890"
	_, err = v.LoadEnvValueInto(`{"mode":"strict","max_workers":2,"tiers":{"`+secretKey+`":"invalid"}}`, true, nil)
	if err == nil {
		t.Fatal("expected invalid enum error")
	}
	if strings.Contains(err.Error(), secretKey) {
		t.Fatalf("expected map-entry key redacted, got %q", err.Error())
	}
	if !strings.Contains(err.Error(), "tiers.<entry>") {
		t.Fatalf("expected redacted placeholder 'tiers.<entry>', got %q", err.Error())
	}
}
