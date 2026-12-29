// Package epvp implements schema-driven, fail-closed EPVP 1.0 policy envelope validation
// and BONJOSKI_POLICY_<TOOL> startup enforcement without panics or global mutable state.
package epvp

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"regexp"
	"sort"
	"strings"
	"unicode"
)

const (
	// ProtocolVersion is the supported EPVP wire protocol version.
	ProtocolVersion = "1.0"
	// MaxEnvPolicyBytes caps policy environment variables at 64 KiB.
	MaxEnvPolicyBytes = 64 << 10
	// MaxRequestBytes caps incoming EPVP stdin envelopes at 64 KiB.
	MaxRequestBytes = MaxEnvPolicyBytes
	// MaxMapEntries caps object map entries to prevent resource exhaustion.
	MaxMapEntries = 256
	// MaxArrayItems caps array lengths to prevent resource exhaustion.
	MaxArrayItems = 256
	// MaxStringLen caps individual string values to prevent resource exhaustion.
	MaxStringLen = 512
	// MaxNestingDepth caps JSON container nesting depth to prevent stack exhaustion.
	MaxNestingDepth = 16
	// MaxValidationErrors caps reported ValidationError entries to prevent response amplification.
	MaxValidationErrors = 64
)

// ErrPolicyInvalid is returned when a policy payload fails fail-closed validation.
var ErrPolicyInvalid = errors.New("epvp: invalid policy")

// PolicyError wraps a redacted fail-closed validation failure including the failing JSON field.
type PolicyError struct {
	EnvVar  string
	Field   string
	Code    string
	Message string
}

func (e *PolicyError) Error() string {
	if e == nil {
		return ""
	}
	if e.EnvVar != "" {
		return fmt.Sprintf("%s (%s): field %s (%s): %s", ErrPolicyInvalid.Error(), e.EnvVar, e.Field, e.Code, e.Message)
	}
	return fmt.Sprintf("%s: field %s (%s): %s", ErrPolicyInvalid.Error(), e.Field, e.Code, e.Message)
}

func (e *PolicyError) Unwrap() error {
	return ErrPolicyInvalid
}

// Request is the EPVP 1.0 validation request envelope.
type Request struct {
	ProtocolVersion string          `json:"protocol_version"`
	Tool            string          `json:"tool"`
	Policy          json.RawMessage `json:"policy"`
}

// ValidationError describes a single fail-closed policy violation without echoing raw values.
type ValidationError struct {
	Field   string `json:"field"`
	Code    string `json:"code"`
	Message string `json:"message"`
}

// Response is the EPVP 1.0 validation response envelope.
type Response struct {
	ProtocolVersion string            `json:"protocol_version"`
	Tool            string            `json:"tool"`
	Valid           bool              `json:"valid"`
	Errors          []ValidationError `json:"errors,omitempty"`
	Warnings        []string          `json:"warnings,omitempty"`
}

type propSchema struct {
	Type                 string      `json:"type"`
	Enum                 []any       `json:"enum"`
	Minimum              *float64    `json:"minimum"`
	Maximum              *float64    `json:"maximum"`
	MinLength            *int        `json:"minLength"`
	MaxLength            *int        `json:"maxLength"`
	Pattern              string      `json:"pattern"`
	Items                *propSchema `json:"items"`
	AdditionalProperties *propSchema `json:"additionalProperties"`
	re                   *regexp.Regexp
}

type manifestSchema struct {
	Tool   string `json:"tool"`
	Schema struct {
		Required             []string              `json:"required"`
		AdditionalProperties *bool                 `json:"additionalProperties"`
		Properties           map[string]propSchema `json:"properties"`
	} `json:"schema"`
}

// Validator validates EPVP 1.0 envelopes and policy JSON blocks against a compiled manifest.
// It is immutable after construction and safe for concurrent use.
type Validator struct {
	tool     string
	envVar   string
	manifest []byte
	spec     manifestSchema
}

var toolNameRe = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,63}$`)

// NewValidator compiles an embedded or caller-supplied PPMS manifest JSON schema for tool.
func NewValidator(tool string, manifestJSON []byte) (*Validator, error) {
	if !toolNameRe.MatchString(tool) {
		return nil, fmt.Errorf("epvp: invalid tool name %q", tool)
	}
	if len(manifestJSON) == 0 {
		return nil, errors.New("epvp: empty manifest JSON")
	}
	if len(manifestJSON) > MaxEnvPolicyBytes {
		return nil, fmt.Errorf("epvp: manifest exceeds %d byte cap", MaxEnvPolicyBytes)
	}
	if err := rejectDuplicateJSONKeys(manifestJSON); err != nil {
		return nil, fmt.Errorf("epvp: malformed manifest JSON: %w", err)
	}
	var spec manifestSchema
	if err := json.Unmarshal(manifestJSON, &spec); err != nil {
		return nil, fmt.Errorf("epvp: parse manifest JSON: %w", err)
	}
	if spec.Tool != "" && spec.Tool != tool {
		return nil, fmt.Errorf("epvp: manifest tool %q does not match %q", spec.Tool, tool)
	}
	for k, p := range spec.Schema.Properties {
		compiled, err := compilePropSchema(p, 0)
		if err != nil {
			return nil, fmt.Errorf("epvp: property %q: %w", k, err)
		}
		spec.Schema.Properties[k] = compiled
	}

	copied := make([]byte, len(manifestJSON))
	copy(copied, manifestJSON)
	envSuffix := strings.ToUpper(strings.ReplaceAll(tool, "-", "_"))
	return &Validator{
		tool:     tool,
		envVar:   "BONJOSKI_POLICY_" + envSuffix,
		manifest: copied,
		spec:     spec,
	}, nil
}

func compilePropSchema(p propSchema, depth int) (propSchema, error) {
	if depth > MaxNestingDepth {
		return p, errors.New("schema nesting depth exceeded")
	}
	switch p.Type {
	case "string", "boolean", "integer", "number", "object":
	case "array":
		if p.Items == nil {
			return p, errors.New("array schema requires items definition")
		}
	default:
		return p, fmt.Errorf("unsupported schema property type %q", p.Type)
	}
	if p.Pattern != "" {
		re, err := regexp.Compile(p.Pattern)
		if err != nil {
			return p, fmt.Errorf("compile pattern: %w", err)
		}
		p.re = re
	}
	if p.Items != nil {
		sub, err := compilePropSchema(*p.Items, depth+1)
		if err != nil {
			return p, err
		}
		p.Items = &sub
	}
	if p.AdditionalProperties != nil {
		sub, err := compilePropSchema(*p.AdditionalProperties, depth+1)
		if err != nil {
			return p, err
		}
		p.AdditionalProperties = &sub
	}
	return p, nil
}

// Tool returns the canonical tool name for this validator.
func (v *Validator) Tool() string { return v.tool }

// EnvVar returns the canonical environment variable name (BONJOSKI_POLICY_<TOOL>).
func (v *Validator) EnvVar() string { return v.envVar }

// ManifestBytes returns a defensive copy of the compiled manifest JSON.
func (v *Validator) ManifestBytes() []byte {
	out := make([]byte, len(v.manifest))
	copy(out, v.manifest)
	return out
}

// LoadEnvInto reads BONJOSKI_POLICY_<TOOL> if set, validates it fail-closed, and unmarshals
// into dst. When unset, it leaves dst untouched and returns (false, nil).
func (v *Validator) LoadEnvInto(dst any) (bool, error) {
	raw, ok := os.LookupEnv(v.envVar)
	return v.LoadEnvValueInto(raw, ok, dst)
}

// LoadEnvValueInto validates a candidate policy environment value and unmarshals into dst.
func (v *Validator) LoadEnvValueInto(raw string, isSet bool, dst any) (bool, error) {
	if !isSet {
		return false, nil
	}
	if len(raw) > MaxEnvPolicyBytes {
		return true, &PolicyError{
			EnvVar:  v.envVar,
			Field:   "$",
			Code:    "PAYLOAD_TOO_LARGE",
			Message: fmt.Sprintf("%s exceeds %d byte cap", v.envVar, MaxEnvPolicyBytes),
		}
	}
	if strings.TrimSpace(raw) == "" {
		return true, &PolicyError{
			EnvVar:  v.envVar,
			Field:   "$",
			Code:    "EMPTY_INPUT",
			Message: fmt.Sprintf("%s is set but empty", v.envVar),
		}
	}

	errs, _ := v.ValidatePolicyBlock([]byte(raw))
	if len(errs) > 0 {
		return true, &PolicyError{
			EnvVar:  v.envVar,
			Field:   errs[0].Field,
			Code:    errs[0].Code,
			Message: errs[0].Message,
		}
	}
	if dst != nil {
		dec := json.NewDecoder(strings.NewReader(raw))
		dec.DisallowUnknownFields()
		if err := dec.Decode(dst); err != nil {
			return true, &PolicyError{
				EnvVar:  v.envVar,
				Field:   "$",
				Code:    "MALFORMED_JSON",
				Message: "failed to decode policy object",
			}
		}
	}
	return true, nil
}

// ValidateReader reads a capped EPVP 1.0 JSON request from r and validates it.
func (v *Validator) ValidateReader(r io.Reader) Response {
	resp := Response{ProtocolVersion: ProtocolVersion, Tool: v.tool}
	if r == nil {
		resp.Errors = []ValidationError{{Field: "$", Code: "EMPTY_INPUT", Message: "validation input stream is nil"}}
		return resp
	}
	raw, err := io.ReadAll(io.LimitReader(r, MaxRequestBytes+1))
	if err != nil {
		resp.Errors = []ValidationError{{Field: "$", Code: "READ_ERROR", Message: "failed to read validation request"}}
		return resp
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		resp.Errors = []ValidationError{{Field: "$", Code: "EMPTY_INPUT", Message: "empty validation payload"}}
		return resp
	}
	if len(raw) > MaxRequestBytes {
		resp.Errors = []ValidationError{{Field: "$", Code: "PAYLOAD_TOO_LARGE", Message: fmt.Sprintf("validation payload exceeds %d byte cap", MaxRequestBytes)}}
		return resp
	}
	return v.ValidateBytes(raw)
}

// ValidateBytes validates a raw JSON EPVP 1.0 request envelope.
func (v *Validator) ValidateBytes(raw []byte) Response {
	resp := Response{ProtocolVersion: ProtocolVersion, Tool: v.tool}
	req, envErr := decodeEnvelope(raw)
	if envErr != nil {
		resp.Errors = []ValidationError{*envErr}
		return resp
	}
	if req.ProtocolVersion != ProtocolVersion {
		resp.Errors = append(resp.Errors, ValidationError{
			Field:   "protocol_version",
			Code:    "UNSUPPORTED_PROTOCOL",
			Message: fmt.Sprintf("expected protocol_version %q", ProtocolVersion),
		})
	}
	if req.Tool != v.tool {
		resp.Errors = append(resp.Errors, ValidationError{
			Field:   "tool",
			Code:    "TOOL_MISMATCH",
			Message: fmt.Sprintf("expected tool %q", v.tool),
		})
	}
	trimmedPol := bytes.TrimSpace(req.Policy)
	if len(trimmedPol) == 0 || bytes.Equal(trimmedPol, []byte("null")) {
		resp.Errors = append(resp.Errors, ValidationError{Field: "policy", Code: "REQUIRED_FIELD", Message: "policy object is required"})
		return resp
	}
	if len(trimmedPol) > MaxEnvPolicyBytes {
		resp.Errors = append(resp.Errors, ValidationError{Field: "policy", Code: "PAYLOAD_TOO_LARGE", Message: fmt.Sprintf("policy object exceeds %d byte cap", MaxEnvPolicyBytes)})
		return resp
	}
	policyErrs, warnings := v.ValidatePolicyBlock(req.Policy)
	resp.Errors = append(resp.Errors, policyErrs...)
	resp.Warnings = append(resp.Warnings, warnings...)
	resp.Valid = len(resp.Errors) == 0
	return resp
}

// ValidatePolicyBlock strictly validates a raw policy JSON object against the compiled schema.
// Error messages never echo raw policy values.
func (v *Validator) ValidatePolicyBlock(rawPolicy []byte) ([]ValidationError, []string) {
	if len(bytes.TrimSpace(rawPolicy)) > MaxEnvPolicyBytes {
		return []ValidationError{{Field: "policy", Code: "PAYLOAD_TOO_LARGE", Message: fmt.Sprintf("policy object exceeds %d byte cap", MaxEnvPolicyBytes)}}, nil
	}
	obj, decErr := decodePolicyObject(rawPolicy)
	if decErr != nil {
		return []ValidationError{*decErr}, nil
	}

	var errs []ValidationError
	var warnings []string
	errs = append(errs, checkUnknownAndRequired(&v.spec, obj)...)
	for _, k := range sortedKeys(obj) {
		if len(errs) >= MaxValidationErrors {
			errs = errs[:MaxValidationErrors]
			break
		}
		prop, known := v.spec.Schema.Properties[k]
		if !known {
			// Reject case-variant or Unicode-folded collisions with declared schema properties
			// even when additionalProperties is true, since encoding/json binds struct fields case-insensitively.
			foldK := canonicalFoldKey(k)
			for _, propName := range sortedPropKeys(v.spec.Schema.Properties) {
				if canonicalFoldKey(propName) == foldK {
					errs = append(errs, ValidationError{
						Field:   propName,
						Code:    "CASE_FOLD_COLLISION",
						Message: "policy key collides case-insensitively with declared field " + propName,
					})
					break
				}
			}
			continue
		}
		errs = append(errs, validateProperty(k, prop, obj[k])...)
		if k == "fail_closed_on_error" {
			if b, ok := obj[k].(bool); ok && !b {
				warnings = append(warnings, "fail_closed_on_error=false weakens fail-closed guarantees")
			}
		}
	}
	if len(errs) > MaxValidationErrors {
		errs = errs[:MaxValidationErrors]
	}
	return errs, warnings
}

func decodeEnvelope(raw []byte) (Request, *ValidationError) {
	if len(raw) > MaxRequestBytes {
		return Request{}, &ValidationError{Field: "$", Code: "PAYLOAD_TOO_LARGE", Message: fmt.Sprintf("validation payload exceeds %d byte cap", MaxRequestBytes)}
	}
	if err := rejectDuplicateJSONKeys(raw); err != nil {
		return Request{}, &ValidationError{Field: "$", Code: "MALFORMED_JSON", Message: "duplicate, deeply nested, or malformed JSON in EPVP request"}
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var req Request
	if err := dec.Decode(&req); err != nil {
		return Request{}, &ValidationError{Field: "$", Code: "MALFORMED_JSON", Message: "invalid EPVP request JSON"}
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return Request{}, &ValidationError{Field: "$", Code: "TRAILING_DATA", Message: "unexpected trailing data after EPVP request"}
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal(raw, &top); err != nil {
		return Request{}, &ValidationError{Field: "$", Code: "MALFORMED_JSON", Message: "invalid EPVP request JSON"}
	}
	for k := range top {
		if k != "protocol_version" && k != "tool" && k != "policy" {
			return Request{}, &ValidationError{Field: "$", Code: "MALFORMED_JSON", Message: "EPVP envelope keys must match canonical lowercase names"}
		}
	}
	return req, nil
}

func decodePolicyObject(raw []byte) (map[string]any, *ValidationError) {
	if err := rejectDuplicateJSONKeys(raw); err != nil {
		return nil, &ValidationError{Field: "policy", Code: "MALFORMED_JSON", Message: "duplicate, deeply nested, or malformed JSON in policy object"}
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var obj map[string]any
	if err := dec.Decode(&obj); err != nil || obj == nil {
		return nil, &ValidationError{Field: "policy", Code: "INVALID_TYPE", Message: "policy must be a JSON object"}
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return nil, &ValidationError{Field: "policy", Code: "TRAILING_DATA", Message: "unexpected trailing data in policy object"}
	}
	return obj, nil
}

func rejectDuplicateJSONKeys(raw []byte) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	return checkDuplicateTokens(dec, 0)
}

func checkDuplicateTokens(dec *json.Decoder, depth int) error {
	if depth > MaxNestingDepth {
		return errors.New("nesting depth exceeded")
	}
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
	case '{':
		seen := make(map[string]struct{})
		seenFold := make(map[string]struct{})
		for dec.More() {
			kTok, kErr := dec.Token()
			if kErr != nil {
				return kErr
			}
			k, kOK := kTok.(string)
			if !kOK {
				return errors.New("expected object key")
			}
			if _, dup := seen[k]; dup {
				return errors.New("duplicate key")
			}
			fk := canonicalFoldKey(k)
			if _, dup := seenFold[fk]; dup {
				return errors.New("case-folded duplicate key")
			}
			seen[k] = struct{}{}
			seenFold[fk] = struct{}{}
			if err := checkDuplicateTokens(dec, depth+1); err != nil {
				return err
			}
		}
		endTok, eErr := dec.Token()
		if eErr != nil {
			return eErr
		}
		if d, ok := endTok.(json.Delim); !ok || d != '}' {
			return errors.New("expected closing brace")
		}
	case '[':
		for dec.More() {
			if err := checkDuplicateTokens(dec, depth+1); err != nil {
				return err
			}
		}
		endTok, eErr := dec.Token()
		if eErr != nil {
			return eErr
		}
		if d, ok := endTok.(json.Delim); !ok || d != ']' {
			return errors.New("expected closing bracket")
		}
	}
	return nil
}

func checkUnknownAndRequired(spec *manifestSchema, obj map[string]any) []ValidationError {
	var errs []ValidationError
	denyAdditional := spec.Schema.AdditionalProperties == nil || !*spec.Schema.AdditionalProperties
	if denyAdditional {
		for _, k := range sortedKeys(obj) {
			if _, ok := spec.Schema.Properties[k]; !ok {
				errs = append(errs, ValidationError{Field: safeUnknownFieldLabel(k), Code: "UNKNOWN_FIELD", Message: "unknown policy field rejected (additionalProperties=false)"})
			}
		}
	}
	for _, reqField := range spec.Schema.Required {
		if _, ok := obj[reqField]; !ok {
			errs = append(errs, ValidationError{Field: reqField, Code: "REQUIRED_FIELD", Message: fmt.Sprintf("%s is required", reqField)})
		}
	}
	return errs
}

var safeKeyLabelRe = regexp.MustCompile(`^[a-zA-Z0-9_.-]{1,32}$`)

// safeUnknownFieldLabel avoids reflecting raw control/ANSI/bidi bytes or long secret-like keys.
func safeUnknownFieldLabel(k string) string {
	if !safeKeyLabelRe.MatchString(k) {
		return "<unknown>"
	}
	// Reject keys matching common token prefixes even within 32 chars.
	low := strings.ToLower(k)
	for _, prefix := range []string{"sk-", "ghp_", "gho_", "ghu_", "ghs_", "ghr_", "akia", "asia", "aiza", "xox"} {
		if strings.HasPrefix(low, prefix) {
			return "<unknown>"
		}
	}
	return k
}

func validateProperty(field string, prop propSchema, val any) []ValidationError {
	switch prop.Type {
	case "string":
		return validateString(field, prop, val)
	case "boolean":
		if _, ok := val.(bool); !ok {
			return []ValidationError{{Field: field, Code: "INVALID_TYPE", Message: field + " must be a boolean"}}
		}
	case "integer":
		return validateInt(field, prop, val)
	case "number":
		return validateNumber(field, prop, val)
	case "array":
		arr, ok := val.([]any)
		if !ok {
			return []ValidationError{{Field: field, Code: "INVALID_TYPE", Message: field + " must be an array"}}
		}
		if len(arr) > MaxArrayItems {
			return []ValidationError{{Field: field, Code: "LIMIT_EXCEEDED", Message: field + " exceeds maximum item count"}}
		}
		if prop.Items != nil {
			var errs []ValidationError
			for i, elem := range arr {
				if len(errs) >= MaxValidationErrors {
					return errs[:MaxValidationErrors]
				}
				errs = append(errs, validateProperty(fmt.Sprintf("%s[%d]", field, i), *prop.Items, elem)...)
			}
			if len(errs) > MaxValidationErrors {
				return errs[:MaxValidationErrors]
			}
			return errs
		}
	case "object":
		m, ok := val.(map[string]any)
		if !ok {
			return []ValidationError{{Field: field, Code: "INVALID_TYPE", Message: field + " must be an object"}}
		}
		if len(m) > MaxMapEntries {
			return []ValidationError{{Field: field, Code: "LIMIT_EXCEEDED", Message: field + " exceeds maximum entry count"}}
		}
		if prop.AdditionalProperties != nil {
			var errs []ValidationError
			for _, k := range sortedKeys(m) {
				if len(errs) >= MaxValidationErrors {
					return errs[:MaxValidationErrors]
				}
				if strings.TrimSpace(k) == "" || len(k) > MaxStringLen || hasControlChars(k) {
					errs = append(errs, ValidationError{
						Field:   field,
						Code:    "INVALID_VALUE",
						Message: field + " entry key is empty, contains control chars, or exceeds max length",
					})
					continue
				}
				errs = append(errs, validateProperty(field+"."+safeUnknownFieldLabel(k), *prop.AdditionalProperties, m[k])...)
			}
			if len(errs) > MaxValidationErrors {
				return errs[:MaxValidationErrors]
			}
			return errs
		}
	default:
		return []ValidationError{{Field: field, Code: "UNSUPPORTED_TYPE", Message: field + " has unsupported schema type"}}
	}
	return nil
}

func validateString(field string, prop propSchema, val any) []ValidationError {
	s, ok := val.(string)
	if !ok {
		return []ValidationError{{Field: field, Code: "INVALID_TYPE", Message: field + " must be a string"}}
	}
	if len(s) > MaxStringLen || hasControlChars(s) {
		return []ValidationError{{Field: field, Code: "INVALID_VALUE", Message: field + " contains control chars or exceeds max length"}}
	}
	if prop.MinLength != nil && len(s) < *prop.MinLength {
		return []ValidationError{{Field: field, Code: "OUT_OF_RANGE", Message: field + " shorter than minLength"}}
	}
	if prop.MaxLength != nil && len(s) > *prop.MaxLength {
		return []ValidationError{{Field: field, Code: "OUT_OF_RANGE", Message: field + " exceeds maxLength"}}
	}
	if prop.re != nil && !prop.re.MatchString(s) {
		return []ValidationError{{Field: field, Code: "INVALID_VALUE", Message: field + " failed pattern validation"}}
	}
	if len(prop.Enum) > 0 && !inEnum(prop.Enum, s) {
		return []ValidationError{{Field: field, Code: "INVALID_ENUM", Message: field + " value not allowed"}}
	}
	return nil
}

func validateInt(field string, prop propSchema, val any) []ValidationError {
	num, ok := val.(json.Number)
	if !ok || strings.ContainsAny(num.String(), ".eE") {
		return []ValidationError{{Field: field, Code: "INVALID_TYPE", Message: field + " must be an integer"}}
	}
	n, err := num.Int64()
	if err != nil || n == math.MinInt64 {
		return []ValidationError{{Field: field, Code: "INVALID_TYPE", Message: field + " must be a valid integer"}}
	}
	f := float64(n)
	if (prop.Minimum != nil && f < *prop.Minimum) || (prop.Maximum != nil && f > *prop.Maximum) {
		return []ValidationError{{Field: field, Code: "OUT_OF_RANGE", Message: field + " value out of allowed range"}}
	}
	return nil
}

func validateNumber(field string, prop propSchema, val any) []ValidationError {
	num, ok := val.(json.Number)
	if !ok {
		return []ValidationError{{Field: field, Code: "INVALID_TYPE", Message: field + " must be a number"}}
	}
	f, err := num.Float64()
	if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
		return []ValidationError{{Field: field, Code: "INVALID_TYPE", Message: field + " must be finite"}}
	}
	if (prop.Minimum != nil && f < *prop.Minimum) || (prop.Maximum != nil && f > *prop.Maximum) {
		return []ValidationError{{Field: field, Code: "OUT_OF_RANGE", Message: field + " value out of allowed range"}}
	}
	return nil
}

func inEnum(enum []any, target string) bool {
	for _, e := range enum {
		if s, ok := e.(string); ok && s == target {
			return true
		}
	}
	return false
}

func hasControlChars(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) {
			return true
		}
		if r == 0x200e || r == 0x200f || r == 0x061c || r == 0x2028 || r == 0x2029 {
			return true
		}
		if (r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069) {
			return true
		}
	}
	return false
}

// canonicalFoldKey maps each rune to the minimum rune in its Unicode simple-fold
// equivalence class, giving O(n) duplicate detection matching encoding/json/strings.EqualFold.
func canonicalFoldKey(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		minR := r
		for f := unicode.SimpleFold(r); f != r; f = unicode.SimpleFold(f) {
			if f < minR {
				minR = f
			}
		}
		b.WriteRune(minR)
	}
	return b.String()
}

func sortedPropKeys(m map[string]propSchema) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func sortedKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
