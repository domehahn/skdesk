package approval

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"time"
	"unicode/utf8"
)

// SchemaJSON is the vendored skillspec schema schemas/skgate-approval-v1.schema.json (pin: schema/PIN).
//
//go:embed schema/skgate-approval-v1.schema.json
var SchemaJSON []byte

// SchemaPin is the provenance of SchemaJSON.
//
//go:embed schema/PIN
var SchemaPin []byte

// SchemaCommit and SchemaSHA256 pin the vendored schema (tests check both against schema/PIN and the file).
const (
	SchemaCommit = "6193318acb53354c6e69a8ae898c3bf191de5567"
	SchemaSHA256 = "1ec04674c59ed8ccf73e2e8b5853df23e98d18441739ef49b8ce039b6653d50f"
)

// schemaNode is the subset of JSON Schema 2020-12 the approval schema uses. Any other keyword in the vendored file is an error, so a change of
// the contract upstream cannot be silently ignored by this validator.
type schemaNode struct {
	Type                 string                 `json:"type"`
	Required             []string               `json:"required"`
	AdditionalProperties *bool                  `json:"additionalProperties"`
	Properties           map[string]*schemaNode `json:"properties"`
	MinLength            *int                   `json:"minLength"`
	MaxLength            *int                   `json:"maxLength"`
	Pattern              string                 `json:"pattern"`
	Format               string                 `json:"format"`
	re                   *regexp.Regexp
}

var knownKeywords = map[string]bool{
	"$schema": true, "$id": true, "title": true, "description": true, "type": true, "required": true, "additionalProperties": true,
	"properties": true, "minLength": true, "maxLength": true, "pattern": true, "format": true,
}

var compiledSchema *schemaNode

func init() {
	s, err := compileSchema(SchemaJSON)
	if err != nil {
		panic("approval: vendored schema: " + err.Error())
	}
	compiledSchema = s
}

func compileSchema(b []byte) (*schemaNode, error) {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(b, &raw); err != nil {
		return nil, err
	}
	for k := range raw {
		if !knownKeywords[k] {
			return nil, fmt.Errorf("unsupported schema keyword %q", k)
		}
	}
	var n schemaNode
	if err := json.Unmarshal(b, &n); err != nil {
		return nil, err
	}
	if n.Pattern != "" {
		re, err := regexp.Compile(n.Pattern)
		if err != nil {
			return nil, err
		}
		n.re = re
	}
	if n.Format != "" && n.Format != "date-time" {
		return nil, fmt.Errorf("unsupported format %q", n.Format)
	}
	if n.Type != "object" && n.Type != "string" {
		return nil, fmt.Errorf("unsupported type %q", n.Type)
	}
	if rawProps, ok := raw["properties"]; ok {
		var props map[string]json.RawMessage
		if err := json.Unmarshal(rawProps, &props); err != nil {
			return nil, err
		}
		n.Properties = map[string]*schemaNode{}
		for name, p := range props {
			c, err := compileSchema(p)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", name, err)
			}
			n.Properties[name] = c
		}
	}
	return &n, nil
}

// ValidatePayload validates raw payload bytes against the vendored skillspec approval schema, and refuses duplicate JSON members (skgate does).
func ValidatePayload(raw []byte) error {
	if err := RejectDuplicateKeys(raw); err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return fmt.Errorf("approval payload: %w", err)
	}
	return validate(compiledSchema, v, "$")
}

func validate(n *schemaNode, v any, path string) error {
	switch n.Type {
	case "object":
		obj, ok := v.(map[string]any)
		if !ok {
			return fmt.Errorf("approval payload: %s is not an object", path)
		}
		for _, r := range n.Required {
			if _, ok := obj[r]; !ok {
				return fmt.Errorf("approval payload: %s.%s is required", path, r)
			}
		}
		keys := make([]string, 0, len(obj))
		for k := range obj {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			c, ok := n.Properties[k]
			if !ok {
				if n.AdditionalProperties != nil && !*n.AdditionalProperties {
					return fmt.Errorf("approval payload: %s.%s is not allowed", path, k)
				}
				continue
			}
			if err := validate(c, obj[k], path+"."+k); err != nil {
				return err
			}
		}
	case "string":
		s, ok := v.(string)
		if !ok {
			return fmt.Errorf("approval payload: %s is not a string", path)
		}
		l := utf8.RuneCountInString(s)
		if n.MinLength != nil && l < *n.MinLength {
			return fmt.Errorf("approval payload: %s is shorter than %d", path, *n.MinLength)
		}
		if n.MaxLength != nil && l > *n.MaxLength {
			return fmt.Errorf("approval payload: %s is longer than %d", path, *n.MaxLength)
		}
		if n.re != nil && !n.re.MatchString(s) {
			return fmt.Errorf("approval payload: %s does not match %s", path, n.Pattern)
		}
		if n.Format == "date-time" {
			if _, err := time.Parse(time.RFC3339, s); err != nil {
				return fmt.Errorf("approval payload: %s is not an RFC 3339 date-time", path)
			}
		}
	default:
		return errors.New("approval payload: unsupported schema type")
	}
	return nil
}

// RejectDuplicateKeys refuses JSON with a duplicate object member anywhere (port of skgate attestation.RejectDuplicateKeys).
func RejectDuplicateKeys(b []byte) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	var walk func() error
	walk = func() error {
		tok, err := dec.Token()
		if err != nil {
			return err
		}
		d, ok := tok.(json.Delim)
		if !ok {
			return nil
		}
		switch d {
		case '{':
			seen := map[string]bool{}
			for dec.More() {
				kt, err := dec.Token()
				if err != nil {
					return err
				}
				k := kt.(string)
				if seen[k] {
					return fmt.Errorf("duplicate member %q", k)
				}
				seen[k] = true
				if err := walk(); err != nil {
					return err
				}
			}
		case '[':
			for dec.More() {
				if err := walk(); err != nil {
					return err
				}
			}
		}
		_, err = dec.Token()
		return err
	}
	if err := walk(); err != nil {
		return fmt.Errorf("payload is not valid JSON: %w", err)
	}
	return nil
}
