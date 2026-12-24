package action

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"
)

// Param is a parameter of an action: a JSON Schema, of a few of its keywords.
type Param struct {
	// Type is string (by default), integer, number, boolean or array.
	Type        string `yaml:"type" json:"type"`
	Description string `yaml:"description" json:"description,omitempty"`
	Enum        []any  `yaml:"enum" json:"enum,omitempty"`
	// Pattern is a regular expression that a string must match whole.
	Pattern   string   `yaml:"pattern" json:"pattern,omitempty"`
	MinLength *int     `yaml:"minLength" json:"minLength,omitempty"`
	MaxLength *int     `yaml:"maxLength" json:"maxLength,omitempty"`
	Minimum   *float64 `yaml:"minimum" json:"minimum,omitempty"`
	Maximum   *float64 `yaml:"maximum" json:"maximum,omitempty"`
	// Items are an array's items.
	Items    *Param `yaml:"items" json:"items,omitempty"`
	MinItems *int   `yaml:"minItems" json:"minItems,omitempty"`
	MaxItems *int   `yaml:"maxItems" json:"maxItems,omitempty"`
	Optional bool   `yaml:"optional" json:"-"`

	pattern *regexp.Regexp
}

// maxInteger is the largest integer that every JSON decoder has as it is.
const maxInteger = 1 << 53

// check checks p, as declared, and readies it.
func (p *Param) check() error {
	if p.Type == "" {
		p.Type = "string"
	}
	if !slices.Contains([]string{"string", "integer", "number", "boolean", "array"}, p.Type) {
		return fmt.Errorf("unknown type %q", p.Type)
	}
	// One that checks nothing would mislead.
	number := p.Type == "integer" || p.Type == "number"
	for _, k := range []struct {
		name    string
		set, ok bool
	}{
		{"enum", p.Enum != nil, p.Type != "array"},
		{"pattern", p.Pattern != "", p.Type == "string"},
		{"minLength or maxLength", p.MinLength != nil || p.MaxLength != nil, p.Type == "string"},
		{"minimum or maximum", p.Minimum != nil || p.Maximum != nil, number},
		{"items, minItems or maxItems", p.Items != nil || p.MinItems != nil || p.MaxItems != nil, p.Type == "array"},
	} {
		if k.set && !k.ok {
			return fmt.Errorf("%s: not for type %s", k.name, p.Type)
		}
	}
	if p.Type == "array" {
		if p.Items == nil || p.Items.Type == "array" || p.Items.Optional {
			return errors.New("an array wants items, that are neither arrays nor optional")
		}
		if err := p.Items.check(); err != nil {
			return fmt.Errorf("items: %w", err)
		}
	}
	// Once: a YAML alias may give several parameters the same.
	if p.Pattern != "" && p.pattern == nil {
		// Alone first: "a)|(b" is no pattern, but would be one in a group.
		if _, err := regexp.Compile(p.Pattern); err != nil {
			return err
		}
		p.pattern = regexp.MustCompile(`\A(?:` + p.Pattern + `)\z`)
		// As a JSON Schema has it, for the sandbox.
		p.Pattern = "^(?:" + p.Pattern + ")$"
	}
	if p.Enum != nil {
		// The values as JSON has them, as arguments are.
		b, err := json.Marshal(p.Enum)
		if err != nil {
			return err
		}
		enum := p.Enum
		p.Enum = nil
		if err := json.Unmarshal(b, &enum); err != nil {
			return err
		}
		if len(enum) == 0 {
			return errors.New("enum: empty")
		}
		for _, v := range enum {
			if err := p.checkValue(v); err != nil {
				return fmt.Errorf("enum: %s: %w", toJSON(v), err)
			}
		}
		p.Enum = enum
	}
	return nil
}

// constrained reports whether the operator says what an argument may be, other than its length, and so whether it may start with -.
func (p *Param) constrained() bool {
	if p.Type == "array" {
		return p.Items.constrained()
	}
	return p.Type == "boolean" || p.Enum != nil || p.Pattern != "" || p.Minimum != nil
}

// checkArgs checks args, as JSON decodes them, against a's parameters.
// It removes those that are null, as if they weren't given.
func (a *Action) checkArgs(args map[string]any) error {
	for _, name := range slices.Sorted(maps.Keys(args)) {
		p := a.Params[name]
		switch {
		case p == nil:
			return fmt.Errorf("no parameter %.100q", name)
		case args[name] == nil:
			delete(args, name)
		default:
			if err := p.checkValue(args[name]); err != nil {
				return fmt.Errorf("%s: %w", name, err)
			}
		}
	}
	for _, name := range slices.Sorted(maps.Keys(a.Params)) {
		if _, ok := args[name]; !ok && !a.Params[name].Optional {
			return fmt.Errorf("%s: missing", name)
		}
	}
	return nil
}

func (p *Param) checkValue(v any) error {
	switch v := v.(type) {
	case string:
		n := utf8.RuneCountInString(v)
		switch {
		case p.Type != "string":
			return errors.New("not a " + p.Type)
		case strings.Contains(v, "\x00"):
			return errors.New("it has a NUL")
		case p.MinLength != nil && n < *p.MinLength:
			return fmt.Errorf("shorter than %d", *p.MinLength)
		case p.MaxLength != nil && n > *p.MaxLength:
			return fmt.Errorf("longer than %d", *p.MaxLength)
		case p.pattern != nil && !p.pattern.MatchString(v):
			return fmt.Errorf("it doesn't match %s", p.Pattern)
		}
	case float64:
		switch {
		case p.Type != "integer" && p.Type != "number":
			return errors.New("not a " + p.Type)
		case p.Type == "integer" && (v != math.Trunc(v) || math.Abs(v) > maxInteger):
			return errors.New("not an integer, or too large")
		case v == 0 && math.Signbit(v):
			// It is 0 to an enum, but not to a server.
			return errors.New("-0")
		case p.Minimum != nil && v < *p.Minimum:
			return fmt.Errorf("less than %v", *p.Minimum)
		case p.Maximum != nil && v > *p.Maximum:
			return fmt.Errorf("more than %v", *p.Maximum)
		}
	case bool:
		if p.Type != "boolean" {
			return errors.New("not a " + p.Type)
		}
	case []any:
		switch {
		case p.Type != "array":
			return errors.New("not a " + p.Type)
		case p.MinItems != nil && len(v) < *p.MinItems:
			return fmt.Errorf("fewer than %d items", *p.MinItems)
		case p.MaxItems != nil && len(v) > *p.MaxItems:
			return fmt.Errorf("more than %d items", *p.MaxItems)
		}
		for i, item := range v {
			if err := p.Items.checkValue(item); err != nil {
				return fmt.Errorf("item %d: %w", i, err)
			}
		}
		return nil
	default:
		return errors.New("not a " + p.Type)
	}
	if p.Enum != nil && !slices.Contains(p.Enum, v) {
		return fmt.Errorf("it isn't one of %s", toJSON(p.Enum))
	}
	return nil
}

func toJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}
