package main

import (
	"fmt"
	"slices"
	"strings"
)

// setEnum sets v to text, which must be one of its values.
func setEnum[T interface {
	~string
	Strings() []string
}](v *T, text []byte) error {
	if values := (*v).Strings(); !slices.Contains(values, string(text)) {
		return fmt.Errorf("%q isn't one of %s", text, strings.Join(values, ", "))
	}
	*v = T(text)
	return nil
}

func (v *Net) UnmarshalText(text []byte) error       { return setEnum(v, text) }
func (v *Default) UnmarshalText(text []byte) error   { return setEnum(v, text) }
func (v *LogFormat) UnmarshalText(text []byte) error { return setEnum(v, text) }
