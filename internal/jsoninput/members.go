// Package jsoninput validates JSON members before decoding user-supplied data.
package jsoninput

import (
	"encoding/json"
	"errors"
	"strings"
	"unicode"
)

// UniqueMembers checks one syntactically valid JSON value for duplicate
// members and returns the folded names of the outer object, if any.
func UniqueMembers(decoder *json.Decoder) (map[string]struct{}, error) {
	token, err := decoder.Token()
	if err != nil {
		return nil, err
	}
	var seen map[string]struct{}
	switch token {
	case json.Delim('{'):
		seen = map[string]struct{}{}
		for decoder.More() {
			member, err := decoder.Token()
			if err != nil {
				return nil, err
			}
			name := FoldName(member.(string))
			if _, exists := seen[name]; exists {
				return nil, errors.New("duplicate JSON object member")
			}
			seen[name] = struct{}{}
			if _, err := UniqueMembers(decoder); err != nil {
				return nil, err
			}
		}
	case json.Delim('['):
		for decoder.More() {
			if _, err := UniqueMembers(decoder); err != nil {
				return nil, err
			}
		}
	default:
		return nil, nil
	}
	_, err = decoder.Token()
	return seen, err
}

// FoldName matches the Unicode simple folding used by encoding/json.
func FoldName(name string) string {
	return strings.Map(func(r rune) rune {
		for {
			next := unicode.SimpleFold(r)
			if next <= r {
				return next
			}
			r = next
		}
	}, name)
}
