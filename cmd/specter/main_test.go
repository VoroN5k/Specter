package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestRun(t *testing.T) {
	cases := []struct {
		args     []string
		code     int
		contains string
	}{
		{nil, 2, "usage"},
		{[]string{"bogus"}, 2, "usage"},
		{[]string{"version"}, 0, "specter"},
		{[]string{"scope", "check"}, 2, "usage"},
		{[]string{"scope", "check", "http://localhost:3000/api"}, 0, "in scope"},
		{[]string{"scope", "check", "http://example.com/"}, 1, "out of scope"},
		{[]string{"scope", "check", "http://localhost/", "http://8.8.8.8/"}, 1, "8.8.8.8"},
	}
	for _, tc := range cases {
		var out, errOut bytes.Buffer
		code := run(tc.args, &out, &errOut)
		all := out.String() + errOut.String()
		if code != tc.code || !strings.Contains(all, tc.contains) {
			t.Errorf("run(%q) = %d, output %q; want %d containing %q", tc.args, code, all, tc.code, tc.contains)
		}
	}
}
