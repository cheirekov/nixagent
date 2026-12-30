package main

import (
	"slices"
	"strings"
	"testing"
)

func TestNoticeSources(t *testing.T) {
	input := "http://bad/secret,https://one/file," + strings.Repeat("https://two/file,", 6) + "https://ninth/file"
	got := noticeSources(input)
	if len(got) != 7 || got[0] != "https://one/file" || slices.Contains(got, "https://ninth/file") {
		t.Fatal(got)
	}
}
