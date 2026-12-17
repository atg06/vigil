package secrets

// OZ-012: entropy, masking and placeholder helpers.

import (
	"math"
	"strings"
)

// Entropy returns the Shannon entropy of s in bits per character.
func Entropy(s string) float64 {
	if s == "" {
		return 0
	}
	freq := map[rune]int{}
	n := 0
	for _, r := range s {
		freq[r]++
		n++
	}
	var h float64
	for _, c := range freq {
		p := float64(c) / float64(n)
		h -= p * math.Log2(p)
	}
	return h
}

// Mask shows the first 4 characters (nothing for secrets of 8 chars or fewer) followed by ****.
func Mask(s string) string {
	r := []rune(s)
	if len(r) <= 8 { // short secrets: revealing a prefix would disclose too much
		return "****"
	}
	return string(r[:4]) + "****"
}

var placeholderParts = []string{
	"example", "xxxx", "your_", "your-", "yourkey", "yoursecret", "changeme", "change_me",
	"placeholder", "dummy", "sample", "insert", "redacted", "****", "${", "{{", "<", "todo",
	"fake", "notasecret", "not_a_secret",
}

var placeholderEqual = map[string]bool{
	"password": true, "passwd": true, "pass": true, "secret": true, "token": true,
	"user": true, "username": true, "admin": true, "null": true, "none": true, "string": true,
	"test": true, "root": true,
}

// IsPlaceholder reports whether v looks like a documentation placeholder.
func IsPlaceholder(v string) bool {
	l := strings.ToLower(strings.TrimSpace(v))
	if l == "" || placeholderEqual[l] {
		return true
	}
	for _, p := range placeholderParts {
		if strings.Contains(l, p) {
			return true
		}
	}
	// single repeated character
	first := []rune(l)[0]
	same := true
	for _, r := range l {
		if r != first {
			same = false
			break
		}
	}
	return same
}
