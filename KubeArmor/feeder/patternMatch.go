// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Authors of KubeArmor

package feeder

import (
	"fmt"
	"regexp"
	"strings"
	"unicode/utf8"
)

// globToRegexp compiles a matchPatterns pattern into an anchored regular
// expression.
//
// matchPatterns are enforced by AppArmor, so the pattern uses AppArmor's
// globbing syntax, and alerts must match the same paths:
//
//	"*"      any characters except '/'
//	"**"     any characters, including '/'
//	"?"      one character except '/'
//	"[abc]"  one character from the set ("[^abc]" to negate)
//	"{a,b}"  alternation, may be nested
//	"\x"     the character x itself
//
// Everything else is matched literally. As in AppArmor, a "*" or "**" that
// makes up a whole path component ("/*", "/**/") matches at least one
// character, so "/foo/*" does not match "/foo/".
func globToRegexp(pattern string) (*regexp.Regexp, error) {
	var b strings.Builder
	b.WriteString("^")

	runes := []rune(pattern)
	groups := []int{} // number of ',' in each open {...}

	for i := 0; i < len(runes); i++ {
		switch c := runes[i]; c {
		case '*':
			afterSlash := strings.HasSuffix(b.String(), "/")
			double := i+1 < len(runes) && runes[i+1] == '*'
			for i+1 < len(runes) && runes[i+1] == '*' {
				i++
			}
			if afterSlash && (i+1 == len(runes) || runes[i+1] == '/') {
				b.WriteString("[^/]")
			}
			if double {
				b.WriteString(".*")
			} else {
				b.WriteString("[^/]*")
			}

		case '?':
			b.WriteString("[^/]")

		case '[':
			end := classEnd(runes, i)
			if end < 0 {
				return nil, fmt.Errorf("unterminated character class in %q", pattern)
			}
			j := i + 1
			b.WriteString("[")
			if runes[j] == '^' {
				b.WriteString("^")
				j++
			}
			if j == end {
				return nil, fmt.Errorf("empty character class in %q", pattern)
			}
			for ; j < end; j++ {
				switch runes[j] {
				case '\\':
					j++
					b.WriteString(quoteRune(runes[j]))
				case '-':
					b.WriteString("-") // range
				default:
					b.WriteString(quoteRune(runes[j]))
				}
			}
			b.WriteString("]")
			i = end

		case ']':
			return nil, fmt.Errorf("unbalanced ']' in %q", pattern)

		case '{':
			groups = append(groups, 0)
			b.WriteString("(?:")

		case '}':
			if len(groups) == 0 {
				return nil, fmt.Errorf("unbalanced '}' in %q", pattern)
			}
			if groups[len(groups)-1] == 0 {
				return nil, fmt.Errorf("'{...}' without ',' in %q", pattern)
			}
			groups = groups[:len(groups)-1]
			b.WriteString(")")

		case ',':
			if len(groups) > 0 {
				groups[len(groups)-1]++
				b.WriteString("|")
			} else {
				b.WriteString(",")
			}

		case '\\':
			if i+1 < len(runes) {
				i++
			}
			b.WriteString(quoteRune(runes[i]))

		default:
			b.WriteString(quoteRune(c))
		}
	}

	if len(groups) != 0 {
		return nil, fmt.Errorf("unbalanced '{' in %q", pattern)
	}

	b.WriteString("$")
	return regexp.Compile(b.String())
}

// quoteRune returns a regexp that matches only r, inside or outside a
// character class.
func quoteRune(r rune) string {
	isAlnum := 'a' <= r && r <= 'z' || 'A' <= r && r <= 'Z' || '0' <= r && r <= '9'
	if r < utf8.RuneSelf && !isAlnum {
		// an escaped ASCII non-word character is always itself
		return `\` + string(r)
	}
	return string(r)
}

// classEnd returns the index of the first unescaped ']' after runes[start],
// or -1.
func classEnd(runes []rune, start int) int {
	for j := start + 1; j < len(runes); j++ {
		switch runes[j] {
		case '\\':
			j++
		case ']':
			return j
		}
	}
	return -1
}
