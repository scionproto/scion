// Copyright 2026 SCION Association
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//   http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package monitoring_test

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type exprRefs struct {
	selectors []selector
	// grouping holds the labels listed after [groupingKeywords].
	grouping []string
}

type selector struct {
	metric   string   // empty in {__name__=~"..."}
	matchers []string // label names
}

// parseExpr returns the selectors and grouping labels of expr.
// It doesn't check the syntax; promtool does.
func parseExpr(expr string) (exprRefs, error) {
	toks, err := tokenize(expr)
	if err != nil {
		return exprRefs{}, err
	}
	var refs exprRefs
	for i := 0; i < len(toks); i++ {
		t := toks[i]
		next := token{}
		if i+1 < len(toks) {
			next = toks[i+1]
		}
		switch {
		case t.kind == tokIdent && groupingKeywords[strings.ToLower(t.text)]:
			if !next.is("(") {
				// group_left and group_right without labels.
				continue
			}
			labels, n, err := parseLabelList(toks[i+2:])
			if err != nil {
				return exprRefs{}, err
			}
			refs.grouping = append(refs.grouping, labels...)
			i += 1 + n
		case t.kind == tokIdent && (next.is("(") || keywords[strings.ToLower(t.text)]):
			// A function or a keyword, not a metric.
		case t.kind == tokIdent:
			s := selector{metric: t.text}
			if next.is("{") {
				matchers, n, err := parseMatchers(toks[i+2:])
				if err != nil {
					return exprRefs{}, fmt.Errorf("%s: %w", t.text, err)
				}
				s.matchers = matchers
				i += 1 + n
			}
			refs.selectors = append(refs.selectors, s)
		case t.is("{"):
			matchers, n, err := parseMatchers(toks[i+1:])
			if err != nil {
				return exprRefs{}, err
			}
			refs.selectors = append(refs.selectors, selector{matchers: matchers})
			i += n
		}
	}
	return refs, nil
}

var (
	groupingKeywords = map[string]bool{
		"by": true, "without": true, "on": true, "ignoring": true,
		"group_left": true, "group_right": true,
	}
	keywords = map[string]bool{
		"and": true, "or": true, "unless": true, "bool": true, "offset": true,
		"atan2": true, "inf": true, "nan": true, "start": true, "end": true,
		// Aggregations, as in sum by (x) (...).
		"sum": true, "min": true, "max": true, "avg": true, "group": true,
		"stddev": true, "stdvar": true, "count": true, "count_values": true,
		"bottomk": true, "topk": true, "quantile": true, "limitk": true,
		"limit_ratio": true,
	}
	matchOps = map[string]bool{"=": true, "!=": true, "=~": true, "!~": true}
)

// parseMatchers parses the matchers after a "{". It returns their label names
// and the number of tokens it consumed, including the "}".
func parseMatchers(toks []token) ([]string, int, error) {
	var labels []string
	for i := 0; i < len(toks); i++ {
		if toks[i].is("}") {
			return labels, i + 1, nil
		}
		if i+2 >= len(toks) || toks[i].kind != tokIdent ||
			toks[i+1].kind != tokPunct || !matchOps[toks[i+1].text] ||
			toks[i+2].kind != tokString {

			return nil, 0, fmt.Errorf("unsupported label matcher at %q", toks[i].text)
		}
		labels = append(labels, toks[i].text)
		i += 2
		if i+1 < len(toks) && toks[i+1].is(",") {
			i++
		}
	}
	return nil, 0, errors.New("missing }")
}

// parseLabelList parses the labels after the "(" of a grouping clause.
// It returns them and the number of tokens it consumed, including the ")".
func parseLabelList(toks []token) ([]string, int, error) {
	var labels []string
	for i, t := range toks {
		switch {
		case t.is(")"):
			return labels, i + 1, nil
		case t.kind == tokIdent:
			labels = append(labels, t.text)
		case t.is(","):
		default:
			return nil, 0, fmt.Errorf("unexpected %q in label list", t.text)
		}
	}
	return nil, 0, errors.New("missing )")
}

type tokenKind int

const (
	tokPunct tokenKind = iota
	tokIdent
	tokString
	tokNumber
)

type token struct {
	kind tokenKind
	text string
}

func (t token) is(punct string) bool {
	return t.kind == tokPunct && t.text == punct
}

// tokenize skips comments, brackets such as [$__rate_interval] and Grafana
// variables outside of strings.
func tokenize(s string) ([]token, error) {
	var toks []token
	for i := 0; i < len(s); {
		c := s[i]
		switch {
		case strings.IndexByte(" \t\r\n", c) >= 0:
			i++
		case c == '#':
			for i < len(s) && s[i] != '\n' {
				i++
			}
		case c == '"' || c == '\'' || c == '`':
			j := i + 1
			for ; j < len(s) && s[j] != c; j++ {
				if s[j] == '\\' && c != '`' {
					j++
				}
			}
			if j >= len(s) {
				return nil, fmt.Errorf("unterminated string at offset %d", i)
			}
			toks = append(toks, token{tokString, s[i : j+1]})
			i = j + 1
		case c == '[':
			j := strings.IndexByte(s[i:], ']')
			if j < 0 {
				return nil, fmt.Errorf("unterminated [ at offset %d", i)
			}
			i += j + 1
		case c == '$':
			i++
			if i < len(s) && s[i] == '{' {
				j := strings.IndexByte(s[i:], '}')
				if j < 0 {
					return nil, fmt.Errorf("unterminated ${ at offset %d", i)
				}
				i += j + 1
				break
			}
			for i < len(s) && isIdentChar(s[i]) {
				i++
			}
		case isDigit(c) || c == '.' && i+1 < len(s) && isDigit(s[i+1]):
			j := i
			for j < len(s) && (isIdentChar(s[j]) || s[j] == '.') {
				j++
			}
			toks = append(toks, token{tokNumber, s[i:j]})
			i = j
		case isIdentChar(c):
			j := i
			for j < len(s) && isIdentChar(s[j]) {
				j++
			}
			toks = append(toks, token{tokIdent, s[i:j]})
			i = j
		default:
			j := i + 1
			if j < len(s) && strings.IndexByte("=!<>", c) >= 0 &&
				strings.IndexByte("=~", s[j]) >= 0 {

				j++
			}
			toks = append(toks, token{tokPunct, s[i:j]})
			i = j
		}
	}
	return toks, nil
}

func isDigit(c byte) bool {
	return '0' <= c && c <= '9'
}

func isIdentChar(c byte) bool {
	return 'a' <= c && c <= 'z' ||
		'A' <= c && c <= 'Z' ||
		isDigit(c) ||
		c == '_' ||
		c == ':'
}

func TestParseExpr(t *testing.T) {
	testCases := map[string]struct {
		expr      string
		want      exprRefs
		assertErr assert.ErrorAssertionFunc
	}{
		"selector": {
			expr: `rate(a_total{job=~"$job", x!="}"}[$__rate_interval])`,
			want: exprRefs{
				selectors: []selector{
					{metric: "a_total", matchers: []string{"job", "x"}},
				},
			},
			assertErr: assert.NoError,
		},
		"grouping": {
			expr: `sum by (x, y) (a) / ignoring (z) group_left (w) b * on (v) group_right c`,
			want: exprRefs{
				selectors: []selector{{metric: "a"}, {metric: "b"}, {metric: "c"}},
				grouping:  []string{"x", "y", "z", "w", "v"},
			},
			assertErr: assert.NoError,
		},
		"keywords and numbers": {
			expr: "(a - time() < 24 * 3600 + 1e3 - .5) > bool 0x1f\n" +
				"and b offset 5m unless count without (y) (c) # d{e}",
			want: exprRefs{
				selectors: []selector{{metric: "a"}, {metric: "b"}, {metric: "c"}},
				grouping:  []string{"y"},
			},
			assertErr: assert.NoError,
		},
		"name matcher": {
			expr: `{__name__=~"a_.+", job=~"${job}"}`,
			want: exprRefs{
				selectors: []selector{{matchers: []string{"__name__", "job"}}},
			},
			assertErr: assert.NoError,
		},
		"unterminated string": {
			expr:      `a{x="y}`,
			assertErr: assert.Error,
		},
		"missing brace": {
			expr:      `a{x="y"`,
			assertErr: assert.Error,
		},
		"bad matcher": {
			expr:      `a{x}`,
			assertErr: assert.Error,
		},
	}
	for name, tc := range testCases {
		t.Run(name, func(t *testing.T) {
			got, err := parseExpr(tc.expr)
			tc.assertErr(t, err)
			if err != nil {
				return
			}
			require.Equal(t, tc.want, got)
		})
	}
}
