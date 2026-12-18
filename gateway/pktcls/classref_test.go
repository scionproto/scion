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

package pktcls_test

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/scionproto/scion/gateway/pktcls"
)

func TestReplaceClassRefs(t *testing.T) {
	classes := map[string]pktcls.Cond{
		"voice": pktcls.NewCondIPv4(&pktcls.IPv4MatchDSCP{DSCP: 0x2e}),
		"all":   pktcls.CondTrue,
	}
	lookup := func(name string) (pktcls.Cond, error) {
		c, ok := classes[name]
		if !ok {
			return nil, errors.New("unknown class " + name)
		}
		return c, nil
	}
	dscp := func(v uint8) pktcls.Cond {
		return pktcls.NewCondIPv4(&pktcls.IPv4MatchDSCP{DSCP: v})
	}
	testCases := map[string]struct {
		Class    string
		Expected pktcls.Cond
	}{
		"no reference": {
			Class:    "any(dscp=0x1, not(dscp=0x2))",
			Expected: pktcls.CondAnyOf{dscp(0x1), pktcls.NewCondNot(dscp(0x2))},
		},
		"reference only": {
			Class:    "cls=all",
			Expected: pktcls.CondTrue,
		},
		"reference in any": {
			Class:    "any(dscp=0x1, cls=voice)",
			Expected: pktcls.CondAnyOf{dscp(0x1), dscp(0x2e)},
		},
		"reference in all": {
			Class:    "all(cls=voice, dscp=0x1)",
			Expected: pktcls.CondAllOf{dscp(0x2e), dscp(0x1)},
		},
		"reference in not": {
			Class:    "not(cls=voice)",
			Expected: pktcls.NewCondNot(dscp(0x2e)),
		},
		"nested references": {
			Class: "all(not(any(cls=voice, cls=all)), cls=voice)",
			Expected: pktcls.CondAllOf{
				pktcls.NewCondNot(pktcls.CondAnyOf{dscp(0x2e), pktcls.CondTrue}),
				dscp(0x2e),
			},
		},
	}
	for name, tc := range testCases {
		t.Run(name, func(t *testing.T) {
			c, err := pktcls.BuildClassTree(tc.Class)
			require.NoError(t, err)
			before := c.String()
			replaced, err := pktcls.ReplaceClassRefs(c, lookup)
			require.NoError(t, err)
			assert.Equal(t, tc.Expected, replaced)
			assert.Equal(t, before, c.String(), "the input must not change")
		})
	}
}

func TestReplaceClassRefsSharesLookupResult(t *testing.T) {
	voice := pktcls.NewCondIPv4(&pktcls.IPv4MatchDSCP{DSCP: 0x2e})
	c, err := pktcls.BuildClassTree("any(cls=voice, not(cls=voice))")
	require.NoError(t, err)
	replaced, err := pktcls.ReplaceClassRefs(c, func(string) (pktcls.Cond, error) {
		return voice, nil
	})
	require.NoError(t, err)
	anyOf, ok := replaced.(pktcls.CondAnyOf)
	require.True(t, ok)
	require.Len(t, anyOf, 2)
	assert.Same(t, voice, anyOf[0])
	assert.Same(t, voice, anyOf[1].(pktcls.CondNot).Operand)
}

func TestReplaceClassRefsError(t *testing.T) {
	c, err := pktcls.BuildClassTree("any(dscp=0x1, not(cls=a), cls=b)")
	require.NoError(t, err)
	var names []string
	replaced, err := pktcls.ReplaceClassRefs(c, func(name string) (pktcls.Cond, error) {
		names = append(names, name)
		return nil, errors.New("unknown class " + name)
	})
	assert.EqualError(t, err, "unknown class a")
	assert.Nil(t, replaced)
	assert.Equal(t, []string{"a"}, names, "the walk must stop at the first error")
}
