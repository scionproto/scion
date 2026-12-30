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

//go:build linux && (amd64 || arm64)

package afxdp

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCheckKernel(t *testing.T) {
	for release, ok := range map[string]bool{
		"5.15.0-130-generic":                 true,
		"5.15.0-300.163.18.el9uek.x86_64":    true,
		"5.15.167.4-microsoft-standard-WSL2": true,
		"6.0.0":                              true,
		"6.1.0_custom":                       true,
		"6.8.0-139-generic":                  true,
		"6.12.0-55.9.1.el10_0.x86_64":        true,
		"6.18+":                              true,
		"7.0.0-56-generic":                   true,
		"10.0.1":                             true,

		"4.18.0-553.el8_10.x86_64":      false,
		"5.9.16":                        false,
		"5.10.234-225.921.amzn2.x86_64": false,
		"5.13.0-52-generic":             false,
		"5.14.0":                        false,
		"5.16.0":                        false,
		"5.18.0-0.bpo.1-amd64":          false,
		"5.19.0-50-generic":             false,
		"5.19.17-1.el9.elrepo":          false,
		"":                              false,
		"unknown":                       false,

		// RHEL 9 and derivatives.
		"5.14.0-162.6.1.el9_1.x86_64":           false,
		"5.14.0-233.el9.x86_64":                 false,
		"5.14.0-234.el9.x86_64":                 true,
		"5.14.0-284.11.1.rt14.296.el9_2.x86_64": true,
		"5.14.0-570.12.1.el9_6.aarch64":         true,
		// SLE 15 and openSUSE Leap 15.
		"5.14.21-150400.24.46-default": false,
		"5.14.21-150500.55.7-default":  false,
	} {
		err := checkKernel(release)
		if ok {
			assert.NoError(t, err, release)
		} else {
			assert.ErrorContains(t, err, "AF_XDP requires Linux", release)
		}
	}
}

func TestMaxSocketsPerUMEM(t *testing.T) {
	assert.Equal(t, 1, MaxSocketsPerUMEM(100<<30), "even one socket is beyond the limit")
	assert.Equal(t, 512, MaxSocketsPerUMEM(8<<20))
	assert.Equal(t, 511, MaxSocketsPerUMEM(8<<20+1))
	assert.Equal(t, 2, MaxSocketsPerUMEM(2<<30))
	assert.Equal(t, 1, MaxSocketsPerUMEM(2<<30+1))
}

// TestNewUMEM tests allocation with and without a preference for hugepages.
// It doesn't need the machine to have any.
func TestNewUMEM(t *testing.T) {
	for _, preferHugepages := range []bool{false, true} {
		u, err := NewUMEM(3, 4096, preferHugepages)
		require.NoError(t, err)
		require.Len(t, u.Bytes(), 3*4096)
		assert.Equal(t, 3*4096, cap(u.Bytes()))
		if !preferHugepages {
			assert.False(t, u.IsHugepages())
		}
		clear(u.Bytes()) // Crashes if it isn't mapped.
		require.NoError(t, u.Close())
		require.NoError(t, u.Close(), "closing twice")
	}
}
