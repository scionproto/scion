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

package bytesize

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParse(t *testing.T) {
	for text, want := range map[string]Size{
		"0":                    0,
		"4096":                 4096,
		"7b":                   7,
		"1kB":                  1000,
		"300 mb":               300e6,
		" 5GB ":                5e9,
		"2TB":                  2e12,
		"1KiB":                 1 << 10,
		"512MiB":               512 << 20,
		"1.5gib":               3 << 29,
		"1TiB":                 1 << 40,
		".5MB":                 5e5,
		"18446744073709551615": 1<<64 - 1,
	} {
		got, err := Parse(text)
		if assert.NoError(t, err, text) {
			assert.Equal(t, want, got, text)
		}
	}
	for _, text := range []string{
		"", "MB", "5G", "5 potatoes", "-1", "-1.5GB", "+1.5GB", "1.2.3GB", ".",
		"1e3", "1e3.5", "0x10", "0x1.8p1", "NaN", "1_000", "1 000",
		"18446744073709551616", "20000000TB", "99999999.5TB",
	} {
		_, err := Parse(text)
		assert.Error(t, err, text)
	}
}

// TestSizeString ensures that the text form is short, but exact.
func TestSizeString(t *testing.T) {
	for size, want := range map[Size]string{
		0:           "0B",
		1023:        "1023B",
		1024:        "1KiB",
		1500:        "1500B",
		300e6:       "300MB",
		1694e6:      "1694MB",
		5e9:         "5GB",
		3 << 29:     "1536MiB",
		1<<64 - 1:   "18446744073709551615B",
		1000 * 1024: "1000KiB",
	} {
		assert.Equal(t, want, size.String())
		got, err := Parse(size.String())
		require.NoError(t, err)
		assert.Equal(t, size, got)
	}
}
