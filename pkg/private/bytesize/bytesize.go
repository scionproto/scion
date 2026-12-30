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

// Package bytesize parses and formats sizes such as "300MB" or "1.5GiB".
package bytesize

import (
	"math"
	"strconv"
	"strings"

	"github.com/scionproto/scion/pkg/private/serrors"
)

// Size is a number of bytes.
type Size uint64

// units is sorted by size, largest first.
var units = []struct {
	name string
	size uint64
}{
	{"TiB", 1 << 40}, {"TB", 1e12},
	{"GiB", 1 << 30}, {"GB", 1e9},
	{"MiB", 1 << 20}, {"MB", 1e6},
	{"KiB", 1 << 10}, {"kB", 1e3},
	{"B", 1},
}

// Parse parses text such as "300MB", "1.5 GiB" or "4096".
// Units are case-insensitive.
func Parse(text string) (Size, error) {
	text = strings.TrimSpace(text)
	end := strings.LastIndexAny(text, "0123456789.") + 1
	number, unit := text[:end], strings.TrimSpace(text[end:])
	if unit == "" {
		unit = "B"
	}
	for _, u := range units {
		if !strings.EqualFold(unit, u.name) {
			continue
		}
		if n, err := strconv.ParseUint(number, 10, 64); err == nil {
			if n > math.MaxUint64/u.size {
				return 0, serrors.New("size is too large", "input", text)
			}
			return Size(n * u.size), nil
		}
		// ParseFloat also takes signs, exponents and the like.
		n, err := strconv.ParseFloat(number, 64)
		if err != nil || strings.Trim(number, "0123456789.") != "" {
			break
		}
		if n *= float64(u.size); n < 1<<63 {
			return Size(n), nil
		}
		return 0, serrors.New("size is too large", "input", text)
	}
	return 0, serrors.New(`invalid size, expected something like "300MB" or "1.5GiB"`,
		"input", text)
}

// String returns the exact size in the largest unit that needs no fraction.
func (s Size) String() string {
	for _, u := range units {
		if n := uint64(s); n >= u.size && n%u.size == 0 {
			return strconv.FormatUint(n/u.size, 10) + u.name
		}
	}
	return "0B"
}
