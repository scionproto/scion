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

package pktcls

// ReplaceClassRefs returns c with each class reference replaced by the condition that lookup
// returns for its name. It does not change c. It stops at the first error of lookup and returns it.
func ReplaceClassRefs(c Cond, lookup func(name string) (Cond, error)) (Cond, error) {
	switch c := c.(type) {
	case CondClass:
		return lookup(c.TrafficClass)
	case CondAnyOf:
		children, err := replaceClassRefsAll(c, lookup)
		if err != nil {
			return nil, err
		}
		return CondAnyOf(children), nil
	case CondAllOf:
		children, err := replaceClassRefsAll(c, lookup)
		if err != nil {
			return nil, err
		}
		return CondAllOf(children), nil
	case CondNot:
		operand, err := ReplaceClassRefs(c.Operand, lookup)
		if err != nil {
			return nil, err
		}
		return NewCondNot(operand), nil
	}
	return c, nil
}

func replaceClassRefsAll(conds []Cond, lookup func(name string) (Cond, error)) ([]Cond, error) {
	if conds == nil {
		return nil, nil
	}
	result := make([]Cond, 0, len(conds))
	for _, c := range conds {
		replaced, err := ReplaceClassRefs(c, lookup)
		if err != nil {
			return nil, err
		}
		result = append(result, replaced)
	}
	return result, nil
}
