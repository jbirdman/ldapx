package ldapx

import (
	"github.com/go-ldap/ldap/v3"
	"strings"
)

// ReplaceAttributeValuesIgnoreCase replaces all values on attr without
// recording a change when the value multiset already matches, using case
// folding when ignoreCase is true. An empty value list deletes an existing
// attribute and records a delete change; an empty list on a missing attribute
// is a no-op. Existing attribute Name case and options are preserved.
func (e *Entry) ReplaceAttributeValuesIgnoreCase(attr string, value []string, ignoreCase bool) {
	v := e.Attributes.Get(attr)
	if len(value) == 0 {
		if v != nil {
			e.DeleteAttribute(attr)
		}
		return
	}
	if v != nil && sameStringSlice(value, v.Values, ignoreCase) {
		return
	}
	name := attr
	if v != nil {
		name = v.Name
	}
	e.Attributes.PutEntryAttribute(ldap.NewEntryAttribute(name, value))
	e.AddAttributeChange("replace", name, value)
}

// ReplaceAttributeValues replaces all values on attr using exact comparison.
func (e *Entry) ReplaceAttributeValues(attr string, value []string) {
	e.ReplaceAttributeValuesIgnoreCase(attr, value, false)
}

// ReplaceAttributeValueIgnoreCase replaces attr with one value, using case
// folding when ignoreCase is true.
func (e *Entry) ReplaceAttributeValueIgnoreCase(attr string, value string, ignoreCase bool) {
	e.ReplaceAttributeValuesIgnoreCase(attr, []string{value}, ignoreCase)
}

// ReplaceAttributeValue replaces attr with one value using exact comparison.
func (e *Entry) ReplaceAttributeValue(attr string, value string) {
	e.ReplaceAttributeValueIgnoreCase(attr, value, false)
}

// sameStringSlice reports whether x and y contain the same multiset of
// values, ignoring case when ignoreCase is true. Value order is irrelevant.
func sameStringSlice(x, y []string, ignoreCase bool) bool {
	if len(x) != len(y) {
		return false
	}
	// create a map of string -> int
	diff := make(map[string]int, len(x))
	for _, _x := range x {
		if ignoreCase {
			_x = strings.ToLower(_x)
		}
		// 0 value for int is 0, so just increment a counter for the string
		diff[_x]++
	}
	for _, _y := range y {
		if ignoreCase {
			_y = strings.ToLower(_y)
		}
		// If the string _y is not in diff bail out early
		if _, ok := diff[_y]; !ok {
			return false
		}
		diff[_y]--
		if diff[_y] == 0 {
			delete(diff, _y)
		}
	}
	return len(diff) == 0
}
