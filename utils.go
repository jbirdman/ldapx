package ldapx

import (
	"github.com/deckarep/golang-set/v2"
	"strings"
)

// SliceToInterface converts a string slice to an interface slice.
func SliceToInterface(t []string) []interface{} {
	s := make([]interface{}, len(t))

	for i, v := range t {
		s[i] = v
	}

	return s
}

// SliceToInterfaceFold converts a string slice to an interface slice with
// lowercased strings.
func SliceToInterfaceFold(t []string) []interface{} {
	s := make([]interface{}, len(t))

	for i, v := range t {
		s[i] = strings.ToLower(v)
	}

	return s
}

// InterfaceToSlice converts an interface slice to a string slice.
// It panics when an element is not a string.
func InterfaceToSlice(t []interface{}) []string {
	s := make([]string, len(t))

	for i, v := range t {
		s[i] = v.(string)
	}

	return s
}

// InterfaceToSliceFold converts an interface slice to a lowercased string
// slice. It panics when an element is not a string.
func InterfaceToSliceFold(t []interface{}) []string {
	s := make([]string, len(t))

	for i, v := range t {
		s[i] = strings.ToLower(v.(string))
	}
	return s
}

// StringSliceFold returns a copy of t with lowercased strings.
func StringSliceFold(t []string) []string {
	return MapStringSlice(t, strings.ToLower)
}

// MapStringSlice returns a new slice with f applied to each value.
func MapStringSlice(t []string, f func(string) string) []string {
	s := make([]string, len(t))
	for i, v := range t {
		s[i] = f(v)
	}
	return s
}

// ContainsAny reports whether a shares at least one value with b.
func ContainsAny(a []string, b []string) bool {
	s1 := mapset.NewSet(a...)
	for _, value := range b {
		if s1.Contains(value) {
			return true
		}
	}
	return false
}

// ContainsAnyFold reports whether a shares at least one value with b,
// comparing values case-insensitively.
func ContainsAnyFold(a []string, b []string) bool {
	return ContainsAny(MapStringSlice(a, strings.ToLower), MapStringSlice(b, strings.ToLower))
}
