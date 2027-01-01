package ldapx

import (
	"github.com/go-ldap/ldap/v3"
	"strings"
)

// AddAttributeValuesIgnoreCase adds only values not already present on attr.
// It compares existing values with case folding when ignoreCase is true.
// It deduplicates input values, preserves existing ByteValues, and records
// an add change only when at least one value is added.
func (e *Entry) AddAttributeValuesIgnoreCase(attr string, value []string, ignoreCase bool) {
	if len(value) == 0 {
		return
	}

	a := e.Attributes.Get(attr)
	if a == nil {
		values := make([]string, 0, len(value))
		for _, o := range value {
			found := false
			for _, d := range values {
				if (o == d) || (ignoreCase && strings.EqualFold(o, d)) {
					found = true
					break
				}
			}
			if !found {
				values = append(values, o)
			}
		}
		e.Attributes.PutEntryAttribute(ldap.NewEntryAttribute(attr, values))
		e.AddAttributeChange("add", attr, append([]string(nil), values...))
		return
	}

	values := append([]string(nil), a.Values...)
	byteValues := attributeByteValues(a)
	var addedValues []string //nolint:prealloc

	for _, o := range value {
		var found bool
		for _, d := range values {
			if (o == d) || (ignoreCase && strings.EqualFold(o, d)) {
				found = true
				break
			}
		}

		// If the value is found, skip it
		if found {
			continue
		}

		// If the value was not found, add it to the added values
		addedValues = append(addedValues, o)
		values = append(values, o)
		byteValues = append(byteValues, []byte(o))
	}

	// Add the attribute change to the entry
	if len(addedValues) > 0 {
		updated := cloneEntryAttribute(a)
		updated.Values = values
		updated.ByteValues = byteValues
		e.Attributes.PutEntryAttribute(updated)
		e.AddAttributeChange("add", a.Name, addedValues)
	}
}

// AddAttributeValues adds the given values to the attribute using exact
// case-sensitive comparison.
func (e *Entry) AddAttributeValues(attr string, value []string) {
	e.AddAttributeValuesIgnoreCase(attr, value, false)
}

// AddAttributeValueIgnoreCase adds one value to the attribute, comparing
// existing values with case folding when ignoreCase is true.
func (e *Entry) AddAttributeValueIgnoreCase(attr string, value string, ignoreCase bool) {
	e.AddAttributeValuesIgnoreCase(attr, []string{value}, ignoreCase)
}

// AddAttributeValue adds one value to the attribute using exact
// case-sensitive comparison.
func (e *Entry) AddAttributeValue(attr string, value string) {
	e.AddAttributeValueIgnoreCase(attr, value, false)
}
