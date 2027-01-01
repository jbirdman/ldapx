package ldapx

import (
	"strings"
)

// DeleteAttributeValuesIgnoreCase deletes matching values from attr.
// It compares values with case folding when ignoreCase is true.
// It preserves attribute Name case, options, and ByteValues, and records
// a delete change only when at least one value is deleted.
func (e *Entry) DeleteAttributeValuesIgnoreCase(attr string, value []string, ignoreCase bool) {
	a := e.Attributes.Get(attr)
	if a == nil {
		return
	}
	var deletedValues []string
	var remainingValues []string
	byteValues := attributeByteValues(a)
	var remainingByteValues [][]byte

	for i, o := range a.Values {
		var found bool
		for _, d := range value {
			if (o == d) || (ignoreCase && strings.EqualFold(o, d)) {
				found = true
				break
			}
		}

		// If the value was found, add it to the deleted values, otherwise add it to the remaining values
		if found {
			deletedValues = append(deletedValues, o)
		} else {
			remainingValues = append(remainingValues, o)
			remainingByteValues = append(remainingByteValues, byteValues[i])
		}
	}

	// Nothing to do
	if len(deletedValues) == 0 {
		return
	}

	// All values were deleted
	if len(remainingValues) == 0 {
		e.Attributes.Delete(a.Name)
		e.AddAttributeChange("delete", a.Name, nil)
	} else {
		// Some values were deleted
		updated := cloneEntryAttribute(a)
		updated.Values = remainingValues
		updated.ByteValues = remainingByteValues
		e.Attributes.PutEntryAttribute(updated)
		e.AddAttributeChange("delete", a.Name, deletedValues)
	}
}

// DeleteAttributeValues deletes the given values using exact comparison.
func (e *Entry) DeleteAttributeValues(attr string, value []string) {
	e.DeleteAttributeValuesIgnoreCase(attr, value, false)
}

// DeleteAttributeValueIgnoreCase deletes one value, using case folding when
// ignoreCase is true.
func (e *Entry) DeleteAttributeValueIgnoreCase(attr string, value string, ignoreCase bool) {
	e.DeleteAttributeValuesIgnoreCase(attr, []string{value}, ignoreCase)
}

// DeleteAttributeValue deletes one value using exact comparison.
func (e *Entry) DeleteAttributeValue(attr string, value string) {
	e.DeleteAttributeValueIgnoreCase(attr, value, false)
}

// DeleteAttribute removes attr and records a delete change.
// A missing attribute is a no-op.
func (e *Entry) DeleteAttribute(attr string) {
	a := e.Attributes.Get(attr)
	if a == nil {
		return
	}
	e.Attributes.Delete(a.Name)
	e.AddAttributeChange("delete", a.Name, nil)
}
