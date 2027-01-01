package ldapx

import (
	"sort"

	mapset "github.com/deckarep/golang-set/v2"
	"github.com/jbirdman/caseinsensitiveset"
)

// SyncAttributeValues will add and remove values from the attribute to match the
// values provided.
func (e *Entry) SyncAttributeValues(attr string, values []string) {
	e.SyncAttributeValuesIgnoreCase(attr, values, false)
}

// SyncAttributeValuesIgnoreCase will add and remove values from the attribute to
// match the values provided, ignoring case if ignoreCase is true.
func (e *Entry) SyncAttributeValuesIgnoreCase(attr string, values []string, ignoreCase bool) {
	if ignoreCase {
		e.syncAttributeValuesIgnoreCase(attr, values)
	} else {
		e.syncAttributeValuesCaseSensitive(attr, values)
	}
}

// syncAttributeValuesIgnoreCase will add and remove values from the attribute
// to match the values provided, ignoring case.
func (e *Entry) syncAttributeValuesIgnoreCase(attr string, value []string) {
	currentValues := caseinsensitiveset.NewCaseInsensitiveSet(e.GetAttributeValues(attr)...)
	newValues := caseinsensitiveset.NewCaseInsensitiveSet(value...)

	addValues := newValues.Difference(currentValues).ToSlice()
	sort.Strings(addValues)
	deleteValues := currentValues.Difference(newValues).ToSlice()
	sort.Strings(deleteValues)

	e.AddAttributeValuesIgnoreCase(attr, addValues, true)
	e.DeleteAttributeValuesIgnoreCase(attr, deleteValues, true)
}

// syncAttributeValuesCaseSensitive will add and remove values from the attribute
// to match the values provided.
func (e *Entry) syncAttributeValuesCaseSensitive(attr string, value []string) {
	currentValues := mapset.NewSet(e.GetAttributeValues(attr)...)
	newValues := mapset.NewSet(value...)

	addValues := newValues.Difference(currentValues).ToSlice()
	sort.Strings(addValues)
	deleteValues := currentValues.Difference(newValues).ToSlice()
	sort.Strings(deleteValues)

	e.AddAttributeValues(attr, addValues)
	e.DeleteAttributeValues(attr, deleteValues)
}
