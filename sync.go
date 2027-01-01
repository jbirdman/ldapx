package ldapx

import (
	"sort"

	mapset "github.com/deckarep/golang-set/v2"
	"github.com/jbirdman/caseinsensitiveset"
)

// SyncAttributeValues adds missing values and removes extra values from attr
// to match values, using exact comparison.
func (e *Entry) SyncAttributeValues(attr string, values []string) {
	e.SyncAttributeValuesIgnoreCase(attr, values, false)
}

// SyncAttributeValuesIgnoreCase matches attr values to values, comparing
// case-insensitively when ignoreCase is true.
func (e *Entry) SyncAttributeValuesIgnoreCase(attr string, values []string, ignoreCase bool) {
	if ignoreCase {
		e.syncAttributeValuesIgnoreCase(attr, values)
	} else {
		e.syncAttributeValuesCaseSensitive(attr, values)
	}
}

// syncAttributeValuesIgnoreCase syncs values case-insensitively.
// Differences are sorted for stable changes, and apply operations use
// case-insensitive matching so case-variant duplicates are removed.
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

// syncAttributeValuesCaseSensitive syncs values with exact comparison.
// Differences are sorted for stable changes.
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
