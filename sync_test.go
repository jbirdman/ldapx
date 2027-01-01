package ldapx

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestEntry_SyncAttributeValues(t *testing.T) {
	entry := NewEntry("cn=test")

	entry.SyncAttributeValues("description", []string{"c", "a", "b"})

	assert.Equal(t, []string{"a", "b", "c"}, entry.GetAttributeValues("description"))
	assert.Equal(t, []AttributeChange{
		{Action: "add", Attr: "description", Value: []string{"a", "b", "c"}},
	}, entry.Changes)

	entry.ResetChanges()
	entry.SyncAttributeValues("description", []string{"c"})

	assert.Equal(t, []string{"c"}, entry.GetAttributeValues("description"))
	assert.Equal(t, []AttributeChange{
		{Action: "delete", Attr: "description", Value: []string{"a", "b"}},
	}, entry.Changes)
}

func TestEntry_SyncAttributeValuesIgnoreCaseHandlesCaseVariants(t *testing.T) {
	entry := NewEntry("cn=test")
	entry.AddAttributeValues("description", []string{"A", "a"})
	entry.ResetChanges()

	entry.SyncAttributeValuesIgnoreCase("description", []string{"b"}, true)

	assert.Equal(t, []string{"b"}, entry.GetAttributeValues("description"))
	assert.Equal(t, []AttributeChange{
		{Action: "add", Attr: "description", Value: []string{"b"}},
		{Action: "delete", Attr: "description", Value: []string{"A", "a"}},
	}, entry.Changes)
}

func TestEntry_SyncAttributeValuesIgnoreCase(t *testing.T) {
	entry := NewEntry("cn=test")
	entry.AddAttributeValues("description", []string{"A", "C"})
	entry.ResetChanges()

	entry.SyncAttributeValuesIgnoreCase("description", []string{"b", "c"}, true)

	assert.Equal(t, []string{"C", "b"}, entry.GetAttributeValues("description"))
	assert.Equal(t, []AttributeChange{
		{Action: "add", Attr: "description", Value: []string{"b"}},
		{Action: "delete", Attr: "description", Value: []string{"A"}},
	}, entry.Changes)
}
