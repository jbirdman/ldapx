package ldapx

import (
	"encoding/base64"
	"strings"
	"testing"

	"github.com/go-ldap/ldap/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNewEntry(t *testing.T) {
	entry := NewEntry("cn=test")

	entry.AddAttributeValues("cn", []string{"test"})
	entry.AddAttributeValues("objectclass", []string{"top", "person"})

	assert.Equal(t, "cn=test", entry.DN)
	assert.Equal(t, "test", entry.GetAttributeValue("cn"))
}

func TestEntry_AddAttribute(t *testing.T) {
	entry := NewEntry("cn=test")

	entry.DN = "cn=test"
	entry.AddAttributeValues("cn", []string{"test"})

	assert.Equal(t, "test", entry.GetAttributeValue("cn"))
}

func TestEntry_ReplaceAttribute(t *testing.T) {
	entry := NewEntry("cn=test")

	entry.DN = "cn=test"
	entry.AddAttributeValues("cn", []string{"test"})
	entry.ReplaceAttributeValues("cn", []string{"test2"})

	assert.Equal(t, "test2", entry.GetAttributeValue("cn"))
}

func TestEntry_ReplaceAttributeValuesEmptyEntry(t *testing.T) {
	entry := NewEntry("cn=test")

	entry.ReplaceAttributeValues("cn", []string{"test2"})

	assert.Equal(t, "test2", entry.GetAttributeValue("cn"))
}

func TestEntry_ReplaceAttributeValuesMissingEmptyIsNoop(t *testing.T) {
	entry := NewEntry("cn=test")

	entry.ReplaceAttributeValues("description", []string{})
	entry.ReplaceAttributeValues("description", nil)

	assert.False(t, entry.AttributeExists("description"))
	assert.Equal(t, 0, len(entry.Changes))
}

func TestEntry_ReplaceAttributeValuesExistingEmptyDeletes(t *testing.T) {
	entry := NewEntry("cn=test")
	entry.Attributes.PutEntryAttribute(ldap.NewEntryAttribute("Description", []string{"old"}))
	entry.ResetChanges()

	entry.ReplaceAttributeValues("description", nil)

	assert.False(t, entry.AttributeExists("description"))
	assert.Equal(t, []AttributeChange{
		{Action: "delete", Attr: "Description"},
	}, entry.Changes)
}

func TestEntry_ReplaceAttributeIdempotent(t *testing.T) {
	entry := NewEntry("cn=test")

	entry.DN = "cn=test"
	entry.AddAttributeValues("cn", []string{"test"})
	entry.ResetChanges()
	entry.ReplaceAttributeValues("cn", []string{"test"})

	assert.Equal(t, "test", entry.GetAttributeValue("cn"))
	assert.Equal(t, 0, len(entry.Changes))
}

func TestEntry_AddAttributeValuesIdempotent(t *testing.T) {
	entry := NewEntry("cn=test")

	entry.DN = "cn=test"
	entry.AddAttributeValues("cn", []string{"test"})
	entry.ResetChanges()
	entry.AddAttributeValues("cn", []string{"test", "test1"})

	assert.Equal(t, []string{"test", "test1"}, entry.GetAttributeValues("cn"))
	assert.Equal(t, 1, len(entry.Changes))
}

func TestEntry_DeleteAttributeValuesIdempotent(t *testing.T) {
	entry := NewEntry("cn=test")

	entry.DN = "cn=test"
	entry.AddAttributeValues("cn", []string{"test"})
	entry.AddAttributeValues("attr", []string{"test1", "test2", "test3"})
	entry.ResetChanges()

	entry.DeleteAttributeValues("attr", []string{"test4"})

	assert.Equal(t, []string{"test1", "test2", "test3"}, entry.GetAttributeValues("attr"))
	assert.Equal(t, 0, len(entry.Changes))

	entry.DeleteAttributeValues("attr", []string{"test2"})

	assert.Equal(t, []string{"test1", "test3"}, entry.GetAttributeValues("attr"))
	assert.Equal(t, 1, len(entry.Changes))

	entry.DeleteAttributeValues("attr", nil)

	assert.Equal(t, []string{"test1", "test3"}, entry.GetAttributeValues("attr"))
	assert.Equal(t, 1, len(entry.Changes))

	entry.DeleteAttribute("attr")

	assert.Nil(t, entry.GetAttributeValues("attr"))
	assert.Equal(t, 2, len(entry.Changes))
}

func TestBuildAddRequestUsesCurrentAttributes(t *testing.T) {
	entry := NewEntry("cn=test")
	entry.AddAttributeValues("cn", []string{"test"})
	entry.AddAttributeValues("mail", []string{"a@example.com", "b@example.com"})
	entry.DeleteAttributeValues("mail", []string{"a@example.com"})
	entry.AddAttributeValues("description", []string{"old"})
	entry.ReplaceAttributeValues("description", []string{"new"})
	entry.AddAttributeValues("telephoneNumber", []string{"123"})
	entry.DeleteAttribute("telephoneNumber")

	req := buildAddRequest(entry)

	assert.Equal(t, "cn=test", req.DN)
	assert.Len(t, req.Attributes, 3)

	attrs := make(map[string][]string)
	for _, attr := range req.Attributes {
		attrs[attr.Type] = attr.Vals
	}
	assert.Equal(t, map[string][]string{
		"cn":          {"test"},
		"mail":        {"b@example.com"},
		"description": {"new"},
	}, attrs)
}

func TestEntry_ToLDIF(t *testing.T) {
	entry := NewEntry("cn=test,dc=example,dc=com")
	entry.AddAttributeValue("cn", "test")
	entry.AddAttributeValue("description", "plain")
	entry.AddAttributeValue("description", " leading")
	entry.AddAttributeValue("description", "trailing ")
	entry.AddAttributeValue("description", ":colon")
	entry.AddAttributeValue("description", "<less")
	entry.AddAttributeValue("description", "line1\nline2")
	entry.AddAttributeValue("description", "Example, Inc")
	entry.AddAttributeValue("description", "café")

	expected := "dn: cn=test,dc=example,dc=com\n" +
		"cn: test\n" +
		"description: plain\n" +
		"description:: IGxlYWRpbmc=\n" +
		"description:: dHJhaWxpbmcg\n" +
		"description:: OmNvbG9u\n" +
		"description:: PGxlc3M=\n" +
		"description:: bGluZTEKbGluZTI=\n" +
		"description: Example, Inc\n" +
		"description:: Y2Fmw6k=\n"

	assert.Equal(t, expected, entry.ToLDIF())
}

func TestEntry_ToLDIFEmptyAndFolded(t *testing.T) {
	entry := NewEntry("cn=café,dc=example,dc=com")
	entry.AddAttributeValue("description", "")
	entry.AddAttributeValue("description", strings.Repeat("a", 80))

	dnLine := "dn:: " + base64.StdEncoding.EncodeToString([]byte(entry.DN))
	expected := dnLine + "\n" +
		"description:\n" +
		"description: " + strings.Repeat("a", 63) + "\n" +
		" " + strings.Repeat("a", 17) + "\n"

	assert.Equal(t, expected, entry.ToLDIF())
}

func TestEntry_Clone(t *testing.T) {
	ldapAttr := ldap.NewEntryAttribute("cn", []string{"test"})
	entry := NewEntryFromLdapEntry(&ldap.Entry{DN: "cn=test", Attributes: []*ldap.EntryAttribute{ldapAttr}})
	entry.AddAttributeValue("description", "original")
	entry.committed = true

	clone := entry.Clone()

	assert.Equal(t, entry.DN, clone.DN)
	assert.Equal(t, entry.ChangeType, clone.ChangeType)
	assert.Equal(t, entry.Changes, clone.Changes)
	assert.False(t, clone.committed)
	assert.Equal(t, []string{"test"}, clone.GetAttributeValues("cn"))

	clone.AddAttributeValue("cn", "other")
	clone.Changes[0].Value[0] = "changed"

	assert.Equal(t, []string{"test"}, entry.GetAttributeValues("cn"))
	assert.Equal(t, []string{"original"}, entry.Changes[0].Value)
	assert.Equal(t, []string{"test"}, entry.originalAttributes.Get("cn").Values)
	assert.Equal(t, []string{"test"}, clone.originalAttributes.Get("cn").Values)
}

func TestEntry_ClonePreservesNilChanges(t *testing.T) {
	entry := NewEntryFromLdapEntry(&ldap.Entry{
		DN:         "cn=test",
		Attributes: []*ldap.EntryAttribute{ldap.NewEntryAttribute("cn", []string{"test"})},
	})
	require.Nil(t, entry.Changes)

	clone := entry.Clone()

	assert.Nil(t, clone.Changes)
}

func TestEntry_AttributeCopiesAreIndependent(t *testing.T) {
	ldapAttr := ldap.NewEntryAttribute("cn", []string{"test"})
	entry := NewEntryFromLdapEntry(&ldap.Entry{DN: "cn=test", Attributes: []*ldap.EntryAttribute{ldapAttr}})
	ldapAttr.Values[0] = "changed"

	assert.Equal(t, "test", entry.GetAttributeValue("cn"))

	values := entry.GetAttributeValues("cn")
	values[0] = "changed"
	assert.Equal(t, "test", entry.GetAttributeValue("cn"))

	attr := entry.Attributes.Get("cn")
	attr.Values[0] = "changed"
	assert.Equal(t, "test", entry.GetAttributeValue("cn"))

	entry.AddAttributeValue("cn", "other")
	assert.Equal(t, []string{"test"}, entry.originalAttributes.Get("cn").Values)

	changeValues := []string{"one", "two"}
	entry.AddAttributeChange("add", "cn", changeValues)
	changeValues[0] = "changed"
	assert.Equal(t, []string{"one", "two"}, entry.Changes[len(entry.Changes)-1].Value)

	replaceValues := []string{"replacement"}
	entry.ReplaceAttributeValues("cn", replaceValues)
	replaceValues[0] = "changed"
	assert.Equal(t, []string{"replacement"}, entry.GetAttributeValues("cn"))
	assert.Equal(t, []string{"replacement"}, entry.Changes[len(entry.Changes)-1].Value)
}

func TestEntry_AddAttributeValuesMissingDeduplicatesAndCopies(t *testing.T) {
	entry := NewEntry("cn=test")
	input := []string{"Test", "test", "other"}

	entry.AddAttributeValuesIgnoreCase("cn", input, true)
	input[0] = "changed"

	assert.Equal(t, []string{"Test", "other"}, entry.GetAttributeValues("cn"))
	assert.Equal(t, []AttributeChange{
		{Action: "add", Attr: "cn", Value: []string{"Test", "other"}},
	}, entry.Changes)
}

func TestEntry_RenameAttribute(t *testing.T) {
	entry := NewEntry("cn=test")
	entry.AddAttributeValues("cn", []string{"test"})
	entry.AddAttributeValues("description", []string{"one", "two"})
	entry.ResetChanges()

	entry.RenameAttribute("description", "title")

	assert.Nil(t, entry.GetAttributeValues("description"))
	assert.Equal(t, []string{"one", "two"}, entry.GetAttributeValues("title"))
	assert.Equal(t, []AttributeChange{
		{Action: "add", Attr: "title", Value: []string{"one", "two"}},
		{Action: "delete", Attr: "description"},
	}, entry.Changes)

	entry.RenameAttribute("description", "title")
	assert.Equal(t, 2, len(entry.Changes))
}

func TestEntry_RenameAttributeMergesTarget(t *testing.T) {
	entry := NewEntry("cn=test")
	entry.AddAttributeValues("title", []string{"existing"})
	entry.AddAttributeValues("description", []string{"new", "existing"})
	entry.ResetChanges()

	entry.RenameAttribute("description", "title")

	assert.Nil(t, entry.GetAttributeValues("description"))
	assert.Equal(t, []string{"existing", "new"}, entry.GetAttributeValues("title"))
	assert.Equal(t, []AttributeChange{
		{Action: "add", Attr: "title", Value: []string{"new"}},
		{Action: "delete", Attr: "description"},
	}, entry.Changes)
}

func TestAttributeMap_RenameCopiesAttribute(t *testing.T) {
	original := ldap.NewEntryAttribute("description", []string{"one"})
	m := NewAttributeMap()
	m.PutEntryAttribute(original)

	m.Rename("description", "title")

	assert.Equal(t, "description", original.Name)
	assert.Equal(t, []string{"one"}, original.Values)
	renamed := m.Get("title")
	if assert.NotNil(t, renamed) {
		assert.Equal(t, "title", renamed.Name)
		renamed.Values[0] = "changed"
		assert.Equal(t, []string{"one"}, original.Values)
	}
}

func TestEntry_BinaryAttributeValuesPreserved(t *testing.T) {
	entry := NewEntry("cn=test")
	entry.Attributes.PutEntryAttribute(&ldap.EntryAttribute{
		Name:       "jpegPhoto",
		Values:     []string{"\x80\x00", "\x81\x01"},
		ByteValues: [][]byte{{0x80, 0x00}, {0x81, 0x01}},
	})
	entry.ResetChanges()

	entry.AddAttributeValue("jpegPhoto", "\x02\x03")
	attr := entry.Attributes.Get("jpegPhoto")
	if assert.NotNil(t, attr) {
		assert.Equal(t, [][]byte{{0x80, 0x00}, {0x81, 0x01}, {0x02, 0x03}}, attr.ByteValues)
	}

	entry.DeleteAttributeValue("jpegPhoto", "\x80\x00")
	attr = entry.Attributes.Get("jpegPhoto")
	if assert.NotNil(t, attr) {
		assert.Equal(t, [][]byte{{0x81, 0x01}, {0x02, 0x03}}, attr.ByteValues)
	}

	entry.RenameAttribute("jpegPhoto", "photo")
	renamed := entry.Attributes.Get("photo")
	if assert.NotNil(t, renamed) {
		assert.Equal(t, [][]byte{{0x81, 0x01}, {0x02, 0x03}}, renamed.ByteValues)
	}
}

func TestEntry_AttributeMetadataPreserved(t *testing.T) {
	entry := NewEntry("cn=test")
	entry.Attributes.PutEntryAttribute(ldap.NewEntryAttribute("CN;lang-en", []string{"one", "two"}))

	entry.DeleteAttributeValues("cn;lang-en", []string{"one"})

	attr := entry.Attributes.Get("cn;lang-en")
	if assert.NotNil(t, attr) {
		assert.Equal(t, "CN;lang-en", attr.Name)
		assert.Equal(t, []string{"two"}, attr.Values)
	}
	assert.Equal(t, "CN;lang-en", entry.Changes[0].Attr)

	entry.ReplaceAttributeValues("cn;lang-en", []string{"new"})
	attr = entry.Attributes.Get("cn;lang-en")
	if assert.NotNil(t, attr) {
		assert.Equal(t, "CN;lang-en", attr.Name)
	}
	assert.Equal(t, "CN;lang-en", entry.Changes[1].Attr)

	entry.DeleteAttribute("cn;lang-en")
	assert.Equal(t, "CN;lang-en", entry.Changes[2].Attr)
}

func TestAttributeMapPutNil(t *testing.T) {
	m := NewAttributeMap()

	m.Put("cn", nil)
	assert.False(t, m.AttributeExists("cn"))
	assert.Empty(t, m.AttributeNames())

	m.PutEntryAttribute(ldap.NewEntryAttribute("cn", []string{"test"}))
	m.Put("cn", nil)
	attr := m.Get("cn")
	if assert.NotNil(t, attr) {
		assert.Equal(t, []string{"test"}, attr.Values)
	}
}

func TestEntry_AddAttributePreservesMetadataInChange(t *testing.T) {
	entry := NewEntry("cn=test")
	entry.Attributes.PutEntryAttribute(ldap.NewEntryAttribute("CN;lang-en", []string{"one"}))
	entry.ResetChanges()

	entry.AddAttributeValues("cn;lang-en", []string{"two"})

	assert.Equal(t, "CN;lang-en", entry.Changes[0].Attr)
	assert.Equal(t, []string{"one", "two"}, entry.GetAttributeValues("cn;lang-en"))
}

func TestEntry_DeleteAttributeIdempotent(t *testing.T) {
	entry := NewEntry("cn=test")
	entry.AddAttributeValues("cn", []string{"test"})
	entry.ResetChanges()

	entry.DeleteAttribute("missing")
	assert.Equal(t, 0, len(entry.Changes))

	entry.DeleteAttribute("cn")
	assert.Nil(t, entry.GetAttributeValues("cn"))
	assert.Equal(t, 1, len(entry.Changes))

	entry.DeleteAttribute("cn")
	assert.Nil(t, entry.GetAttributeValues("cn"))
	assert.Equal(t, 1, len(entry.Changes))
}
