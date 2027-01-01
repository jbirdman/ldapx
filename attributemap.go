package ldapx

import (
	"strings"

	"github.com/go-ldap/ldap/v3"
)

// AttributeMap is a map of attributes.
type AttributeMap map[string]*ldap.EntryAttribute

// NewAttributeMap creates a new AttributeMap.
func NewAttributeMap() AttributeMap {
	return make(AttributeMap)
}

// AttributeNames returns the names of the attributes in the map.
func (m AttributeMap) AttributeNames() []string {
	names := make([]string, 0, len(m))
	for _, a := range m {
		names = append(names, a.Name)
	}
	return names
}

// Get returns a copy of the attribute with the given name.
func (m AttributeMap) Get(attr string) *ldap.EntryAttribute {
	return cloneEntryAttribute(m[strings.ToLower(attr)])
}

// Put adds a copy of the attribute to the map.
func (m AttributeMap) Put(attr string, value *ldap.EntryAttribute) {
	if value == nil {
		return
	}
	m[strings.ToLower(attr)] = cloneEntryAttribute(value)
}

// PutEntryAttribute adds a copy of the attribute from the given LDAP entry to the map
func (m AttributeMap) PutEntryAttribute(value *ldap.EntryAttribute) {
	if value == nil {
		return
	}
	m[strings.ToLower(value.Name)] = cloneEntryAttribute(value)
}

func cloneEntryAttribute(a *ldap.EntryAttribute) *ldap.EntryAttribute {
	if a == nil {
		return nil
	}

	clone := &ldap.EntryAttribute{
		Name:       a.Name,
		Values:     append([]string(nil), a.Values...),
		ByteValues: copyByteValues(a.ByteValues),
	}
	return clone
}

func copyByteValues(values [][]byte) [][]byte {
	if values == nil {
		return nil
	}
	cloned := make([][]byte, len(values))
	for i, value := range values {
		cloned[i] = append([]byte(nil), value...)
	}
	return cloned
}

func attributeByteValues(a *ldap.EntryAttribute) [][]byte {
	if len(a.ByteValues) == len(a.Values) {
		return copyByteValues(a.ByteValues)
	}
	values := make([][]byte, len(a.Values))
	for i, value := range a.Values {
		values[i] = []byte(value)
	}
	return values
}

// Delete removes the attribute with the given name from the map.
func (m AttributeMap) Delete(attr string) {
	delete(m, strings.ToLower(attr))
}

// Rename renames the attribute with the given name to the new name.
func (m AttributeMap) Rename(from, to string) {
	// If the names are the same, do nothing
	if strings.EqualFold(from, to) {
		return
	}

	// Get the attribute
	v := m.Get(from)

	// If it doesn't exist, do nothing
	if v == nil {
		return
	}

	// Build the values, merging with an existing target attribute
	values := append([]string(nil), v.Values...)
	byteValues := attributeByteValues(v)
	if target := m.Get(to); target != nil {
		values = append([]string(nil), target.Values...)
		byteValues = attributeByteValues(target)
		sourceBytes := attributeByteValues(v)
		for i, value := range v.Values {
			found := false
			for _, existing := range values {
				if value == existing {
					found = true
					break
				}
			}
			if !found {
				values = append(values, value)
				byteValues = append(byteValues, sourceBytes[i])
			}
		}
	}

	// Delete old attribute
	m.Delete(from)

	// Put a new attribute with copied values
	m.PutEntryAttribute(&ldap.EntryAttribute{Name: to, Values: values, ByteValues: byteValues})
}

func (m AttributeMap) AttributeExists(attr string) bool {
	_, ok := m[strings.ToLower(attr)]
	return ok
}
