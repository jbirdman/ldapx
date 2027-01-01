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
		Name:   a.Name,
		Values: append([]string(nil), a.Values...),
	}
	if a.ByteValues != nil {
		clone.ByteValues = make([][]byte, len(a.ByteValues))
		for i, value := range a.ByteValues {
			clone.ByteValues[i] = append([]byte(nil), value...)
		}
	}
	return clone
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
	if target := m.Get(to); target != nil {
		values = append([]string(nil), target.Values...)
		for _, value := range v.Values {
			found := false
			for _, existing := range values {
				if value == existing {
					found = true
					break
				}
			}
			if !found {
				values = append(values, value)
			}
		}
	}

	// Delete old attribute
	m.Delete(from)

	// Put a new attribute with copied values
	m.PutEntryAttribute(ldap.NewEntryAttribute(to, values))
}

func (m AttributeMap) AttributeExists(attr string) bool {
	_, ok := m[strings.ToLower(attr)]
	return ok
}
