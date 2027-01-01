package ldapx

import (
	"strings"

	"github.com/go-ldap/ldap/v3"
)

// AttributeMap maps lowercase attribute names to LDAP entry attributes.
// Reads and writes copy attribute data to prevent callers from changing
// stored values without recording an Entry change.
type AttributeMap map[string]*ldap.EntryAttribute

// NewAttributeMap creates an empty AttributeMap.
func NewAttributeMap() AttributeMap {
	return make(AttributeMap)
}

// AttributeNames returns the names of the attributes in the map.
// Map iteration order is not defined.
func (m AttributeMap) AttributeNames() []string {
	names := make([]string, 0, len(m))
	for _, a := range m {
		names = append(names, a.Name)
	}
	return names
}

// Get returns a deep copy of the attribute with the given name, or nil.
func (m AttributeMap) Get(attr string) *ldap.EntryAttribute {
	return cloneEntryAttribute(m[strings.ToLower(attr)])
}

// Put stores a deep copy of value under the lowercase attr key.
// A nil value is ignored.
func (m AttributeMap) Put(attr string, value *ldap.EntryAttribute) {
	if value == nil {
		return
	}
	m[strings.ToLower(attr)] = cloneEntryAttribute(value)
}

// PutEntryAttribute stores a deep copy of value under its lowercase Name.
// A nil value is ignored.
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

// copyByteValues returns a deep copy of [][]byte values.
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

// attributeByteValues returns raw bytes aligned with a.Values.
// It falls back to converting Values when ByteValues are absent or misaligned.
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

// Rename moves values from the from attribute to the to attribute.
// It preserves Name case and ByteValues. When to already exists, it merges
// source values that are not already present. Map-level changes do not
// create Entry changes; use Entry.RenameAttribute when change tracking is needed.
func (m AttributeMap) Rename(from, to string) {
	if strings.EqualFold(from, to) {
		return
	}

	v := m.Get(from)
	if v == nil {
		return
	}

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

	m.Delete(from)
	m.PutEntryAttribute(&ldap.EntryAttribute{Name: to, Values: values, ByteValues: byteValues})
}

// AttributeExists reports whether the map has an attribute with the given name.
func (m AttributeMap) AttributeExists(attr string) bool {
	_, ok := m[strings.ToLower(attr)]
	return ok
}
