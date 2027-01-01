package ldapx

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/go-ldap/ldap/v3"
)

const (
	ChangeAdd    = "add"    // ChangeAdd is the change type for adding an entry
	ChangeUpdate = "update" // ChangeUpdate is the change type for updating an entry
	ChangeDelete = "delete" // ChangeDelete is the change type for deleting an entry
)

// Entry represents an LDAP entry
type Entry struct {
	DN                 string            `json:"dn"`                   // DN is the distinguished name of the entry
	ChangeType         string            `json:"change_type"`          // ChangeType is the type of change to be applied to the entry
	Attributes         AttributeMap      `json:"attributes,omitempty"` // Attributes is a map of attribute name to attribute; direct writes do not record changes, use Entry methods
	Changes            []AttributeChange `json:"changes,omitempty"`    // Changes is a list of changes to be applied to the entry
	committed          bool              // committed is true if the entry has been committed to the server
	attempted          bool              // attempted is true if an update has been sent to the server
	originalAttributes AttributeMap      // originalAttributes is a copy of the attributes when the entry was created
}

var _ MutableEntry = &Entry{}

// MutableEntry is an interface for an entry that can be modified
type MutableEntry interface {
	AddAttributeValueIgnoreCase(attr string, value string, ignoreCase bool)        // AddAttributeValueIgnoreCase adds a value to an attribute, ignoring case if ignoreCase is true
	AddAttributeValuesIgnoreCase(attr string, value []string, ignoreCase bool)     // AddAttributeValuesIgnoreCase adds values to an attribute, ignoring case if ignoreCase is true
	AddAttributeValue(attr string, value string)                                   // AddAttributeValue adds a value to an attribute
	AddAttributeValues(attr string, value []string)                                // AddAttributeValues adds values to an attribute
	ReplaceAttributeValueIgnoreCase(attr string, value string, ignoreCase bool)    // ReplaceAttributeValueIgnoreCase replaces an attribute value, ignoring case if ignoreCase is true
	ReplaceAttributeValuesIgnoreCase(attr string, value []string, ignoreCase bool) // ReplaceAttributeValuesIgnoreCase replaces attribute values, ignoring case if ignoreCase is true
	ReplaceAttributeValue(attr string, value string)                               // ReplaceAttributeValue replaces an attribute value
	ReplaceAttributeValues(attr string, value []string)                            // ReplaceAttributeValues replaces attribute values
	DeleteAttributeValueIgnoreCase(attr string, value string, ignoreCase bool)     // DeleteAttributeValueIgnoreCase deletes an attribute value, ignoring case if ignoreCase is true
	DeleteAttributeValuesIgnoreCase(attr string, value []string, ignoreCase bool)  // DeleteAttributeValuesIgnoreCase deletes attribute values, ignoring case if ignoreCase is true
	DeleteAttributeValue(attr string, value string)                                // DeleteAttributeValue deletes an attribute value
	DeleteAttributeValues(attr string, value []string)                             // DeleteAttributeValues deletes attribute values
	DeleteAttribute(attr string)                                                   // DeleteAttribute deletes an attribute
	SyncAttributeValues(attr string, value []string)                               // SyncAttributeValues syncs an attribute with the given values
	SyncAttributeValuesIgnoreCase(attr string, value []string, ignoreCase bool)    // SyncAttributeValuesIgnoreCase syncs an attribute with the given values, ignoring case if ignoreCase is true
	Update(conn *Conn) error                                                       // Update updates the entry on the server
	Changed() bool                                                                 // Changed returns true if the entry has been changed
}

// AttributeChange represents a change to an attribute
type AttributeChange struct {
	Action string
	Attr   string
	Value  []string
}

// convert string slice to an interface slice

// NewEntry creates a new entry with the given DN
func NewEntry(dn string) *Entry {
	return &Entry{
		DN:                 dn,
		Attributes:         NewAttributeMap(),
		originalAttributes: NewAttributeMap(),
		ChangeType:         ChangeAdd,
	}
}

// NewEntryFromLdapEntry creates a new entry from a ldap entry
func NewEntryFromLdapEntry(entry *ldap.Entry) *Entry {
	e := NewEntry("")

	if entry != nil {
		e.DN = entry.DN
		e.ChangeType = ChangeUpdate

		// Copy in the attributes from the ldap entry
		for _, a := range entry.Attributes {
			e.Attributes.PutEntryAttribute(a)
			e.originalAttributes.PutEntryAttribute(a)
		}
	}

	return e
}

// ToLdapEntry converts the ldapx entry to a ldap entry
func (e *Entry) ToLdapEntry() *ldap.Entry {
	// Copy the attributes to a map
	attrs := make(map[string][]string)

	// Copy in the attributes from the ldap entry
	for _, k := range e.AttributeNames() {
		attrs[k] = e.GetAttributeValues(k)
	}

	// Create the ldap entry
	return ldap.NewEntry(e.DN, attrs)
}

func (e *Entry) Print() {
	// Print the entry
	e.ToLdapEntry().Print()
}

// PrettyPrint prints the entry with the given indent
func (e *Entry) PrettyPrint(indent int) {
	// Print the entry
	e.ToLdapEntry().PrettyPrint(indent)
}

// AttributeNames returns the names of the attributes
func (e *Entry) AttributeNames() []string {
	// Return the attribute names
	return e.Attributes.AttributeNames()
}

// ToLDIF converts the entry to LDIF
func (e *Entry) ToLDIF() string {
	// Create a string builder
	var b strings.Builder
	writeLDIFLine(&b, "dn", e.DN)

	// Sort the attributes
	keys := e.AttributeNames()
	sort.Strings(keys)

	// Print the attributes
	for _, k := range keys {
		for _, v := range e.Attributes.Get(k).Values {
			writeLDIFLine(&b, k, v)
		}
	}

	// Return the string
	return b.String()
}

func writeLDIFLine(b *strings.Builder, attr, value string) {
	var line string
	switch {
	case needsLDIFBase64(value):
		line = fmt.Sprintf("%s:: %s", attr, base64.StdEncoding.EncodeToString([]byte(value)))
	case value == "":
		line = attr + ":"
	default:
		line = fmt.Sprintf("%s: %s", attr, value)
	}
	writeFoldedLDIFLine(b, line)
}

func writeFoldedLDIFLine(b *strings.Builder, line string) {
	const maxLineLength = 76

	first := true
	for len(line) > 0 {
		width := maxLineLength
		if !first {
			b.WriteByte(' ')
			width--
		}
		if len(line) < width {
			width = len(line)
		}
		b.WriteString(line[:width])
		line = line[width:]
		if len(line) > 0 {
			b.WriteByte('\n')
		}
		first = false
	}
	b.WriteByte('\n')
}

func needsLDIFBase64(value string) bool {
	if value == "" {
		return false
	}
	if value[0] == ' ' || value[0] == ':' || value[0] == '<' || value[len(value)-1] == ' ' {
		return true
	}
	for i := 0; i < len(value); i++ {
		if value[i] < 0x20 || value[i] > 0x7e {
			return true
		}
	}
	return false
}

func (e *Entry) Changed() bool {
	// Check if the entry has changed
	return len(e.Changes) > 0
}

func (e *Entry) ResetChanges() {
	// Reset the changes
	e.Changes = nil
}

func (e *Entry) AttributeExists(attr string) bool {
	// Check if the attribute exists
	return e.Attributes.AttributeExists(attr)
}

func (e *Entry) GetAttributeValues(attribute string) []string {
	// Get the attribute values
	v := e.Attributes.Get(attribute)
	if v == nil {
		return nil
	}
	return append([]string(nil), v.Values...)
}

func (e *Entry) GetAttributeValue(attribute string) string {
	// Get the attribute value
	values := e.GetAttributeValues(attribute)
	if len(values) == 0 {
		return ""
	}
	return values[0]
}

func (e *Entry) AddAttributeChange(action string, attr string, value []string) {
	// Add the attribute change
	e.Changes = append(e.Changes, AttributeChange{Action: action, Attr: attr, Value: append([]string(nil), value...)})
}

// Update applies the entry change to the server.
// On a retry after an ambiguous failure, LDAP results that mean the desired
// state already exists are treated as success. This does not compare server state.
func (e *Entry) Update(conn *Conn) error {
	switch e.ChangeType {
	case ChangeAdd, ChangeUpdate, ChangeDelete:
	default:
		return fmt.Errorf("unsupported change type: %s", e.ChangeType)
	}

	if e.committed {
		if !e.Changed() {
			return nil
		}
		return errors.New("entry can only be updated once")
	}

	// Update the entry
	if !e.Changed() && e.ChangeType != ChangeDelete {
		return nil
	}

	var err error
	switch e.ChangeType {
	case ChangeAdd:
		// Add the entry
		err = e.runUpdate(func() error {
			return conn.Add(buildAddRequest(e))
		})
	case ChangeUpdate:
		// Modify the entry
		request, buildErr := buildModifyRequest(e.DN, e.Changes)
		if buildErr != nil {
			return buildErr
		}
		err = e.runUpdate(func() error {
			return conn.Modify(request)
		})
	case ChangeDelete:
		// Delete the entry
		err = e.runUpdate(func() error {
			return conn.Del(buildDelRequest(e.DN))
		})
	}
	if err != nil {
		return err
	}

	e.committed = true
	e.ResetChanges()
	return nil
}

func (e *Entry) runUpdate(f func() error) error {
	retry := e.attempted
	e.attempted = true
	err := f()
	if err != nil && retry && updateAlreadyApplied(e.ChangeType, err) {
		return nil
	}
	return err
}

func updateAlreadyApplied(changeType string, err error) bool {
	switch changeType {
	case ChangeAdd:
		return ldap.IsErrorWithCode(err, ldap.LDAPResultEntryAlreadyExists)
	case ChangeUpdate:
		return ldap.IsErrorWithCode(err, ldap.LDAPResultAttributeOrValueExists) ||
			ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchAttribute)
	case ChangeDelete:
		return ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchObject)
	}
	return false
}

func (e *Entry) Clone() *Entry {
	// Clone the entry
	dest := &Entry{
		DN:                 e.DN,
		ChangeType:         e.ChangeType,
		Attributes:         NewAttributeMap(),
		originalAttributes: NewAttributeMap(),
	}

	for _, a := range e.AttributeNames() {
		dest.Attributes.PutEntryAttribute(e.Attributes.Get(a))
	}
	if e.Changes != nil {
		dest.Changes = make([]AttributeChange, len(e.Changes))
		for i, change := range e.Changes {
			dest.Changes[i] = AttributeChange{
				Action: change.Action,
				Attr:   change.Attr,
				Value:  append([]string(nil), change.Value...),
			}
		}
	}
	for _, a := range e.originalAttributes.AttributeNames() {
		dest.originalAttributes.PutEntryAttribute(e.originalAttributes.Get(a))
	}

	return dest
}

// buildAddRequest builds an add request from the current attributes
func buildAddRequest(e *Entry) *ldap.AddRequest {
	// Build the add request
	r := NewAddRequest(e.DN, nil)

	// Add the attributes in a stable order
	names := e.AttributeNames()
	sort.Strings(names)
	for _, name := range names {
		values := e.GetAttributeValues(name)
		if len(values) == 0 {
			continue
		}
		r.Attribute(name, values)
	}

	return r
}

// buildModifyRequest builds a modify request from the changes
func buildModifyRequest(dn string, changes []AttributeChange) (*ldap.ModifyRequest, error) {
	if len(changes) == 0 {
		return nil, fmt.Errorf("modify request has no changes")
	}

	r := NewModifyRequest(dn, nil)
	for _, change := range changes {
		switch change.Action {
		case "add":
			r.Add(change.Attr, change.Value)
		case "replace":
			r.Replace(change.Attr, change.Value)
		case "delete":
			r.Delete(change.Attr, change.Value)
		default:
			return nil, fmt.Errorf("unsupported change action: %s", change.Action)
		}
	}

	return r, nil
}

// buildDelRequest builds a delete request
func buildDelRequest(dn string) *ldap.DelRequest {
	return NewDelRequest(dn, nil)
}

// RenameAttribute renames an attribute
func (e *Entry) RenameAttribute(from, to string) {
	if strings.EqualFold(from, to) || !e.AttributeExists(from) {
		return
	}
	values := append([]string(nil), e.GetAttributeValues(from)...)
	if len(values) > 0 {
		e.AddAttributeValues(to, values)
	}
	e.DeleteAttribute(from)
}

// ToJSON returns the entry as a JSON string
func (e *Entry) ToJSON() string {
	b, err := json.Marshal(e)
	if err != nil {
		panic(err)
	}
	return string(b)
}
