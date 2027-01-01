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
	ChangeAdd    = "add"    // ChangeAdd adds a new entry.
	ChangeUpdate = "update" // ChangeUpdate modifies an existing entry.
	ChangeDelete = "delete" // ChangeDelete deletes an existing entry.
)

// Entry represents an LDAP entry and its pending changes.
// Changes are tracked by Entry methods; direct writes to Attributes do not
// update Changes.
type Entry struct {
	DN                 string            `json:"dn"`                   // DN is the distinguished name of the entry
	ChangeType         string            `json:"change_type"`          // ChangeType is the type of change to apply
	Attributes         AttributeMap      `json:"attributes,omitempty"` // Attributes holds current values; direct writes are not tracked
	Changes            []AttributeChange `json:"changes,omitempty"`    // Changes lists pending attribute changes
	committed          bool              // committed is true after a successful server update
	attempted          bool              // attempted is true after an update has been sent
	originalAttributes AttributeMap      // originalAttributes snapshots attributes at creation
}

var _ MutableEntry = &Entry{}

// MutableEntry is an interface for an entry that can be modified.
type MutableEntry interface {
	AddAttributeValueIgnoreCase(attr string, value string, ignoreCase bool)        // add one value, optionally ignoring case
	AddAttributeValuesIgnoreCase(attr string, value []string, ignoreCase bool)     // add missing values, optionally ignoring case
	AddAttributeValue(attr string, value string)                                   // add one value using exact comparison
	AddAttributeValues(attr string, value []string)                                // add missing values using exact comparison
	ReplaceAttributeValueIgnoreCase(attr string, value string, ignoreCase bool)    // replace with one value, optionally ignoring case
	ReplaceAttributeValuesIgnoreCase(attr string, value []string, ignoreCase bool) // replace values, optionally ignoring case
	ReplaceAttributeValue(attr string, value string)                               // replace with one value using exact comparison
	ReplaceAttributeValues(attr string, value []string)                            // replace values using exact comparison
	DeleteAttributeValueIgnoreCase(attr string, value string, ignoreCase bool)     // delete one value, optionally ignoring case
	DeleteAttributeValuesIgnoreCase(attr string, value []string, ignoreCase bool)  // delete values, optionally ignoring case
	DeleteAttributeValue(attr string, value string)                                // delete one value using exact comparison
	DeleteAttributeValues(attr string, value []string)                             // delete values using exact comparison
	DeleteAttribute(attr string)                                                   // delete an attribute
	SyncAttributeValues(attr string, value []string)                               // sync values using exact comparison
	SyncAttributeValuesIgnoreCase(attr string, value []string, ignoreCase bool)    // sync values, optionally ignoring case
	Update(conn *Conn) error                                                       // apply pending changes to the server
	Changed() bool                                                                 // report whether pending changes exist
}

// AttributeChange represents one attribute change for an update request.
type AttributeChange struct {
	Action string   // Action is "add", "replace", or "delete".
	Attr   string   // Attr is the attribute description.
	Value  []string // Value holds values for the change; nil means the whole attribute.
}

// NewEntry creates an add entry with the given DN and empty attributes.
func NewEntry(dn string) *Entry {
	return &Entry{
		DN:                 dn,
		Attributes:         NewAttributeMap(),
		originalAttributes: NewAttributeMap(),
		ChangeType:         ChangeAdd,
	}
}

// NewEntryFromLdapEntry creates an update entry from a server entry.
// Attributes and originalAttributes receive independent copies.
// A nil ldap entry returns an empty add entry.
func NewEntryFromLdapEntry(entry *ldap.Entry) *Entry {
	e := NewEntry("")

	if entry != nil {
		e.DN = entry.DN
		e.ChangeType = ChangeUpdate

		for _, a := range entry.Attributes {
			e.Attributes.PutEntryAttribute(a)
			e.originalAttributes.PutEntryAttribute(a)
		}
	}

	return e
}

// ToLdapEntry converts the entry to a go-ldap Entry with copied values.
func (e *Entry) ToLdapEntry() *ldap.Entry {
	attrs := make(map[string][]string)
	for _, k := range e.AttributeNames() {
		attrs[k] = e.GetAttributeValues(k)
	}
	return ldap.NewEntry(e.DN, attrs)
}

// Print prints the entry using go-ldap's formatting.
func (e *Entry) Print() {
	e.ToLdapEntry().Print()
}

// PrettyPrint prints the entry with the given indent.
func (e *Entry) PrettyPrint(indent int) {
	e.ToLdapEntry().PrettyPrint(indent)
}

// AttributeNames returns the names of the entry's attributes.
func (e *Entry) AttributeNames() []string {
	return e.Attributes.AttributeNames()
}

// ToLDIF converts the entry to RFC 2849 LDIF text.
// It sorts attribute names, base64-encodes unsafe values, and folds lines at
// 76 octets.
func (e *Entry) ToLDIF() string {
	var b strings.Builder
	writeLDIFLine(&b, "dn", e.DN)

	keys := e.AttributeNames()
	sort.Strings(keys)

	for _, k := range keys {
		for _, v := range e.Attributes.Get(k).Values {
			writeLDIFLine(&b, k, v)
		}
	}

	return b.String()
}

// writeLDIFLine writes one attribute line with base64 encoding when needed.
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

// writeFoldedLDIFLine appends line with continuation lines that start with
// one space. First lines hold up to 76 octets; continuation lines hold up to
// 75 content octets plus the leading space.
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

// needsLDIFBase64 reports whether value needs base64 encoding in LDIF.
// It detects control bytes, non-ASCII bytes, leading space/colon/less-than,
// and trailing space.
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

// Changed reports whether the entry has pending tracked changes.
// Direct writes to Attributes do not set this flag.
func (e *Entry) Changed() bool {
	return len(e.Changes) > 0
}

// ResetChanges clears pending changes. It does not clear committed state.
func (e *Entry) ResetChanges() {
	e.Changes = nil
}

// AttributeExists reports whether attr is present on the entry.
func (e *Entry) AttributeExists(attr string) bool {
	return e.Attributes.AttributeExists(attr)
}

// GetAttributeValues returns a copy of the values for attribute.
// It returns nil when the attribute does not exist.
func (e *Entry) GetAttributeValues(attribute string) []string {
	v := e.Attributes.Get(attribute)
	if v == nil {
		return nil
	}
	return append([]string(nil), v.Values...)
}

// GetAttributeValue returns the first value of attribute, or "" when empty.
func (e *Entry) GetAttributeValue(attribute string) string {
	values := e.GetAttributeValues(attribute)
	if len(values) == 0 {
		return ""
	}
	return values[0]
}

// AddAttributeChange appends a change with a copied value slice.
// action must be "add", "replace", or "delete" when Update builds a modify
// request; invalid actions cause Update to return an error.
func (e *Entry) AddAttributeChange(action string, attr string, value []string) {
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

// runUpdate sends one update attempt and marks it as attempted.
// On a retry, it converts an already-applied LDAP result into success.
func (e *Entry) runUpdate(f func() error) error {
	retry := e.attempted
	e.attempted = true
	err := f()
	if err != nil && retry && updateAlreadyApplied(e.ChangeType, err) {
		return nil
	}
	return err
}

// updateAlreadyApplied reports whether err means an earlier retried update
// already reached the desired state.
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

// Clone returns an independent copy of the entry.
// The clone starts uncommitted and un-attempted, preserves nil Changes as
// nil, and copies attributes and changes deeply.
func (e *Entry) Clone() *Entry {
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

// buildAddRequest builds an add request from the entry's current attributes
// in sorted attribute order. Empty attributes are skipped.
func buildAddRequest(e *Entry) *ldap.AddRequest {
	r := NewAddRequest(e.DN, nil)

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

// buildModifyRequest builds a modify request from changes.
// It returns an error for zero changes or an unsupported action.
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

// buildDelRequest builds a delete request for dn.
func buildDelRequest(dn string) *ldap.DelRequest {
	return NewDelRequest(dn, nil)
}

// RenameAttribute moves values from from to to and records add/delete changes.
// An existing target attribute keeps its values and receives missing source
// values. Renaming an equal name or a missing attribute is a no-op.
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

// ToJSON returns the entry as JSON. It panics if JSON marshaling fails.
func (e *Entry) ToJSON() string {
	b, err := json.Marshal(e)
	if err != nil {
		panic(err)
	}
	return string(b)
}
