package ldapx

import (
	"fmt"
	"strings"

	"github.com/go-ldap/ldap/v3"
)

// Lookup searches for the entry at dn.
// It returns an LDAP no-such-object error when the search succeeds with no
// entries.
func (c *Conn) Lookup(dn string) (*Entry, error) {
	result, err := c.Search(NewSearchRequest(dn, ldap.ScopeBaseObject, ldap.DerefAlways, 1, 0, false, "(objectclass=*)", nil, nil))
	if err != nil {
		return nil, err
	}
	if result == nil || len(result.Entries) == 0 {
		return nil, ldap.NewError(ldap.LDAPResultNoSuchObject, fmt.Errorf("entry not found: %s", dn))
	}

	return NewEntryFromLdapEntry(result.Entries[0]), nil
}

// LookupOrNew returns the entry at dn when it exists.
// It returns a new add entry when Lookup reports no-such-object.
func (c *Conn) LookupOrNew(dn string) (*Entry, error) {
	entry, err := c.Lookup(dn)
	if err != nil {
		if !ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchObject) {
			return nil, err
		}
		entry = NewEntry(dn)
	}
	return entry, nil
}

// FindEntry searches under dn and returns the single matching entry.
func (c *Conn) FindEntry(dn string, filter string, attributes []string) (*Entry, error) {
	return FindEntry(c, dn, filter, attributes)
}

// FindEntry searches under dn using conn and returns the single matching entry.
// It returns nil, nil when no entry matches, and an error when multiple
// entries match.
func FindEntry(conn *Conn, dn string, filter string, attributes []string) (*Entry, error) {
	result, err := conn.QuickSearch(dn, filter, attributes)
	if err != nil {
		return nil, err
	}
	if result == nil {
		return nil, fmt.Errorf("search returned nil result")
	}

	if len(result.Entries) == 0 {
		return nil, nil
	}
	if len(result.Entries) > 1 {
		return nil, fmt.Errorf("multiple entries matched")
	}

	return NewEntryFromLdapEntry(result.Entries[0]), nil
}

// QuickSearch searches the whole subtree under dn with filter and attributes.
func (c *Conn) QuickSearch(dn string, filter string, attributes []string) (*ldap.SearchResult, error) {
	return c.Search(NewSearchRequest(dn, ldap.ScopeWholeSubtree, ldap.DerefAlways, 0, 0, false, filter, attributes, nil))
}

// GetAttributeFromDN returns the value of the first RDN attribute matching
// attr, comparing attribute names case-insensitively.
func GetAttributeFromDN(attr, dn string) (string, error) {
	d, err := ldap.ParseDN(dn)
	if err != nil {
		return "", err
	}

	for _, a := range d.RDNs {
		for _, av := range a.Attributes {
			if strings.EqualFold(av.Type, attr) {
				return av.Value, nil
			}
		}
	}

	return "", fmt.Errorf("dn does not contain attribute '%s'", attr)
}
