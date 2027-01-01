package ldapx

import (
	"fmt"

	"github.com/go-ldap/ldap/v3"
)

// LDAPSchema represents the LDAP schema.
type LDAPSchema struct {
	Syntaxes        []string // Attribute syntaxes
	MatchingRules   []string // Attribute matching rules
	MatchingRuleUse []string // Attribute matching rule use
	AttributeTypes  []string // Attribute types
	ObjectClasses   []string // Object classes
}

// RootDSE represents the RootDSE.
type RootDSE struct {
	SupportedLDAPVersion         []string // LDAP versions supported by the server
	SupportedControls            []string // Controls supported by the server
	SupportedExtensions          []string // Extensions supported by the server
	SupportedFeatures            []string // Features supported by the server
	SupportedSASLMechanisms      []string // SASL mechanisms supported by the server
	SupportedTLSCiphers          []string // TLS ciphers supported by the server
	ConfigContext                string   // Config context
	NamingContexts               []string // Naming contexts
	SubschemaSubEntry            string   // Subschema subentry
	SupportedAuthPasswordSchemes []string // Password schemes supported by the server
	VendorName                   string   // Vendor name
	VendorVersion                string   // Vendor version
}

// AttributeType represents an attribute type definition.
type AttributeType struct {
	OID         string // OID is the attribute type object identifier.
	Name        string // Name is the attribute type name.
	Syntax      string // Syntax is the attribute syntax OID.
	SingleValue bool   // SingleValue reports whether the attribute allows one value.
}

// Schema reads the schema subentry named by the server root DSE.
// It returns an error when the root DSE or schema entry is missing.
func (c *Conn) Schema() (*LDAPSchema, error) {
	rootDSE, err := c.RootDSE()
	if err != nil {
		return nil, err
	}
	if rootDSE == nil {
		return nil, fmt.Errorf("root DSE not found")
	}

	result, err := c.Search(NewSearchRequest(
		rootDSE.SubschemaSubEntry,
		ldap.ScopeBaseObject, ldap.NeverDerefAliases,
		0, 0, false,
		"(objectclass=*)",
		[]string{
			"ldapSyntaxes",
			"matchingRules",
			"matchingRuleUse",
			"attributeTypes",
			"objectClasses",
		},
		nil,
	))
	if err != nil {
		return nil, err
	}
	if result == nil {
		return nil, fmt.Errorf("schema search returned nil result")
	}

	for _, e := range result.Entries {
		return &LDAPSchema{
			Syntaxes:        e.GetAttributeValues("ldapSyntaxes"),
			MatchingRules:   e.GetAttributeValues("matchingRules"),
			MatchingRuleUse: e.GetAttributeValues("matchingRuleUse"),
			AttributeTypes:  e.GetAttributeValues("attributeTypes"),
			ObjectClasses:   e.GetAttributeValues("objectClasses"),
		}, nil
	}
	return nil, fmt.Errorf("schema entry not found")
}

// rootDSE reads the root DSE from conn.
// It returns an error when the search result or entry is missing.
func rootDSE(conn *ldap.Conn) (*RootDSE, error) {
	result, err := conn.Search(NewSearchRequest(
		"",
		ldap.ScopeBaseObject, ldap.NeverDerefAliases,
		0, 0, false,
		"(objectclass=*)",
		[]string{
			"supportedLDAPVersion",
			"supportedControl",
			"supportedExtension",
			"supportedFeatures",
			"supportedSASLMechanisms",
			"supportedTLSCiphers",
			"configContext",
			"namingContexts",
			"subschemaSubentry",
			"supportedAuthPasswordSchemes",
			"vendorName",
			"vendorVersion",
		},
		nil,
	))
	if err != nil {
		return nil, err
	}
	if result == nil {
		return nil, fmt.Errorf("root DSE search returned nil result")
	}
	for _, e := range result.Entries {
		return &RootDSE{
			SupportedLDAPVersion:         e.GetAttributeValues("supportedLDAPVersion"),
			SupportedControls:            e.GetAttributeValues("supportedControl"),
			SupportedExtensions:          e.GetAttributeValues("supportedExtension"),
			SupportedFeatures:            e.GetAttributeValues("supportedFeatures"),
			SupportedSASLMechanisms:      e.GetAttributeValues("supportedSASLMechanisms"),
			SupportedTLSCiphers:          e.GetAttributeValues("supportedTLSCiphers"),
			ConfigContext:                e.GetAttributeValue("configContext"),
			NamingContexts:               e.GetAttributeValues("namingContexts"),
			SubschemaSubEntry:            e.GetAttributeValue("subschemaSubentry"),
			SupportedAuthPasswordSchemes: e.GetAttributeValues("supportedAuthPasswordSchemes"),
			VendorName:                   e.GetAttributeValue("vendorName"),
			VendorVersion:                e.GetAttributeValue("vendorVersion"),
		}, nil
	}
	return nil, fmt.Errorf("root DSE not found")
}

// RootDSE returns the server root DSE. It discards the connection when the
// search reports a broken connection.
func (c *Conn) RootDSE() (*RootDSE, error) {
	conn, err := c.get()
	if err != nil {
		return nil, err
	}
	healthy := true
	defer func() {
		if healthy {
			c.put(conn)
		} else {
			c.discard(conn)
		}
	}()
	result, err := rootDSE(conn)
	if err != nil && (connectionBroken(err) || conn.IsClosing()) {
		healthy = false
	}
	return result, err
}
