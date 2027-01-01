# ldapx

`ldapx` is a Go package for LDAP operations with connection pooling and
idempotent entry updates. It wraps
[`github.com/go-ldap/ldap/v3`](https://github.com/go-ldap/ldap/v3).

## Requirements

- Go 1.26.0 or newer.

## Installation

```sh
go get github.com/jbirdman/ldapx
```

## Features

- Pooled LDAP connections with idle reuse, health checks, and idle expiry.
- Transaction helper `Execute` that leases one connection for related operations.
- Idempotent `Entry` attribute updates with change tracking.
- Add, modify, and delete entry support.
- Retry handling for ambiguous update failures.
- LDAP search, lookup, schema, root DSE, compare, and password modify helpers.
- RFC 4514 DN parsing and string escaping helpers.
- RFC 2849 LDIF output with value encoding and line folding.
- Organizational unit entry builder in `entities`.

## Connecting

Use `OpenURLSimple` for common TLS URLs:

```go
package main

import (
	"log"

	"github.com/jbirdman/ldapx"
)

func main() {
	conn, err := ldapx.OpenURLSimple(
		"ldaps://ldap.example.com:636",
		"cn=admin,dc=example,dc=com",
		"secret",
		false,
	)
	if err != nil {
		log.Fatal(err)
	}
	defer conn.Close()

	// Use conn for LDAP operations.
}
```

Use `OpenURL` when you need a custom `*tls.Config`:

```go
conn, err := ldapx.OpenURL(
	"ldaps://ldap.example.com:636",
	"cn=admin,dc=example,dc=com",
	"secret",
	&tls.Config{ServerName: "ldap.example.com"},
)
if err != nil {
	log.Fatal(err)
}
defer conn.Close()
```

`OpenURL` loads the server schema during connection setup. It releases the
connection pool if schema loading fails.

### Bind behavior

- An empty bind DN and password perform an anonymous bind.
- A non-empty bind DN with an empty password returns an error.
- `ExecuteAs` and `CheckBind` restore the base bind credentials after use.
- Connections are discarded after a failed bind or rebind.

## Connection pool

A base `Conn` owns a local connection pool:

- Up to 10 open connections (`MaxCap`).
- Up to 10 idle connections kept for reuse (`MaxIdle`).
- 5 second default time to acquire a connection from the pool.
- 60 second operation timeout on pooled LDAP connections.
- 60 second idle timeout with a background reaper.

Use `Execute` to run several operations on one leased connection:

```go
_, err := conn.Execute(func(tx *ldapx.Conn) (interface{}, error) {
	entry, err := tx.Lookup("uid=user,ou=users,dc=example,dc=com")
	if err != nil {
		return nil, err
	}
	entry.ReplaceAttributeValues("mail", []string{"user@example.com"})
	return nil, entry.Update(tx)
})
```

`Execute` returns the connection to the pool when done. It discards the
connection after connection-level failures.

## Working with entries

An `Entry` tracks pending attribute changes. Attribute helper methods record
changes and return independent copies of values.

### Add an entry

`NewEntry` creates an entry with `ChangeType` set to `ldapx.ChangeAdd`.

```go
entry := ldapx.NewEntry("ou=People,dc=example,dc=com")
entry.ReplaceAttributeValues("objectClass", []string{"top", "organizationalUnit"})
entry.ReplaceAttributeValue("ou", "People")

if err := conn.Update(entry); err != nil {
	log.Fatal(err)
}
```

### Update an existing entry

`Lookup` and `LookupOrNew` return entries with `ChangeType` set to
`ldapx.ChangeUpdate`.

Use `UpdateEntry` to look up, modify, and write an entry on one connection:

```go
err := conn.UpdateEntry("uid=user,ou=users,dc=example,dc=com", func(entry *ldapx.Entry) (*ldapx.Entry, error) {
	entry.ReplaceAttributeValues("mail", []string{"user@example.com"})
	entry.AddAttributeValues("description", []string{"Staff"})
	entry.SyncAttributeValues("memberOf", []string{
		"cn=staff,ou=groups,dc=example,dc=com",
	})
	return entry, nil
})
if err != nil {
	log.Fatal(err)
}
```

Attribute helpers avoid unnecessary writes when values already match:

- `AddAttributeValues` and `AddAttributeValuesIgnoreCase` add only missing values.
- `ReplaceAttributeValues` and `ReplaceAttributeValuesIgnoreCase` replace values when the value set differs. An empty slice deletes an existing attribute.
- `DeleteAttributeValues` and `DeleteAttributeValuesIgnoreCase` delete matching values.
- `SyncAttributeValues` and `SyncAttributeValuesIgnoreCase` add and remove values to match the requested set.
- `DeleteAttribute` deletes an attribute and is a no-op when it is missing.
- `RenameAttribute` moves values to a new attribute name and records add/delete changes.

`GetAttributeValues` returns a copy. Direct writes through `entry.Attributes`
do not record changes; use the `Entry` methods instead.

### Delete an entry

```go
entry, err := conn.Lookup("uid=user,ou=users,dc=example,dc=com")
if err != nil {
	log.Fatal(err)
}
entry.ChangeType = ldapx.ChangeDelete

if err := entry.Update(conn); err != nil {
	log.Fatal(err)
}
```

### Update behavior

- `Entry.Update` applies `ChangeAdd`, `ChangeUpdate`, or `ChangeDelete`.
- Invalid change types and invalid modify actions return errors without marking the entry committed.
- A successful update sets the entry as committed and clears pending changes.
- Retrying after an ambiguous failure treats already-applied LDAP results as success for add, modify, and delete.
- `Clone` creates an independent, uncommitted copy.

## Searching

```go
result, err := conn.Search(ldapx.NewSearchRequest(
	"ou=users,dc=example,dc=com",
	ldap.ScopeWholeSubtree,
	ldap.NeverDerefAliases,
	0,
	0,
	false,
	"(uid=user)",
	[]string{"dn", "uid", "mail"},
	nil,
))
if err != nil {
	log.Fatal(err)
}
```

Other query helpers include:

- `Lookup` for one entry by DN.
- `LookupOrNew` for lookup or a new add entry.
- `FindEntry` for a single filtered match.
- `QuickSearch` for subtree searches.
- `RootDSE` and `Schema` for server metadata.

## DN and LDIF helpers

```go
dn, err := ldapx.ParseDN("dc=example,dc=com")
if err != nil {
	log.Fatal(err)
}
dn.Append("ou", "Example, Inc")

escaped := dn.ToString() // ou=Example\, Inc,dc=example,dc=com
valid := ldapx.IsDN(escaped)
```

`Entry.ToLDIF` produces LDIF text with base64 encoding for unsafe values and
RFC 2849 line folding.

## Organizational units

```go
entry := entities.NewOrganizationalUnit("dc=example,dc=com", "Example, Inc")
```

`NewOrganizationalUnit` escapes the `ou` RDN value and sets `objectClass` and
`ou`.

## Testing

```sh
go test -race ./...
go vet ./...
```
