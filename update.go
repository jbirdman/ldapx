package ldapx

import "fmt"

// EntryUpdateFunc receives an entry and returns the entry to apply.
// It can return nil to skip the update, or an error to abort it.
type EntryUpdateFunc func(*Entry) (*Entry, error)

// UpdateEntry looks up dn, applies f, and writes the result.
// Lookup and update run on one transaction connection to avoid using two
// pooled connections. A nil entry return is rejected.
func (c *Conn) UpdateEntry(dn string, f EntryUpdateFunc) error {
	_, err := c.Execute(func(tx *Conn) (interface{}, error) {
		entry, err := tx.LookupOrNew(dn)
		if err != nil {
			return nil, err
		}
		entry, err = f(entry)
		if err != nil {
			return nil, err
		}
		if entry == nil {
			return nil, fmt.Errorf("update function returned nil entry")
		}

		return nil, entry.Update(tx)
	})
	return err
}

// Update applies entry's pending changes through c.
func (c *Conn) Update(entry *Entry) error {
	return entry.Update(c)
}
