package ldapx

import "fmt"

// EntryUpdateFunc is a function that can be used to update an entry.
type EntryUpdateFunc func(*Entry) (*Entry, error)

// UpdateEntry updates the entry with the given DN using the given function.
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

// Update updates the given entry.
func (c *Conn) Update(entry *Entry) error {
	return entry.Update(c)
}
