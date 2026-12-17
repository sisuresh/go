package xdr

import "fmt"

// NewSignatureScope returns a CAP-0091 scope selecting the given
// authorization checks: check 0 is the transaction source, check i the
// source of operation i-1. Bit i is bit i%8 of byte i/8.
func NewSignatureScope(checks ...uint32) (SignatureScope, error) {
	var s SignatureScope
	for _, c := range checks {
		if c >= uint32(len(s)*8) {
			return SignatureScope{}, fmt.Errorf("check %d out of range", c)
		}
		s[c/8] |= 1 << (c % 8)
	}
	return s, nil
}

// Has reports whether s selects check c.
func (s SignatureScope) Has(c uint32) bool {
	return c < uint32(len(s)*8) && s[c/8]&(1<<(c%8)) != 0
}
