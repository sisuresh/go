package xdr

// NewLegacyTransactionSignature wraps sig as a TX_SIGNATURE_LEGACY TransactionSignature.
func NewLegacyTransactionSignature(sig DecoratedSignature) TransactionSignature {
	return TransactionSignature{Type: TransactionSignatureTypeTxSignatureLegacy, Legacy: &sig}
}

// Decorated returns s as a DecoratedSignature. A keyed (TX_SIGNATURE_ED25519)
// signature gets its key's hint (the key's last 4 bytes); the rest of the key
// and the scope are dropped. An ML-DSA-65 signature gets its key ID's last 4 bytes as hint and
// its full 3,309-byte signature (for display: it does not fit opaque<64>, and
// the scope is dropped).
func (s TransactionSignature) Decorated() DecoratedSignature {
	switch s.Type {
	case TransactionSignatureTypeTxSignatureLegacy:
		return s.MustLegacy()
	case TransactionSignatureTypeTxSignatureEd25519:
		k := s.MustEd25519()
		var hint SignatureHint
		copy(hint[:], k.Ed25519[28:])
		return DecoratedSignature{Hint: hint, Signature: Signature(k.Signature[:])}
	case TransactionSignatureTypeTxSignatureMlDsa65:
		m := s.MustMlDsa65()
		var hint SignatureHint
		copy(hint[:], m.KeyId[28:])
		return DecoratedSignature{Hint: hint, Signature: Signature(m.Signature[:])}
	default:
		panic("unsupported transaction signature type: " + s.Type.String())
	}
}

func legacyTransactionSignatures(sigs []DecoratedSignature) []TransactionSignature {
	if sigs == nil {
		return nil
	}
	out := make([]TransactionSignature, len(sigs))
	for i, sig := range sigs {
		out[i] = NewLegacyTransactionSignature(sig)
	}
	return out
}

func decoratedSignatures(sigs []TransactionSignature) []DecoratedSignature {
	if sigs == nil {
		return nil
	}
	out := make([]DecoratedSignature, len(sigs))
	for i, sig := range sigs {
		out[i] = sig.Decorated()
	}
	return out
}
