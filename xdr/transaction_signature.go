package xdr

import (
	"crypto/sha256"
	"fmt"
)

// NewEd25519TransactionSignature returns a TX_SIGNATURE_ED25519
// TransactionSignature. Because it signs the same hash as a DecoratedSignature,
// it can be built from the signature of one if the signer's key is known.
func NewEd25519TransactionSignature(key Uint256, signature Signature) (TransactionSignature, error) {
	keyed := Ed25519KeyedSignature{Ed25519: key}
	if len(signature) != len(keyed.Signature) {
		return TransactionSignature{}, fmt.Errorf("ed25519 signature must be %d bytes, got %d", len(keyed.Signature), len(signature))
	}
	copy(keyed.Signature[:], signature)
	return TransactionSignature{Type: TransactionSignatureTypeTxSignatureEd25519, Ed25519: &keyed}, nil
}

// NewHashXTransactionSignature returns a TX_SIGNATURE_HASH_X
// TransactionSignature, which satisfies the hash(x) signer whose key is the
// SHA-256 of preimage.
func NewHashXTransactionSignature(preimage []byte) (TransactionSignature, error) {
	if maxSize := Signature(preimage).XDRMaxSize(); len(preimage) > maxSize {
		return TransactionSignature{}, fmt.Errorf("preimage cannot be more than %d bytes", maxSize)
	}
	p := append([]byte{}, preimage...)
	return TransactionSignature{Type: TransactionSignatureTypeTxSignatureHashX, Preimage: &p}, nil
}

// Decorated returns s as the DecoratedSignature a V0 or V1 envelope would carry
// for the same signer: the hint is the last 4 bytes of the public key, or of
// the preimage's SHA-256. V0 and V1 envelopes cannot carry an ML-DSA-65
// signature: it gets its key ID's last 4 bytes as hint and its full 3,309-byte
// signature, for display only.
func (s TransactionSignature) Decorated() DecoratedSignature {
	var hint SignatureHint
	switch s.Type {
	case TransactionSignatureTypeTxSignatureEd25519:
		k := s.MustEd25519()
		copy(hint[:], k.Ed25519[28:])
		return DecoratedSignature{Hint: hint, Signature: Signature(k.Signature[:])}
	case TransactionSignatureTypeTxSignatureHashX:
		preimage := s.MustPreimage()
		hash := sha256.Sum256(preimage)
		copy(hint[:], hash[28:])
		return DecoratedSignature{Hint: hint, Signature: Signature(preimage)}
	case TransactionSignatureTypeTxSignatureMlDsa65:
		m := s.MustMlDsa65()
		copy(hint[:], m.KeyId[28:])
		return DecoratedSignature{Hint: hint, Signature: Signature(m.Signature[:])}
	default:
		panic("unsupported transaction signature type: " + s.Type.String())
	}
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
