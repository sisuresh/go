package xdr

import "crypto/sha256"

// KeyID returns the key ID of k: the SHA-256 of its XDR encoding.
func (k SignerPublicKey) KeyID() (Hash, error) {
	b, err := k.MarshalBinary()
	if err != nil {
		return Hash{}, err
	}
	return sha256.Sum256(b), nil
}

// PublicKeyHash returns the SignerPublicKeyHash an account stores for k.
func (k SignerPublicKey) PublicKeyHash() (SignerPublicKeyHash, error) {
	id, err := k.KeyID()
	if err != nil {
		return SignerPublicKeyHash{}, err
	}
	return SignerPublicKeyHash{Type: k.Type, KeyId: id}, nil
}
