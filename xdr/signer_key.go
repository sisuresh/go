package xdr

import (
	"bytes"
	"encoding/binary"
	"fmt"

	"github.com/stellar/go-stellar-sdk/strkey"
	"github.com/stellar/go-stellar-sdk/support/errors"
)

// Address returns the strkey encoded form of this signer key.  This method will
// panic if the SignerKey is of an unknown type.
func (skey *SignerKey) Address() string {
	address, err := skey.GetAddress()
	if err != nil {
		panic(err)
	}
	return address
}

// GetAddress returns the strkey encoded form of this signer key, and an error
// if the SignerKey is of an unknown type.
func (skey *SignerKey) GetAddress() (string, error) {
	if skey == nil {
		return "", nil
	}

	vb := strkey.VersionByte(0)
	raw := make([]byte, 32)

	switch skey.Type {
	case SignerKeyTypeSignerKeyTypeEd25519:
		vb = strkey.VersionByteAccountID
		key := skey.MustEd25519()
		copy(raw, key[:])
	case SignerKeyTypeSignerKeyTypeHashX:
		vb = strkey.VersionByteHashX
		key := skey.MustHashX()
		copy(raw, key[:])
	case SignerKeyTypeSignerKeyTypePreAuthTx:
		vb = strkey.VersionByteHashTx
		key := skey.MustPreAuthTx()
		copy(raw, key[:])
	case SignerKeyTypeSignerKeyTypeEd25519SignedPayload:
		vb = strkey.VersionByteSignedPayload
		sp := skey.MustEd25519SignedPayload()
		buffer, err := sp.MarshalBinary()
		if err != nil {
			return "", errors.Wrap(err, "failed to marshal signed payload")
		}
		copy(raw, buffer[:32])
		raw = append(raw, buffer[32:]...)
	case SignerKeyTypeSignerKeyTypePublicKeyHash:
		vb = strkey.VersionByteSignerPublicKeyHash
		h := skey.MustPublicKeyHash()
		raw = binary.BigEndian.AppendUint32(make([]byte, 0, 36), uint32(h.Type))
		raw = append(raw, h.KeyId[:]...)
	case SignerKeyTypeSignerKeyTypePublicKey:
		return "", errors.New("SIGNER_KEY_TYPE_PUBLIC_KEY has no strkey; use StoredForm for its address")
	default:
		return "", fmt.Errorf("unknown signer key type: %v", skey.Type)
	}

	return strkey.Encode(vb, raw)
}

// Equals returns true if `other` is equivalent to `skey`
func (skey *SignerKey) Equals(other SignerKey) bool {
	if skey.Type != other.Type {
		return false
	}

	switch skey.Type {
	case SignerKeyTypeSignerKeyTypeEd25519:
		l := skey.MustEd25519()
		r := other.MustEd25519()
		return l == r
	case SignerKeyTypeSignerKeyTypeHashX:
		l := skey.MustHashX()
		r := other.MustHashX()
		return l == r
	case SignerKeyTypeSignerKeyTypePreAuthTx:
		l := skey.MustPreAuthTx()
		r := other.MustPreAuthTx()
		return l == r
	case SignerKeyTypeSignerKeyTypeEd25519SignedPayload:
		l := skey.MustEd25519SignedPayload()
		r := other.MustEd25519SignedPayload()
		return l.Ed25519 == r.Ed25519 && bytes.Equal(l.Payload, r.Payload)
	case SignerKeyTypeSignerKeyTypePublicKey:
		l, r := skey.MustPublicKey(), other.MustPublicKey()
		return l.Type == r.Type && bytes.Equal(l.MustMlDsa65(), r.MustMlDsa65())
	case SignerKeyTypeSignerKeyTypePublicKeyHash:
		return skey.MustPublicKeyHash() == other.MustPublicKeyHash()
	default:
		panic(fmt.Errorf("Unknown signer key type: %v", skey.Type))
	}
}

func MustSigner(address string) SignerKey {
	aid := SignerKey{}
	err := aid.SetAddress(address)
	if err != nil {
		panic(err)
	}
	return aid
}

// SetAddress modifies the receiver, setting it's value to the SignerKey form
// of the provided address.
func (skey *SignerKey) SetAddress(address string) error {
	if skey == nil {
		return nil
	}

	vb, err := strkey.Version(address)
	if err != nil {
		return errors.Wrap(err, "failed to extract address version")
	}

	var keytype SignerKeyType

	switch vb {
	case strkey.VersionByteAccountID:
		keytype = SignerKeyTypeSignerKeyTypeEd25519
	case strkey.VersionByteHashX:
		keytype = SignerKeyTypeSignerKeyTypeHashX
	case strkey.VersionByteHashTx:
		keytype = SignerKeyTypeSignerKeyTypePreAuthTx
	case strkey.VersionByteSignedPayload:
		keytype = SignerKeyTypeSignerKeyTypeEd25519SignedPayload
	case strkey.VersionByteSignerPublicKeyHash:
		keytype = SignerKeyTypeSignerKeyTypePublicKeyHash
	default:
		return errors.Errorf("invalid version byte: %v", vb)
	}

	if vb == strkey.VersionByteSignedPayload {
		sp, innerErr := strkey.DecodeSignedPayload(address)
		if innerErr != nil {
			return innerErr
		}

		pubkey, innerErr := strkey.Decode(strkey.VersionByteAccountID, sp.Signer())
		if innerErr != nil {
			return innerErr
		}

		var signer Uint256
		copy(signer[:], pubkey)
		*skey, innerErr = NewSignerKey(keytype, SignerKeyEd25519SignedPayload{
			Ed25519: signer,
			Payload: sp.Payload(),
		})
		return innerErr
	}

	raw, err := strkey.Decode(vb, address)
	if err != nil {
		return err
	}

	if keytype == SignerKeyTypeSignerKeyTypePublicKeyHash {
		t := SignerPublicKeyType(int32(binary.BigEndian.Uint32(raw[:4])))
		if !t.ValidEnum(int32(t)) {
			return errors.Errorf("unknown signer public key type: %d", int32(t))
		}
		h := SignerPublicKeyHash{Type: t}
		copy(h.KeyId[:], raw[4:])
		*skey, err = NewSignerKey(keytype, h)
		return err
	}

	var signer Uint256
	copy(signer[:], raw)
	*skey, err = NewSignerKey(keytype, signer)
	return err
}

// StoredForm returns the signer key an account stores for skey: a
// SIGNER_KEY_TYPE_PUBLIC_KEY becomes the SIGNER_KEY_TYPE_PUBLIC_KEY_HASH of its
// key, and any other type is returned unchanged.
func (skey SignerKey) StoredForm() (SignerKey, error) {
	if skey.Type != SignerKeyTypeSignerKeyTypePublicKey {
		return skey, nil
	}
	h, err := skey.MustPublicKey().PublicKeyHash()
	if err != nil {
		return SignerKey{}, err
	}
	return NewSignerKey(SignerKeyTypeSignerKeyTypePublicKeyHash, h)
}
