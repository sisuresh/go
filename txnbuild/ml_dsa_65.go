package txnbuild

import (
	"crypto/rand"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"

	"github.com/stellar/go-stellar-sdk/network"
	"github.com/stellar/go-stellar-sdk/support/errors"
	"github.com/stellar/go-stellar-sdk/xdr"
)

// MlDsa65KeyPair is an ML-DSA-65 key pair for CAP-0092 signers and signatures (experimental).
type MlDsa65KeyPair struct {
	pk *mldsa65.PublicKey
	sk *mldsa65.PrivateKey
}

// NewMlDsa65KeyPair generates a random ML-DSA-65 key pair.
func NewMlDsa65KeyPair() (*MlDsa65KeyPair, error) {
	pk, sk, err := mldsa65.GenerateKey(rand.Reader)
	if err != nil {
		return nil, errors.Wrap(err, "failed to generate ML-DSA-65 key pair")
	}
	return &MlDsa65KeyPair{pk: pk, sk: sk}, nil
}

// MlDsa65KeyPairFromSeed derives the ML-DSA-65 key pair for seed.
func MlDsa65KeyPairFromSeed(seed [mldsa65.SeedSize]byte) *MlDsa65KeyPair {
	pk, sk := mldsa65.NewKeyFromSeed(&seed)
	return &MlDsa65KeyPair{pk: pk, sk: sk}
}

// Seed returns the key pair's seed.
func (k *MlDsa65KeyPair) Seed() [mldsa65.SeedSize]byte {
	var out [mldsa65.SeedSize]byte
	copy(out[:], k.sk.Seed())
	return out
}

// PublicKey returns the FIPS 204 encoded public key.
func (k *MlDsa65KeyPair) PublicKey() [mldsa65.PublicKeySize]byte {
	var out [mldsa65.PublicKeySize]byte
	k.pk.Pack(&out)
	return out
}

// SignerPublicKey returns the key as a SignerPublicKey, the form SetOptions takes to add it as a signer.
func (k *MlDsa65KeyPair) SignerPublicKey() xdr.SignerPublicKey {
	b := k.pk.Bytes()
	return xdr.SignerPublicKey{Type: xdr.SignerPublicKeyTypeSignerPublicKeyMlDsa65, MlDsa65: &b}
}

// KeyID returns the key ID: the SHA-256 of the XDR SignerPublicKey.
func (k *MlDsa65KeyPair) KeyID() xdr.Hash {
	id, err := k.SignerPublicKey().KeyID()
	if err != nil {
		panic(err)
	}
	return id
}

// SignerAddress returns the R… address of the account signer
// (SIGNER_KEY_TYPE_PUBLIC_KEY_HASH) for this key pair.
func (k *MlDsa65KeyPair) SignerAddress() string {
	key := xdr.SignerKey{
		Type:          xdr.SignerKeyTypeSignerKeyTypePublicKeyHash,
		PublicKeyHash: &xdr.SignerPublicKeyHash{Type: xdr.SignerPublicKeyTypeSignerPublicKeyMlDsa65, KeyId: k.KeyID()},
	}
	return key.Address()
}

// SignScoped signs the CAP-0091 scoped message for txHash and scope.
func (k *MlDsa65KeyPair) SignScoped(networkPassphrase string, txHash [32]byte, scope xdr.SignatureScope) (xdr.TransactionSignature, error) {
	msg, err := network.HashScopedTxSignature(txHash, scope, networkPassphrase)
	if err != nil {
		return xdr.TransactionSignature{}, err
	}
	var sig [mldsa65.SignatureSize]byte
	if err := mldsa65.SignTo(k.sk, msg[:], nil, true, sig[:]); err != nil {
		return xdr.TransactionSignature{}, errors.Wrap(err, "failed to sign with ML-DSA-65")
	}
	return xdr.TransactionSignature{
		Type: xdr.TransactionSignatureTypeTxSignatureMlDsa65,
		MlDsa65: &xdr.MlDsa65Signature{
			KeyId:     k.KeyID(),
			Scope:     scope,
			Signature: sig,
		},
	}, nil
}
