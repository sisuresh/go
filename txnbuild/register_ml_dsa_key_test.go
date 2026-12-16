package txnbuild

import (
	"testing"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stellar/go-stellar-sdk/network"
	"github.com/stellar/go-stellar-sdk/xdr"
)

func TestRegisterMlDsaKeyRoundTrip(t *testing.T) {
	kp := MlDsa65KeyPairFromSeed([mldsa65.SeedSize]byte{})
	op := &RegisterMlDsaKey{PublicKey: kp.PublicKey(), SourceAccount: newKeypair1().Address()}
	require.NoError(t, op.Validate())

	xdrOp, err := op.BuildXDR()
	require.NoError(t, err)
	assert.Equal(t, xdr.OperationTypeRegisterMlDsaKey, xdrOp.Body.Type)

	var parsed RegisterMlDsaKey
	require.NoError(t, parsed.FromXDR(xdrOp))
	assert.Equal(t, *op, parsed)
	assert.Equal(t, op.SourceAccount, parsed.GetSourceAccount())

	var wrong RegisterMlDsaKey
	assert.Error(t, wrong.FromXDR(xdr.Operation{Body: xdr.OperationBody{Type: xdr.OperationTypeInflation}}))
}

func TestRegisterMlDsaKeyValidate(t *testing.T) {
	op := &RegisterMlDsaKey{SourceAccount: "invalid"}
	err := op.Validate()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "SourceAccount")
}

func TestRegisterMlDsaKeyTransactionRoundTrip(t *testing.T) {
	kp := MlDsa65KeyPairFromSeed([mldsa65.SeedSize]byte{})
	tx, err := newTestTx(t, true, &RegisterMlDsaKey{PublicKey: kp.PublicKey()}).SignKeyed(network.TestNetworkPassphrase, newKeypair0())
	require.NoError(t, err)
	b64, err := tx.Base64()
	require.NoError(t, err)
	parsed, ok := parseGeneric(t, b64).Transaction()
	require.True(t, ok)
	require.Len(t, parsed.Operations(), 1)
	assert.Equal(t, &RegisterMlDsaKey{PublicKey: kp.PublicKey()}, parsed.Operations()[0])
}
