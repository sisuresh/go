package xdr

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestTransactionSignatureMlDsa65(t *testing.T) {
	var keyID Hash
	for i := range keyID {
		keyID[i] = byte(i)
	}
	sig := TransactionSignature{
		Type:    TransactionSignatureTypeTxSignatureMlDsa65,
		MlDsa65: &MlDsa65Signature{KeyId: keyID, Scope: SignatureScope{1}},
	}
	sig.MlDsa65.Signature[0] = 0xaa

	d := sig.Decorated()
	assert.Equal(t, SignatureHint{28, 29, 30, 31}, d.Hint)
	assert.Len(t, d.Signature, 3309)
	assert.Equal(t, byte(0xaa), d.Signature[0])

	assert.Contains(t, fmt.Sprintf("%#v", sig), "TxSignatureMlDsa65")
}
