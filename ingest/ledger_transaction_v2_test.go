package ingest

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stellar/go-stellar-sdk/keypair"
	"github.com/stellar/go-stellar-sdk/network"
	"github.com/stellar/go-stellar-sdk/xdr"
)

func v2SorobanTx() xdr.Transaction {
	return xdr.Transaction{
		SourceAccount: xdr.MustMuxedAddress(keypair.MustRandom().Address()),
		Fee:           1000,
		SeqNum:        42,
		Ext: xdr.TransactionExt{V: 1, SorobanData: &xdr.SorobanTransactionData{
			Resources: xdr.SorobanResources{Footprint: xdr.LedgerFootprint{
				ReadOnly: []xdr.LedgerKey{{
					Type:         xdr.LedgerEntryTypeContractCode,
					ContractCode: &xdr.LedgerKeyContractCode{Hash: xdr.Hash{1}},
				}},
				ReadWrite: []xdr.LedgerKey{{
					Type: xdr.LedgerEntryTypeContractData,
					ContractData: &xdr.LedgerKeyContractData{
						Contract:   xdr.ScAddress{Type: xdr.ScAddressTypeScAddressTypeContract, ContractId: &xdr.ContractId{2}},
						Key:        xdr.ScVal{Type: xdr.ScValTypeScvLedgerKeyContractInstance},
						Durability: xdr.ContractDataDurabilityPersistent,
					},
				}},
			}},
		}},
	}
}

func v2KeyedSignature(kp *keypair.Full) xdr.TransactionSignature {
	var keyed xdr.Ed25519KeyedSignature
	keyed.Ed25519 = xdr.MustAddress(kp.Address()).MustEd25519()
	keyed.Signature[0] = 1
	return xdr.TransactionSignature{Type: xdr.TransactionSignatureTypeTxSignatureEd25519, Ed25519: &keyed}
}

var v2MlDsaKeyID = xdr.Hash{9, 8, 7}

func v2MlDsaSignature() xdr.TransactionSignature {
	return xdr.TransactionSignature{
		Type:    xdr.TransactionSignatureTypeTxSignatureMlDsa65,
		MlDsa65: &xdr.MlDsa65Signature{KeyId: v2MlDsaKeyID},
	}
}

func v2Envelopes(tx xdr.Transaction, feeSource xdr.MuxedAccount) map[string]xdr.TransactionEnvelope {
	sig := v2KeyedSignature(keypair.MustRandom())
	decorated := xdr.DecoratedSignature{Hint: xdr.SignatureHint{1, 2, 3, 4}, Signature: make(xdr.Signature, 64)}
	preimage := []byte("preimage")
	hashX := xdr.TransactionSignature{Type: xdr.TransactionSignatureTypeTxSignatureHashX, Preimage: &preimage}
	v2 := &xdr.TransactionV2Envelope{Tx: tx, Signatures: []xdr.TransactionSignature{sig, hashX, v2MlDsaSignature()}}
	v1 := &xdr.TransactionV1Envelope{Tx: tx, Signatures: []xdr.DecoratedSignature{decorated}}
	fb := func(inner xdr.FeeBumpTransactionInnerTx) xdr.FeeBumpTransaction {
		return xdr.FeeBumpTransaction{FeeSource: feeSource, Fee: 5000, InnerTx: inner}
	}
	v1Inner := xdr.FeeBumpTransactionInnerTx{Type: xdr.EnvelopeTypeEnvelopeTypeTx, V1: v1}
	v2Inner := xdr.FeeBumpTransactionInnerTx{Type: xdr.EnvelopeTypeEnvelopeTypeTxV2, V2: v2}
	return map[string]xdr.TransactionEnvelope{
		"v2": {Type: xdr.EnvelopeTypeEnvelopeTypeTxV2, V2: v2},
		"fee-bump-v2-v1-inner": {Type: xdr.EnvelopeTypeEnvelopeTypeTxFeeBumpV2, FeeBumpV2: &xdr.FeeBumpTransactionV2Envelope{
			Tx: fb(v1Inner), Signatures: []xdr.TransactionSignature{sig},
		}},
		"fee-bump-v2-v2-inner": {Type: xdr.EnvelopeTypeEnvelopeTypeTxFeeBumpV2, FeeBumpV2: &xdr.FeeBumpTransactionV2Envelope{
			Tx: fb(v2Inner), Signatures: []xdr.TransactionSignature{sig},
		}},
		"fee-bump-v1-v2-inner": {Type: xdr.EnvelopeTypeEnvelopeTypeTxFeeBump, FeeBump: &xdr.FeeBumpTransactionEnvelope{
			Tx: fb(v2Inner), Signatures: []xdr.DecoratedSignature{decorated},
		}},
	}
}

func TestLedgerTransactionV2Envelopes(t *testing.T) {
	tx := v2SorobanTx()
	feeSource := xdr.MustMuxedAddress(keypair.MustRandom().Address())
	for name, env := range v2Envelopes(tx, feeSource) {
		t.Run(name, func(t *testing.T) {
			lt := LedgerTransaction{Envelope: env}

			account, err := lt.Account()
			require.NoError(t, err)
			assert.Equal(t, tx.SourceAccount.Address(), account)
			assert.Equal(t, int64(42), lt.AccountSequence())
			assert.Equal(t, uint32(1000), lt.MaxFee())

			_, ok := lt.GetSorobanData()
			assert.True(t, ok)
			assert.True(t, lt.IsSorobanTx())

			feeAccount, ok := lt.FeeAccountAddress()
			require.True(t, ok)
			newMaxFee, isFeeBump := lt.NewMaxFee()
			assert.Equal(t, env.IsFeeBump(), isFeeBump)
			if env.IsFeeBump() {
				assert.Equal(t, feeSource.Address(), feeAccount)
				assert.Equal(t, int64(5000), newMaxFee)
			} else {
				assert.Equal(t, tx.SourceAccount.Address(), feeAccount)
			}

			signers, err := lt.Signers()
			require.NoError(t, err)
			if env.IsFeeBump() {
				assert.Len(t, signers, len(env.FeeBumpSignatures()))
			} else {
				require.Len(t, signers, 3)
				mlDsaSigner := xdr.SignerKey{
					Type: xdr.SignerKeyTypeSignerKeyTypePublicKeyHash,
					PublicKeyHash: &xdr.SignerPublicKeyHash{
						Type:  xdr.SignerPublicKeyTypeSignerPublicKeyMlDsa65,
						KeyId: v2MlDsaKeyID,
					},
				}
				assert.Equal(t, mlDsaSigner.Address(), signers[2])
			}

			assert.Len(t, lt.LedgerKeyHashesFromSorobanFootprint(), 2)
			codeHash, ok := lt.ContractCodeHashFromSorobanFootprint()
			assert.True(t, ok)
			assert.NotEmpty(t, codeHash)
			contractID, ok := lt.ContractIdFromTxEnvelope()
			assert.True(t, ok)
			assert.NotEmpty(t, contractID)

			_, ok = lt.GetTransactionV1Envelope()
			assert.Equal(t, name == "fee-bump-v2-v1-inner", ok)
		})
	}
}

func TestTransactionView_V2Envelopes(t *testing.T) {
	var txs []txWithHash
	for _, name := range []string{"v2", "fee-bump-v2-v1-inner", "fee-bump-v2-v2-inner", "fee-bump-v1-v2-inner"} {
		tx := v2SorobanTx()
		tx.Ext = xdr.TransactionExt{V: 1, SorobanData: &xdr.SorobanTransactionData{}}
		env := v2Envelopes(tx, xdr.MustMuxedAddress(keypair.MustRandom().Address()))[name]
		hash, err := network.HashTransactionInEnvelope(env, viewTestPassphrase)
		require.NoError(t, err)
		meta := vMetaV3Soroban([]xdr.ContractEvent{vContractEvent(name)})
		entry := txWithHash{env: env, hash: hash, meta: meta}
		if env.IsFeeBump() {
			res := feeFeeBumpResult(innerHashOf(t, env), 200, true, 0)
			entry.result = &res
		}
		txs = append(txs, entry)
	}
	txs = append(txs, sorobanTx(t, "v1"))

	lcm := buildLCM(t, 2, 9800, 1_700_070_000, txs, true /*reversed TxSet*/)
	raw, err := lcm.MarshalBinary()
	require.NoError(t, err)
	view := xdr.LedgerCloseMetaView(raw)

	oracle := readerOracle(t, lcm)
	require.Len(t, oracle, len(txs))
	got, err := LedgerTransactionViewRange(view, 0, 0, viewTestPassphrase)
	require.NoError(t, err)
	require.Len(t, got, len(oracle))
	for k := range got {
		assertMatchesReader(t, oracle[k], got[k], k)
		assert.NotEmpty(t, got[k].ContractEvents[0], "soroban V3 events must not be gated off")
	}

	for _, tx := range txs[1:4] {
		byOuter, found, err := LedgerTransactionViewByHash(view, tx.hash, viewTestPassphrase)
		require.NoError(t, err)
		require.True(t, found)
		byInner, found, err := LedgerTransactionViewByHash(view, innerHashOf(t, tx.env), viewTestPassphrase)
		require.NoError(t, err)
		require.True(t, found)
		assert.Equal(t, byOuter.Envelope, byInner.Envelope)
		assert.True(t, byInner.FeeBump)
	}
}
