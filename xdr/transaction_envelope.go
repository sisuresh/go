package xdr

// IsFeeBump returns true if the transaction envelope is a fee bump transaction
// (ENVELOPE_TYPE_TX_FEE_BUMP or ENVELOPE_TYPE_TX_FEE_BUMP_V2)
func (e TransactionEnvelope) IsFeeBump() bool {
	return e.Type == EnvelopeTypeEnvelopeTypeTxFeeBump || e.Type == EnvelopeTypeEnvelopeTypeTxFeeBumpV2
}

func (e TransactionEnvelope) feeBumpTx() FeeBumpTransaction {
	if e.Type == EnvelopeTypeEnvelopeTypeTxFeeBumpV2 {
		return e.MustFeeBumpV2().Tx
	}
	return e.MustFeeBump().Tx
}

// FeeBumpInnerEnvelope returns the inner transaction of a fee bump as a
// standalone ENVELOPE_TYPE_TX or ENVELOPE_TYPE_TX_V2 envelope.
func (e TransactionEnvelope) FeeBumpInnerEnvelope() TransactionEnvelope {
	inner := e.feeBumpTx().InnerTx
	switch inner.Type {
	case EnvelopeTypeEnvelopeTypeTx:
		return TransactionEnvelope{Type: inner.Type, V1: inner.V1}
	case EnvelopeTypeEnvelopeTypeTxV2:
		return TransactionEnvelope{Type: inner.Type, V2: inner.V2}
	default:
		panic("unsupported inner transaction type: " + inner.Type.String())
	}
}

// FeeBumpAccount returns the account paying for the fee bump transaction
func (e TransactionEnvelope) FeeBumpAccount() MuxedAccount {
	return e.feeBumpTx().FeeSource
}

// FeeBumpFee returns the fee defined for the fee bump transaction
func (e TransactionEnvelope) FeeBumpFee() int64 {
	return int64(e.feeBumpTx().Fee)
}

// FeeBumpSignatures returns the list of signatures for the fee bump transaction.
// Keyed signatures are returned as described in Signatures.
func (e TransactionEnvelope) FeeBumpSignatures() []DecoratedSignature {
	if e.Type == EnvelopeTypeEnvelopeTypeTxFeeBumpV2 {
		return decoratedSignatures(e.MustFeeBumpV2().Signatures)
	}
	return e.MustFeeBump().Signatures
}

// FeeBumpTransactionSignatures returns the fee bump's own signatures; those of
// an ENVELOPE_TYPE_TX_FEE_BUMP envelope are wrapped as TX_SIGNATURE_LEGACY.
func (e TransactionEnvelope) FeeBumpTransactionSignatures() []TransactionSignature {
	if e.Type == EnvelopeTypeEnvelopeTypeTxFeeBumpV2 {
		return e.MustFeeBumpV2().Signatures
	}
	return legacyTransactionSignatures(e.MustFeeBump().Signatures)
}

func (e TransactionEnvelope) tx() *Transaction {
	switch e.Type {
	case EnvelopeTypeEnvelopeTypeTx:
		return &e.V1.Tx
	case EnvelopeTypeEnvelopeTypeTxV2:
		return &e.V2.Tx
	case EnvelopeTypeEnvelopeTypeTxFeeBump, EnvelopeTypeEnvelopeTypeTxFeeBumpV2:
		return e.FeeBumpInnerEnvelope().tx()
	default:
		return nil
	}
}

func (e TransactionEnvelope) mustTx() *Transaction {
	tx := e.tx()
	if tx == nil {
		panic("unsupported transaction type: " + e.Type.String())
	}
	return tx
}

// Transaction returns the transaction of a TX or TX_V2 envelope, or the inner
// transaction of a fee bump. ok is false for TX_V0 and non-transaction types.
func (e TransactionEnvelope) Transaction() (Transaction, bool) {
	tx := e.tx()
	if tx == nil {
		return Transaction{}, false
	}
	return *tx, true
}

// SourceAccount returns the source account for the transaction
// If the transaction envelope is for a fee bump transaction, SourceAccount()
// returns the source account of the inner transaction
func (e TransactionEnvelope) SourceAccount() MuxedAccount {
	if e.Type == EnvelopeTypeEnvelopeTypeTxV0 {
		return MuxedAccount{
			Type:    CryptoKeyTypeKeyTypeEd25519,
			Ed25519: &e.V0.Tx.SourceAccountEd25519,
		}
	}
	return e.mustTx().SourceAccount
}

func (e TransactionEnvelope) FeeAccount() MuxedAccount {
	if e.IsFeeBump() {
		return e.FeeBumpAccount()
	}
	return e.SourceAccount()
}

// Fee returns the fee defined for the transaction envelope
// If the transaction envelope is for a fee bump transaction, Fee()
// returns the fee defined in the inner transaction
func (e TransactionEnvelope) Fee() uint32 {
	if e.Type == EnvelopeTypeEnvelopeTypeTxV0 {
		return uint32(e.V0.Tx.Fee)
	}
	return uint32(e.mustTx().Fee)
}

// Signatures returns the list of signatures included in the transaction envelope
// If the transaction envelope is for a fee bump transaction, Signatures()
// returns the signatures for the inner transaction.
// Keyed (TX_SIGNATURE_ED25519) signatures of a V2 envelope are returned as
// DecoratedSignatures whose hint is the signer key's last 4 bytes; use
// TransactionSignatures to keep the key.
func (e TransactionEnvelope) Signatures() []DecoratedSignature {
	switch e.Type {
	case EnvelopeTypeEnvelopeTypeTxV0:
		return e.V0.Signatures
	case EnvelopeTypeEnvelopeTypeTx:
		return e.V1.Signatures
	case EnvelopeTypeEnvelopeTypeTxV2:
		return decoratedSignatures(e.V2.Signatures)
	case EnvelopeTypeEnvelopeTypeTxFeeBump, EnvelopeTypeEnvelopeTypeTxFeeBumpV2:
		return e.FeeBumpInnerEnvelope().Signatures()
	default:
		panic("unsupported transaction type: " + e.Type.String())
	}
}

// TransactionSignatures returns the signatures included in the transaction
// envelope (for a fee bump, those of the inner transaction); V0/V1 signatures
// are wrapped as TX_SIGNATURE_LEGACY.
func (e TransactionEnvelope) TransactionSignatures() []TransactionSignature {
	switch e.Type {
	case EnvelopeTypeEnvelopeTypeTxV2:
		return e.V2.Signatures
	case EnvelopeTypeEnvelopeTypeTxFeeBump, EnvelopeTypeEnvelopeTypeTxFeeBumpV2:
		return e.FeeBumpInnerEnvelope().TransactionSignatures()
	default:
		return legacyTransactionSignatures(e.Signatures())
	}
}

// SeqNum returns the sequence number set in the transaction envelope
// Note for fee bump transactions, SeqNum() returns the sequence number
// of the inner transaction
func (e TransactionEnvelope) SeqNum() int64 {
	if e.Type == EnvelopeTypeEnvelopeTypeTxV0 {
		return int64(e.V0.Tx.SeqNum)
	}
	return int64(e.mustTx().SeqNum)
}

// MinSeqNum returns the minimum sequence number set in the transaction envelope
//
// Note for fee bump transactions, MinSeqNum() returns the sequence number
// of the inner transaction
func (e TransactionEnvelope) MinSeqNum() *int64 {
	if e.Type == EnvelopeTypeEnvelopeTypeTxV0 {
		return nil
	}
	p := e.mustTx().Cond
	if p.Type != PreconditionTypePrecondV2 {
		return nil
	}
	if p.V2.MinSeqNum == nil {
		return nil
	}
	ret := int64(*p.V2.MinSeqNum)
	return &ret
}

// TimeBounds returns the time bounds set in the transaction envelope
// Note for fee bump transactions, TimeBounds() returns the time bounds
// of the inner transaction
func (e TransactionEnvelope) TimeBounds() *TimeBounds {
	if e.Type == EnvelopeTypeEnvelopeTypeTxV0 {
		return e.V0.Tx.TimeBounds
	}
	return e.mustTx().TimeBounds()
}

// LedgerBounds returns the ledger bounds set in the transaction envelope. Note
// for fee bump transactions, LedgerBounds() returns the ledger bounds of the
// inner transaction
func (e TransactionEnvelope) LedgerBounds() *LedgerBounds {
	if e.Type == EnvelopeTypeEnvelopeTypeTxV0 {
		return nil
	}
	return e.mustTx().LedgerBounds()
}

// MinSeqAge returns the min seq age set in the transaction envelope. Note for
// fee bump transactions, MinSeqAge() returns the field from the inner
// transaction
func (e TransactionEnvelope) MinSeqAge() *Duration {
	if e.Type == EnvelopeTypeEnvelopeTypeTxV0 {
		return nil
	}
	return e.mustTx().MinSeqAge()
}

// MinSeqLedgerGap returns the min seq ledger gap set in the transaction.
// envelope. Note for fee bump transactions, MinSeqLedgerGap() returns the
// field from the inner transaction
func (e TransactionEnvelope) MinSeqLedgerGap() *Uint32 {
	if e.Type == EnvelopeTypeEnvelopeTypeTxV0 {
		return nil
	}
	return e.mustTx().MinSeqLedgerGap()
}

// ExtraSigners returns the extra signers set in the transaction envelope. Note
// for fee bump transactions, ExtraSigners() returns the field from the inner
// transaction
func (e TransactionEnvelope) ExtraSigners() []SignerKey {
	if e.Type == EnvelopeTypeEnvelopeTypeTxV0 {
		return nil
	}
	return e.mustTx().ExtraSigners()
}

// Preconditions returns the preconditions on the transaction. If the
// transaction is a V0 envelope (aka before preconditions existed), this returns
// a new precondition (timebound if present, empty otherwise). If the
// transaction is a fee bump, it returns the preconditions of the *inner*
// transaction.
func (e TransactionEnvelope) Preconditions() Preconditions {
	if e.Type == EnvelopeTypeEnvelopeTypeTxV0 {
		return NewPreconditionsWithTimeBounds(e.TimeBounds())
	}
	return e.mustTx().Cond
}

// Operations returns the operations set in the transaction envelope
// Note for fee bump transactions, Operations() returns the operations
// of the inner transaction
func (e TransactionEnvelope) Operations() []Operation {
	if e.Type == EnvelopeTypeEnvelopeTypeTxV0 {
		return e.V0.Tx.Operations
	}
	return e.mustTx().Operations
}

// Memo returns the memo set in the transaction envelope
// Note for fee bump transactions, Memo() returns the memo
// of the inner transaction
func (e TransactionEnvelope) Memo() Memo {
	if e.Type == EnvelopeTypeEnvelopeTypeTxV0 {
		return e.V0.Tx.Memo
	}
	return e.mustTx().Memo
}

func (e TransactionEnvelope) OperationsCount() uint32 {
	return uint32(len(e.Operations()))
}
