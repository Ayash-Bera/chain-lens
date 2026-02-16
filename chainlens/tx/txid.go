package tx

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"

	"chainlens/encoding"
)

// ComputeTxID returns the txid in display (reversed) hex.
// txid = reversed(double-SHA256(non-witness serialization))
func ComputeTxID(t *RawTx) string {
	hash := TxIDInternal(t)
	return reverseHex(hash[:])
}

// ComputeWtxID returns the wtxid in display (reversed) hex.
// wtxid = reversed(double-SHA256(full witness serialization))
// For non-segwit, wtxid equals txid.
func ComputeWtxID(t *RawTx) string {
	if !t.IsSegwit {
		return ComputeTxID(t)
	}
	hash := WtxIDInternal(t)
	return reverseHex(hash[:])
}

// TxIDInternal returns the raw txid hash (internal byte order, not reversed).
func TxIDInternal(t *RawTx) [32]byte {
	return encoding.DoubleSHA256(serializeNonWitness(t))
}

// WtxIDInternal returns the raw wtxid hash (internal byte order).
func WtxIDInternal(t *RawTx) [32]byte {
	if !t.IsSegwit {
		return TxIDInternal(t)
	}
	return encoding.DoubleSHA256(serializeWitness(t))
}

// serializeNonWitness produces the non-witness serialization for txid computation.
func serializeNonWitness(t *RawTx) []byte {
	var buf bytes.Buffer
	binary.Write(&buf, binary.LittleEndian, t.Version)
	encoding.WriteVarInt(&buf, uint64(len(t.Inputs)))
	for _, in := range t.Inputs {
		buf.Write(in.PrevTxID[:])
		binary.Write(&buf, binary.LittleEndian, in.PrevVout)
		encoding.WriteVarInt(&buf, uint64(len(in.ScriptSig)))
		buf.Write(in.ScriptSig)
		binary.Write(&buf, binary.LittleEndian, in.Sequence)
	}
	encoding.WriteVarInt(&buf, uint64(len(t.Outputs)))
	for _, out := range t.Outputs {
		binary.Write(&buf, binary.LittleEndian, out.Value)
		encoding.WriteVarInt(&buf, uint64(len(out.ScriptPubKey)))
		buf.Write(out.ScriptPubKey)
	}
	binary.Write(&buf, binary.LittleEndian, t.Locktime)
	return buf.Bytes()
}

// serializeWitness produces the full witness serialization for wtxid computation.
func serializeWitness(t *RawTx) []byte {
	var buf bytes.Buffer
	binary.Write(&buf, binary.LittleEndian, t.Version)
	buf.WriteByte(0x00) // marker
	buf.WriteByte(0x01) // flag
	encoding.WriteVarInt(&buf, uint64(len(t.Inputs)))
	for _, in := range t.Inputs {
		buf.Write(in.PrevTxID[:])
		binary.Write(&buf, binary.LittleEndian, in.PrevVout)
		encoding.WriteVarInt(&buf, uint64(len(in.ScriptSig)))
		buf.Write(in.ScriptSig)
		binary.Write(&buf, binary.LittleEndian, in.Sequence)
	}
	encoding.WriteVarInt(&buf, uint64(len(t.Outputs)))
	for _, out := range t.Outputs {
		binary.Write(&buf, binary.LittleEndian, out.Value)
		encoding.WriteVarInt(&buf, uint64(len(out.ScriptPubKey)))
		buf.Write(out.ScriptPubKey)
	}
	// Witness data
	for _, in := range t.Inputs {
		witness := in.Witness
		if witness == nil {
			witness = [][]byte{}
		}
		encoding.WriteVarInt(&buf, uint64(len(witness)))
		for _, item := range witness {
			encoding.WriteVarInt(&buf, uint64(len(item)))
			buf.Write(item)
		}
	}
	binary.Write(&buf, binary.LittleEndian, t.Locktime)
	return buf.Bytes()
}

func reverseHex(hash []byte) string {
	reversed := make([]byte, len(hash))
	for i := 0; i < len(hash); i++ {
		reversed[i] = hash[len(hash)-1-i]
	}
	return hex.EncodeToString(reversed)
}
