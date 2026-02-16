package tx

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"

	"chainlens/encoding"
)

// TxInput represents a parsed transaction input.
type TxInput struct {
	PrevTxID  [32]byte // raw wire-order bytes
	PrevVout  uint32
	ScriptSig []byte
	Sequence  uint32
	Witness   [][]byte // nil for legacy, populated for segwit
}

// PrevTxIDHex returns the previous txid in display (reversed) hex.
func (in *TxInput) PrevTxIDHex() string {
	reversed := make([]byte, 32)
	for i := 0; i < 32; i++ {
		reversed[i] = in.PrevTxID[31-i]
	}
	return hex.EncodeToString(reversed)
}

// TxOutput represents a parsed transaction output.
type TxOutput struct {
	Value        int64
	ScriptPubKey []byte
}

// RawTx represents a fully parsed raw transaction.
type RawTx struct {
	Version  int32
	Inputs   []TxInput
	Outputs  []TxOutput
	Locktime uint32
	IsSegwit bool

	// Byte tracking for weight calculation
	RawBytes        []byte // full serialized tx
	NonWitnessBytes int    // bytes in the non-witness serialization
	WitnessBytes    int    // bytes in witness data (including marker+flag)
}

// ParseRawTx parses a hex-encoded raw transaction.
func ParseRawTx(hexStr string) (*RawTx, error) {
	raw, err := hex.DecodeString(hexStr)
	if err != nil {
		return nil, fmt.Errorf("decoding hex: %w", err)
	}
	r := bytes.NewReader(raw)
	tx, err := parseFromReader(r, raw)
	if err != nil {
		return nil, err
	}
	if r.Len() != 0 {
		return nil, fmt.Errorf("trailing %d bytes after transaction", r.Len())
	}
	return tx, nil
}

// ParseRawTxFromReader parses a transaction from a reader, consuming exactly
// the bytes of one transaction. Used for block parsing.
func ParseRawTxFromReader(r *bytes.Reader) (*RawTx, error) {
	startPos, _ := r.Seek(0, io.SeekCurrent)
	tx, err := parseFromReader(r, nil)
	if err != nil {
		return nil, err
	}
	endPos, _ := r.Seek(0, io.SeekCurrent)
	// Capture the raw bytes
	raw := make([]byte, endPos-startPos)
	r.Seek(startPos, io.SeekStart)
	io.ReadFull(r, raw)
	tx.RawBytes = raw
	// Recompute witness/non-witness split
	tx.recomputeByteCounts()
	return tx, nil
}

func parseFromReader(r *bytes.Reader, rawBytes []byte) (*RawTx, error) {
	tx := &RawTx{RawBytes: rawBytes}

	// Version (4 bytes, little-endian)
	if err := binary.Read(r, binary.LittleEndian, &tx.Version); err != nil {
		return nil, fmt.Errorf("reading version: %w", err)
	}

	// Check for segwit marker (0x00 0x01)
	marker, err := r.ReadByte()
	if err != nil {
		return nil, fmt.Errorf("reading after version: %w", err)
	}

	if marker == 0x00 {
		// Potential segwit marker
		flag, err := r.ReadByte()
		if err != nil {
			return nil, fmt.Errorf("reading segwit flag: %w", err)
		}
		if flag != 0x01 {
			return nil, fmt.Errorf("invalid segwit flag: 0x%02x", flag)
		}
		tx.IsSegwit = true
	} else {
		// Not segwit -- the byte we read is the start of input count
		r.UnreadByte()
	}

	// Input count
	inputCount, err := encoding.ReadVarInt(r)
	if err != nil {
		return nil, fmt.Errorf("reading input count: %w", err)
	}

	// Parse inputs
	tx.Inputs = make([]TxInput, inputCount)
	for i := range tx.Inputs {
		if err := parseInput(r, &tx.Inputs[i]); err != nil {
			return nil, fmt.Errorf("parsing input %d: %w", i, err)
		}
	}

	// Output count
	outputCount, err := encoding.ReadVarInt(r)
	if err != nil {
		return nil, fmt.Errorf("reading output count: %w", err)
	}

	// Parse outputs
	tx.Outputs = make([]TxOutput, outputCount)
	for i := range tx.Outputs {
		if err := parseOutput(r, &tx.Outputs[i]); err != nil {
			return nil, fmt.Errorf("parsing output %d: %w", i, err)
		}
	}

	// Parse witness data if segwit
	if tx.IsSegwit {
		for i := range tx.Inputs {
			witnessCount, err := encoding.ReadVarInt(r)
			if err != nil {
				return nil, fmt.Errorf("reading witness count for input %d: %w", i, err)
			}
			tx.Inputs[i].Witness = make([][]byte, witnessCount)
			for j := uint64(0); j < witnessCount; j++ {
				itemLen, err := encoding.ReadVarInt(r)
				if err != nil {
					return nil, fmt.Errorf("reading witness item %d length for input %d: %w", j, i, err)
				}
				item, err := encoding.ReadBytes(r, int(itemLen))
				if err != nil {
					return nil, fmt.Errorf("reading witness item %d for input %d: %w", j, i, err)
				}
				tx.Inputs[i].Witness[j] = item
			}
		}
	}

	// Locktime (4 bytes)
	if err := binary.Read(r, binary.LittleEndian, &tx.Locktime); err != nil {
		return nil, fmt.Errorf("reading locktime: %w", err)
	}

	// Compute byte counts
	if rawBytes != nil {
		tx.recomputeByteCounts()
	}

	return tx, nil
}

func (tx *RawTx) recomputeByteCounts() {
	totalBytes := len(tx.RawBytes)
	if !tx.IsSegwit {
		tx.NonWitnessBytes = totalBytes
		tx.WitnessBytes = 0
		return
	}

	// For segwit, compute the non-witness serialization size
	var buf bytes.Buffer
	binary.Write(&buf, binary.LittleEndian, tx.Version)
	encoding.WriteVarInt(&buf, uint64(len(tx.Inputs)))
	for _, in := range tx.Inputs {
		buf.Write(in.PrevTxID[:])
		binary.Write(&buf, binary.LittleEndian, in.PrevVout)
		encoding.WriteVarInt(&buf, uint64(len(in.ScriptSig)))
		buf.Write(in.ScriptSig)
		binary.Write(&buf, binary.LittleEndian, in.Sequence)
	}
	encoding.WriteVarInt(&buf, uint64(len(tx.Outputs)))
	for _, out := range tx.Outputs {
		binary.Write(&buf, binary.LittleEndian, out.Value)
		encoding.WriteVarInt(&buf, uint64(len(out.ScriptPubKey)))
		buf.Write(out.ScriptPubKey)
	}
	binary.Write(&buf, binary.LittleEndian, tx.Locktime)

	tx.NonWitnessBytes = buf.Len()
	tx.WitnessBytes = totalBytes - tx.NonWitnessBytes
}

func parseInput(r *bytes.Reader, input *TxInput) error {
	// Previous output hash (32 bytes)
	if _, err := io.ReadFull(r, input.PrevTxID[:]); err != nil {
		return fmt.Errorf("reading prev txid: %w", err)
	}
	// Previous output index (4 bytes)
	if err := binary.Read(r, binary.LittleEndian, &input.PrevVout); err != nil {
		return fmt.Errorf("reading prev vout: %w", err)
	}
	// ScriptSig
	scriptLen, err := encoding.ReadVarInt(r)
	if err != nil {
		return fmt.Errorf("reading scriptsig length: %w", err)
	}
	input.ScriptSig, err = encoding.ReadBytes(r, int(scriptLen))
	if err != nil {
		return fmt.Errorf("reading scriptsig: %w", err)
	}
	// Sequence (4 bytes)
	if err := binary.Read(r, binary.LittleEndian, &input.Sequence); err != nil {
		return fmt.Errorf("reading sequence: %w", err)
	}
	return nil
}

func parseOutput(r *bytes.Reader, output *TxOutput) error {
	// Value (8 bytes)
	if err := binary.Read(r, binary.LittleEndian, &output.Value); err != nil {
		return fmt.Errorf("reading value: %w", err)
	}
	// ScriptPubKey
	scriptLen, err := encoding.ReadVarInt(r)
	if err != nil {
		return fmt.Errorf("reading scriptpubkey length: %w", err)
	}
	output.ScriptPubKey, err = encoding.ReadBytes(r, int(scriptLen))
	if err != nil {
		return fmt.Errorf("reading scriptpubkey: %w", err)
	}
	return nil
}
