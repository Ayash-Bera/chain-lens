package block

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"

	"chainlens/encoding"
)

// UndoInput represents the prevout data for a single input from undo data.
type UndoInput struct {
	ValueSats       int64
	ScriptPubkeyHex string
	ScriptPubkey    []byte
}

// UndoTx represents undo data for a single non-coinbase transaction.
type UndoTx struct {
	Inputs []UndoInput
}

// BlockUndo represents undo data for a single block.
type BlockUndo struct {
	Txs []UndoTx
}

// ParseRevFile parses all BlockUndo records from decoded rev*.dat bytes.
func ParseRevFile(data []byte) ([]*BlockUndo, error) {
	r := bytes.NewReader(data)
	var undos []*BlockUndo

	for r.Len() > 0 {
		var magic uint32
		if err := binary.Read(r, binary.LittleEndian, &magic); err != nil {
			if err == io.EOF || err == io.ErrUnexpectedEOF {
				break
			}
			return nil, err
		}

		if magic == 0 {
			r.Seek(-3, io.SeekCurrent)
			continue
		}

		if magic != MainnetMagic {
			return nil, fmt.Errorf("rev: unexpected magic: 0x%08x", magic)
		}

		var size uint32
		if err := binary.Read(r, binary.LittleEndian, &size); err != nil {
			return nil, err
		}

		undoData := make([]byte, size)
		if _, err := io.ReadFull(r, undoData); err != nil {
			return nil, fmt.Errorf("reading undo data (%d bytes): %w", size, err)
		}

		undo, err := parseBlockUndo(undoData)
		if err != nil {
			return nil, fmt.Errorf("parsing block undo: %w", err)
		}
		undos = append(undos, undo)

		// Skip 32-byte checksum hash after each undo record
		if r.Len() >= 32 {
			r.Seek(32, io.SeekCurrent)
		}
	}
	return undos, nil
}

func parseBlockUndo(data []byte) (*BlockUndo, error) {
	r := bytes.NewReader(data)

	// Number of non-coinbase transactions (vector count = CompactSize)
	txCount, err := encoding.ReadVarInt(r)
	if err != nil {
		return nil, fmt.Errorf("reading undo tx count: %w", err)
	}

	undo := &BlockUndo{Txs: make([]UndoTx, txCount)}
	for i := uint64(0); i < txCount; i++ {
		// Number of inputs for this tx (vector count = CompactSize)
		inputCount, err := encoding.ReadVarInt(r)
		if err != nil {
			return nil, fmt.Errorf("tx %d: reading input count: %w", i, err)
		}

		undo.Txs[i].Inputs = make([]UndoInput, inputCount)
		for j := uint64(0); j < inputCount; j++ {
			// Read nCode: encodes height and coinbase flag
			// nCode = height*2 + coinbase
			nCode, err := readCoreVarInt(r)
			if err != nil {
				return nil, fmt.Errorf("tx %d input %d: reading nCode: %w", i, j, err)
			}

			// If height > 0, a version varint follows (legacy undo format)
			height := nCode >> 1
			if height > 0 {
				if _, err := readCoreVarInt(r); err != nil {
					return nil, fmt.Errorf("tx %d input %d: reading version: %w", i, j, err)
				}
			}

			// Compressed amount
			compAmount, err := readCoreVarInt(r)
			if err != nil {
				return nil, fmt.Errorf("tx %d input %d: reading compressed amount: %w", i, j, err)
			}
			valueSats := DecompressAmount(compAmount)

			// Compressed script
			nSize, err := readCoreVarInt(r)
			if err != nil {
				return nil, fmt.Errorf("tx %d input %d: reading nSize: %w", i, j, err)
			}

			scriptPubkey, err := decompressScript(r, nSize)
			if err != nil {
				return nil, fmt.Errorf("tx %d input %d: decompressing script (nSize=%d): %w", i, j, nSize, err)
			}

			undo.Txs[i].Inputs[j] = UndoInput{
				ValueSats:       valueSats,
				ScriptPubkeyHex: hex.EncodeToString(scriptPubkey),
				ScriptPubkey:    scriptPubkey,
			}
		}
	}

	return undo, nil
}

// readCoreVarInt reads a Bitcoin Core serialization varint.
// This is different from CompactSize! Bitcoin Core uses a variable-length encoding
// where each byte uses 7 bits for data and the high bit indicates continuation.
// The encoding is: read bytes while MSB is set, accumulating 7 bits at a time.
func readCoreVarInt(r *bytes.Reader) (uint64, error) {
	var n uint64
	for {
		b, err := r.ReadByte()
		if err != nil {
			return 0, err
		}
		n = (n << 7) | uint64(b&0x7F)
		if b&0x80 == 0 {
			return n, nil
		}
		n++
	}
}

// DecompressAmount decompresses a Bitcoin Core compressed txout amount.
func DecompressAmount(x uint64) int64 {
	if x == 0 {
		return 0
	}
	x--
	e := x % 10
	x /= 10
	var n uint64
	if e < 9 {
		d := (x%9 + 1)
		x /= 9
		n = x*10 + d
	} else {
		n = x + 1
	}
	for e > 0 {
		n *= 10
		e--
	}
	return int64(n)
}

func decompressScript(r *bytes.Reader, nSize uint64) ([]byte, error) {
	switch nSize {
	case 0: // P2PKH
		hash := make([]byte, 20)
		if _, err := io.ReadFull(r, hash); err != nil {
			return nil, err
		}
		script := make([]byte, 25)
		script[0] = 0x76
		script[1] = 0xa9
		script[2] = 0x14
		copy(script[3:23], hash)
		script[23] = 0x88
		script[24] = 0xac
		return script, nil

	case 1: // P2SH
		hash := make([]byte, 20)
		if _, err := io.ReadFull(r, hash); err != nil {
			return nil, err
		}
		script := make([]byte, 23)
		script[0] = 0xa9
		script[1] = 0x14
		copy(script[2:22], hash)
		script[22] = 0x87
		return script, nil

	case 2, 3: // Compressed pubkey P2PK
		xcoord := make([]byte, 32)
		if _, err := io.ReadFull(r, xcoord); err != nil {
			return nil, err
		}
		// Reconstruct: OP_PUSHBYTES_33 <02|03><x> OP_CHECKSIG
		script := make([]byte, 35)
		script[0] = 0x21 // push 33 bytes
		script[1] = byte(nSize)
		copy(script[2:34], xcoord)
		script[34] = 0xac
		return script, nil

	case 4, 5: // Uncompressed pubkey P2PK (stored as 32-byte x-coord)
		xcoord := make([]byte, 32)
		if _, err := io.ReadFull(r, xcoord); err != nil {
			return nil, err
		}
		// We can't recover the full y-coordinate without EC math.
		// Store as compressed form for classification purposes.
		script := make([]byte, 35)
		script[0] = 0x21
		if nSize == 4 {
			script[1] = 0x02
		} else {
			script[1] = 0x03
		}
		copy(script[2:34], xcoord)
		script[34] = 0xac
		return script, nil

	default: // nSize >= 6: raw script, length = nSize - 6
		scriptLen := nSize - 6
		script := make([]byte, scriptLen)
		if _, err := io.ReadFull(r, script); err != nil {
			return nil, err
		}
		return script, nil
	}
}

// ReadCompactSize reads a Bitcoin CompactSize varint (used in some undo contexts).
func ReadCompactSize(r *bytes.Reader) (uint64, error) {
	return encoding.ReadVarInt(r)
}
