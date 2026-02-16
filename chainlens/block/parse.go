package block

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"

	"chainlens/encoding"
	"chainlens/tx"
)

const MainnetMagic uint32 = 0xD9B4BEF9

// RawBlock represents a parsed block from a blk*.dat file.
type RawBlock struct {
	Header         BlockHeader80
	RawHeaderBytes []byte
	Transactions   []*tx.RawTx
}

// BlockHeader80 represents the 80-byte block header.
type BlockHeader80 struct {
	Version    int32
	PrevHash   [32]byte
	MerkleRoot [32]byte
	Timestamp  uint32
	Bits       uint32
	Nonce      uint32
}

// ParseBlkFile parses all blocks from a decoded blk*.dat byte slice.
func ParseBlkFile(data []byte) ([]*RawBlock, error) {
	r := bytes.NewReader(data)
	var blocks []*RawBlock

	for r.Len() > 0 {
		// Try to read magic bytes
		var magic uint32
		if err := binary.Read(r, binary.LittleEndian, &magic); err != nil {
			if err == io.EOF || err == io.ErrUnexpectedEOF {
				break
			}
			return nil, fmt.Errorf("reading magic: %w", err)
		}

		// Skip zero padding
		if magic == 0 {
			// Unread 3 bytes since we read 4 bytes of zeros but only want to skip 1
			// Actually let's just continue scanning byte by byte for magic
			r.Seek(-3, io.SeekCurrent)
			continue
		}

		if magic != MainnetMagic {
			return nil, fmt.Errorf("unexpected magic: 0x%08x at offset %d", magic, int64(len(data))-int64(r.Len())-4)
		}

		var blockSize uint32
		if err := binary.Read(r, binary.LittleEndian, &blockSize); err != nil {
			return nil, fmt.Errorf("reading block size: %w", err)
		}

		blockData := make([]byte, blockSize)
		if _, err := io.ReadFull(r, blockData); err != nil {
			return nil, fmt.Errorf("reading block data (%d bytes): %w", blockSize, err)
		}

		blk, err := parseBlock(blockData)
		if err != nil {
			return nil, fmt.Errorf("parsing block: %w", err)
		}
		blocks = append(blocks, blk)
	}
	return blocks, nil
}

func parseBlock(data []byte) (*RawBlock, error) {
	if len(data) < 80 {
		return nil, fmt.Errorf("block data too short: %d bytes", len(data))
	}

	blk := &RawBlock{
		RawHeaderBytes: make([]byte, 80),
	}
	copy(blk.RawHeaderBytes, data[:80])

	r := bytes.NewReader(data)

	// Parse 80-byte header
	binary.Read(r, binary.LittleEndian, &blk.Header.Version)
	io.ReadFull(r, blk.Header.PrevHash[:])
	io.ReadFull(r, blk.Header.MerkleRoot[:])
	binary.Read(r, binary.LittleEndian, &blk.Header.Timestamp)
	binary.Read(r, binary.LittleEndian, &blk.Header.Bits)
	binary.Read(r, binary.LittleEndian, &blk.Header.Nonce)

	// Parse transaction count
	txCount, err := encoding.ReadVarInt(r)
	if err != nil {
		return nil, fmt.Errorf("reading tx count: %w", err)
	}

	// Parse transactions
	blk.Transactions = make([]*tx.RawTx, txCount)
	for i := uint64(0); i < txCount; i++ {
		rawTx, err := tx.ParseRawTxFromReader(r)
		if err != nil {
			return nil, fmt.Errorf("parsing tx %d of %d: %w", i, txCount, err)
		}
		blk.Transactions[i] = rawTx
	}

	return blk, nil
}
