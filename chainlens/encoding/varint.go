package encoding

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
)

// ReadVarInt reads a Bitcoin CompactSize unsigned integer.
func ReadVarInt(r *bytes.Reader) (uint64, error) {
	first, err := r.ReadByte()
	if err != nil {
		return 0, fmt.Errorf("reading varint prefix: %w", err)
	}
	switch {
	case first < 0xFD:
		return uint64(first), nil
	case first == 0xFD:
		var v uint16
		if err := binary.Read(r, binary.LittleEndian, &v); err != nil {
			return 0, fmt.Errorf("reading varint uint16: %w", err)
		}
		return uint64(v), nil
	case first == 0xFE:
		var v uint32
		if err := binary.Read(r, binary.LittleEndian, &v); err != nil {
			return 0, fmt.Errorf("reading varint uint32: %w", err)
		}
		return uint64(v), nil
	default: // 0xFF
		var v uint64
		if err := binary.Read(r, binary.LittleEndian, &v); err != nil {
			return 0, fmt.Errorf("reading varint uint64: %w", err)
		}
		return v, nil
	}
}

// ReadVarIntFromReader reads a Bitcoin CompactSize from an io.Reader.
func ReadVarIntFromReader(r io.Reader) (uint64, error) {
	var buf [1]byte
	if _, err := io.ReadFull(r, buf[:]); err != nil {
		return 0, err
	}
	first := buf[0]
	switch {
	case first < 0xFD:
		return uint64(first), nil
	case first == 0xFD:
		var v uint16
		if err := binary.Read(r, binary.LittleEndian, &v); err != nil {
			return 0, err
		}
		return uint64(v), nil
	case first == 0xFE:
		var v uint32
		if err := binary.Read(r, binary.LittleEndian, &v); err != nil {
			return 0, err
		}
		return uint64(v), nil
	default:
		var v uint64
		if err := binary.Read(r, binary.LittleEndian, &v); err != nil {
			return 0, err
		}
		return v, nil
	}
}

// WriteVarInt writes a Bitcoin CompactSize unsigned integer.
func WriteVarInt(w *bytes.Buffer, v uint64) {
	switch {
	case v < 0xFD:
		w.WriteByte(byte(v))
	case v <= 0xFFFF:
		w.WriteByte(0xFD)
		binary.Write(w, binary.LittleEndian, uint16(v))
	case v <= 0xFFFFFFFF:
		w.WriteByte(0xFE)
		binary.Write(w, binary.LittleEndian, uint32(v))
	default:
		w.WriteByte(0xFF)
		binary.Write(w, binary.LittleEndian, v)
	}
}

// ReadBytes reads exactly n bytes from a bytes.Reader.
func ReadBytes(r *bytes.Reader, n int) ([]byte, error) {
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, err
	}
	return buf, nil
}
