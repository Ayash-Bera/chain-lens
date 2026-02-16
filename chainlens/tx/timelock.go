package tx

// DetectRBF returns true if any input has sequence < 0xFFFFFFFE.
func DetectRBF(inputs []TxInput) bool {
	for _, in := range inputs {
		if in.Sequence < 0xFFFFFFFE {
			return true
		}
	}
	return false
}

// LocktimeType classifies the locktime value.
func LocktimeType(locktime uint32) string {
	if locktime == 0 {
		return "none"
	}
	if locktime < 500000000 {
		return "block_height"
	}
	return "unix_timestamp"
}

// RelTimelockInfo represents BIP68 relative timelock for an input.
type RelTimelockInfo struct {
	Enabled bool
	Type    string // "blocks" or "time"
	Value   int64
}

// DetectRelativeTimelock computes BIP68 relative timelock for an input.
// Only applies when tx version >= 2.
func DetectRelativeTimelock(sequence uint32, txVersion int32) RelTimelockInfo {
	// BIP68 only applies for version >= 2
	if txVersion < 2 {
		return RelTimelockInfo{Enabled: false}
	}

	// Bit 31 (disable flag): if set, relative timelock is disabled
	if sequence&(1<<31) != 0 {
		return RelTimelockInfo{Enabled: false}
	}

	// Bit 22 (type flag): if set, time-based; otherwise block-based
	masked := sequence & 0x0000FFFF
	if sequence&(1<<22) != 0 {
		// Time-based: value in 512-second increments
		return RelTimelockInfo{
			Enabled: true,
			Type:    "time",
			Value:   int64(masked) * 512,
		}
	}

	// Block-based
	return RelTimelockInfo{
		Enabled: true,
		Type:    "blocks",
		Value:   int64(masked),
	}
}
