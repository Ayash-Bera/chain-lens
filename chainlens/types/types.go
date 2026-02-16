package types

import "encoding/json"

// TxReport is the JSON output for a single transaction analysis.
type TxReport struct {
	Ok             bool            `json:"ok"`
	Network        string          `json:"network"`
	Segwit         bool            `json:"segwit"`
	TxID           string          `json:"txid"`
	WtxID          *string         `json:"wtxid"`
	Version        int32           `json:"version"`
	Locktime       uint32          `json:"locktime"`
	SizeBytes      int             `json:"size_bytes"`
	Weight         int             `json:"weight"`
	VBytes         int             `json:"vbytes"`
	TotalInputSats int64           `json:"total_input_sats"`
	TotalOutputSats int64          `json:"total_output_sats"`
	FeeSats        int64           `json:"fee_sats"`
	FeeRateSatVb   float64         `json:"fee_rate_sat_vb"`
	RBFSignaling   bool            `json:"rbf_signaling"`
	LocktimeType   string          `json:"locktime_type"`
	LocktimeValue  uint32          `json:"locktime_value"`
	SegwitSavings  *SegwitSavings  `json:"segwit_savings"`
	Vin            []VinEntry      `json:"vin"`
	Vout           []VoutEntry     `json:"vout"`
	Warnings       []Warning       `json:"warnings"`
}

// SegwitSavings holds the witness discount analysis.
type SegwitSavings struct {
	WitnessBytes    int     `json:"witness_bytes"`
	NonWitnessBytes int     `json:"non_witness_bytes"`
	TotalBytes      int     `json:"total_bytes"`
	WeightActual    int     `json:"weight_actual"`
	WeightIfLegacy  int     `json:"weight_if_legacy"`
	SavingsPct      float64 `json:"savings_pct"`
}

// VinEntry represents one input in the JSON output.
type VinEntry struct {
	TxID             string           `json:"txid"`
	Vout             uint32           `json:"vout"`
	Sequence         uint32           `json:"sequence"`
	ScriptSigHex     string           `json:"script_sig_hex"`
	ScriptAsm        string           `json:"script_asm"`
	Witness          []string         `json:"witness"`
	ScriptType       string           `json:"script_type"`
	Address          *string          `json:"address"`
	Prevout          PrevoutInfo      `json:"prevout"`
	RelativeTimelock RelativeTimelock `json:"relative_timelock"`
	WitnessScriptAsm string          `json:"witness_script_asm,omitempty"`
}

// PrevoutInfo holds the prevout data for an input.
type PrevoutInfo struct {
	ValueSats       int64  `json:"value_sats"`
	ScriptPubkeyHex string `json:"script_pubkey_hex"`
}

// RelativeTimelock represents BIP68 relative timelock info.
type RelativeTimelock struct {
	Enabled bool   `json:"enabled"`
	Type    string `json:"type,omitempty"`
	Value   int64  `json:"value,omitempty"`
}

// VoutEntry represents one output in the JSON output.
// OP_RETURN fields use custom marshaling to handle conditional inclusion.
type VoutEntry struct {
	N               int     `json:"n"`
	ValueSats       int64   `json:"value_sats"`
	ScriptPubkeyHex string  `json:"script_pubkey_hex"`
	ScriptAsm       string  `json:"script_asm"`
	ScriptType      string  `json:"script_type"`
	Address         *string `json:"address"`

	// OP_RETURN fields -- only present when script_type == "op_return"
	OpReturnDataHex  *string `json:"op_return_data_hex,omitempty"`
	OpReturnDataUTF8 *string `json:"op_return_data_utf8,omitempty"`
	OpReturnProtocol *string `json:"op_return_protocol,omitempty"`

	isOpReturn bool
}

// MarshalJSON custom marshaler to handle op_return_data_utf8 being null vs omitted.
func (v VoutEntry) MarshalJSON() ([]byte, error) {
	m := map[string]interface{}{
		"n":                 v.N,
		"value_sats":        v.ValueSats,
		"script_pubkey_hex": v.ScriptPubkeyHex,
		"script_asm":        v.ScriptAsm,
		"script_type":       v.ScriptType,
		"address":           v.Address,
	}

	if v.isOpReturn {
		if v.OpReturnDataHex != nil {
			m["op_return_data_hex"] = *v.OpReturnDataHex
		} else {
			m["op_return_data_hex"] = ""
		}
		// op_return_data_utf8: null if non-UTF8, string if valid
		if v.OpReturnDataUTF8 != nil {
			m["op_return_data_utf8"] = *v.OpReturnDataUTF8
		} else {
			m["op_return_data_utf8"] = nil
		}
		if v.OpReturnProtocol != nil {
			m["op_return_protocol"] = *v.OpReturnProtocol
		} else {
			m["op_return_protocol"] = "unknown"
		}
	}

	return json.Marshal(m)
}

// NewOpReturnVout creates a VoutEntry for an OP_RETURN output.
func NewOpReturnVout(n int, valueSats int64, scriptHex, scriptAsm, dataHex string, dataUTF8 *string, protocol string) VoutEntry {
	return VoutEntry{
		N:                n,
		ValueSats:        valueSats,
		ScriptPubkeyHex:  scriptHex,
		ScriptAsm:        scriptAsm,
		ScriptType:       "op_return",
		Address:          nil,
		OpReturnDataHex:  &dataHex,
		OpReturnDataUTF8: dataUTF8,
		OpReturnProtocol: &protocol,
		isOpReturn:       true,
	}
}

// Warning represents a warning entry.
type Warning struct {
	Code string `json:"code"`
}

// ErrorReport is the JSON output for errors.
type ErrorReport struct {
	Ok    bool       `json:"ok"`
	Error ErrorInfo  `json:"error"`
}

// ErrorInfo holds error details.
type ErrorInfo struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// BlockReport is the JSON output for block analysis.
type BlockReport struct {
	Ok          bool           `json:"ok"`
	Mode        string         `json:"mode"`
	BlockHeader BlockHeader    `json:"block_header"`
	TxCount     int            `json:"tx_count"`
	Coinbase    CoinbaseInfo   `json:"coinbase"`
	Transactions []TxReport   `json:"transactions"`
	BlockStats  BlockStats     `json:"block_stats"`
}

// BlockHeader holds parsed block header fields.
type BlockHeader struct {
	Version         int32  `json:"version"`
	PrevBlockHash   string `json:"prev_block_hash"`
	MerkleRoot      string `json:"merkle_root"`
	MerkleRootValid bool   `json:"merkle_root_valid"`
	Timestamp       uint32 `json:"timestamp"`
	Bits            string `json:"bits"`
	Nonce           uint32 `json:"nonce"`
	BlockHash       string `json:"block_hash"`
}

// CoinbaseInfo holds coinbase transaction details.
type CoinbaseInfo struct {
	BIP34Height     int64  `json:"bip34_height"`
	CoinbaseScriptHex string `json:"coinbase_script_hex"`
	TotalOutputSats int64  `json:"total_output_sats"`
}

// BlockStats holds aggregate block statistics.
type BlockStats struct {
	TotalFeesSats     int64              `json:"total_fees_sats"`
	TotalWeight       int                `json:"total_weight"`
	AvgFeeRateSatVb   float64            `json:"avg_fee_rate_sat_vb"`
	ScriptTypeSummary map[string]int     `json:"script_type_summary"`
}
