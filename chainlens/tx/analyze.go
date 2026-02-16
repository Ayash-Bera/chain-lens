package tx

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"chainlens/types"
)

// FixtureInput represents the JSON fixture input format.
type FixtureInput struct {
	Network  string          `json:"network"`
	RawTx    string          `json:"raw_tx"`
	Prevouts []FixturePrevout `json:"prevouts"`
}

// FixturePrevout represents a prevout in the fixture.
type FixturePrevout struct {
	TxID            string `json:"txid"`
	Vout            uint32 `json:"vout"`
	ValueSats       int64  `json:"value_sats"`
	ScriptPubkeyHex string `json:"script_pubkey_hex"`
}

// MatchedPrevout holds a prevout matched to an input.
type MatchedPrevout struct {
	ValueSats       int64
	ScriptPubkeyHex string
	ScriptPubkey    []byte
}

// AnalyzeTx runs the full transaction analysis pipeline.
func AnalyzeTx(fixture FixtureInput) (*types.TxReport, error) {
	// 1. Parse raw transaction
	rawTx, err := ParseRawTx(fixture.RawTx)
	if err != nil {
		return nil, fmt.Errorf("parsing raw tx: %w", err)
	}

	// 2. Match prevouts to inputs by (txid, vout)
	prevoutMap := make(map[string]FixturePrevout)
	for _, p := range fixture.Prevouts {
		key := fmt.Sprintf("%s:%d", p.TxID, p.Vout)
		if _, exists := prevoutMap[key]; exists {
			return nil, fmt.Errorf("duplicate prevout: %s", key)
		}
		prevoutMap[key] = p
	}

	matched := make([]MatchedPrevout, len(rawTx.Inputs))
	for i, in := range rawTx.Inputs {
		key := fmt.Sprintf("%s:%d", in.PrevTxIDHex(), in.PrevVout)
		p, ok := prevoutMap[key]
		if !ok {
			return nil, fmt.Errorf("missing prevout for input %d: %s", i, key)
		}
		scriptBytes, err := hex.DecodeString(p.ScriptPubkeyHex)
		if err != nil {
			return nil, fmt.Errorf("decoding prevout script for input %d: %w", i, err)
		}
		matched[i] = MatchedPrevout{
			ValueSats:       p.ValueSats,
			ScriptPubkeyHex: p.ScriptPubkeyHex,
			ScriptPubkey:    scriptBytes,
		}
		delete(prevoutMap, key)
	}

	if len(prevoutMap) > 0 {
		return nil, fmt.Errorf("unmatched prevouts remaining: %d", len(prevoutMap))
	}

	// 3. Compute txid/wtxid
	txid := ComputeTxID(rawTx)
	var wtxid *string
	if rawTx.IsSegwit {
		w := ComputeWtxID(rawTx)
		wtxid = &w
	}

	// 4. Compute fees and weight
	var totalInputSats, totalOutputSats int64
	for _, m := range matched {
		totalInputSats += m.ValueSats
	}
	for _, out := range rawTx.Outputs {
		totalOutputSats += out.Value
	}

	feeSats, feeRate, sizeBytes, weight, vbytes := ComputeFees(rawTx, totalInputSats, totalOutputSats)

	// 5. RBF and locktime
	rbfSignaling := DetectRBF(rawTx.Inputs)
	ltType := LocktimeType(rawTx.Locktime)

	// 6. Segwit savings
	var segwitSavings *types.SegwitSavings
	if rawTx.IsSegwit {
		info := ComputeSegwitSavings(rawTx, weight)
		if info != nil {
			segwitSavings = &types.SegwitSavings{
				WitnessBytes:    info.WitnessBytes,
				NonWitnessBytes: info.NonWitnessBytes,
				TotalBytes:      info.TotalBytes,
				WeightActual:    info.WeightActual,
				WeightIfLegacy:  info.WeightIfLegacy,
				SavingsPct:      info.SavingsPct,
			}
		}
	}

	// 7. Build vin entries
	vinEntries := make([]types.VinEntry, len(rawTx.Inputs))
	for i, in := range rawTx.Inputs {
		m := matched[i]
		scriptType := ClassifyInputScript(m.ScriptPubkey, in.ScriptSig, in.Witness)
		address := DeriveInputAddress(m.ScriptPubkey)
		rtl := DetectRelativeTimelock(in.Sequence, rawTx.Version)

		entry := types.VinEntry{
			TxID:         in.PrevTxIDHex(),
			Vout:         in.PrevVout,
			Sequence:     in.Sequence,
			ScriptSigHex: hex.EncodeToString(in.ScriptSig),
			ScriptAsm:    DisassembleScript(in.ScriptSig),
			Witness:      WitnessHex(in.Witness),
			ScriptType:   scriptType,
			Address:      address,
			Prevout: types.PrevoutInfo{
				ValueSats:       m.ValueSats,
				ScriptPubkeyHex: m.ScriptPubkeyHex,
			},
			RelativeTimelock: types.RelativeTimelock{
				Enabled: rtl.Enabled,
				Type:    rtl.Type,
				Value:   rtl.Value,
			},
		}

		// witness_script_asm for p2wsh and p2sh-p2wsh
		if (scriptType == "p2wsh" || scriptType == "p2sh-p2wsh") && len(in.Witness) > 0 {
			lastWitness := in.Witness[len(in.Witness)-1]
			entry.WitnessScriptAsm = DisassembleScript(lastWitness)
		}

		vinEntries[i] = entry
	}

	// 8. Build vout entries
	voutEntries := make([]types.VoutEntry, len(rawTx.Outputs))
	outputInfos := make([]OutputInfo, len(rawTx.Outputs))
	for i, out := range rawTx.Outputs {
		scriptHex := hex.EncodeToString(out.ScriptPubKey)
		scriptType := ClassifyOutputScript(out.ScriptPubKey)
		scriptAsm := DisassembleScript(out.ScriptPubKey)
		address := DeriveOutputAddress(scriptType, out.ScriptPubKey)

		if scriptType == "op_return" {
			opInfo := DecodeOpReturn(out.ScriptPubKey)
			voutEntries[i] = types.NewOpReturnVout(
				i, out.Value, scriptHex, scriptAsm,
				opInfo.DataHex, opInfo.DataUTF8, opInfo.Protocol,
			)
		} else {
			voutEntries[i] = types.VoutEntry{
				N:               i,
				ValueSats:       out.Value,
				ScriptPubkeyHex: scriptHex,
				ScriptAsm:       scriptAsm,
				ScriptType:      scriptType,
				Address:         address,
			}
		}

		outputInfos[i] = OutputInfo{ScriptType: scriptType, ValueSats: out.Value}
	}

	// 9. Warnings
	warningCodes := GenerateWarnings(feeSats, feeRate, rbfSignaling, outputInfos)
	warnings := make([]types.Warning, len(warningCodes))
	for i, code := range warningCodes {
		warnings[i] = types.Warning{Code: code}
	}
	// Ensure warnings is empty array not null
	if warnings == nil {
		warnings = []types.Warning{}
	}

	report := &types.TxReport{
		Ok:              true,
		Network:         fixture.Network,
		Segwit:          rawTx.IsSegwit,
		TxID:            txid,
		WtxID:           wtxid,
		Version:         rawTx.Version,
		Locktime:        rawTx.Locktime,
		SizeBytes:       sizeBytes,
		Weight:          weight,
		VBytes:          vbytes,
		TotalInputSats:  totalInputSats,
		TotalOutputSats: totalOutputSats,
		FeeSats:         feeSats,
		FeeRateSatVb:    feeRate,
		RBFSignaling:    rbfSignaling,
		LocktimeType:    ltType,
		LocktimeValue:   rawTx.Locktime,
		SegwitSavings:   segwitSavings,
		Vin:             vinEntries,
		Vout:            voutEntries,
		Warnings:        warnings,
	}

	// Write to out/<txid>.json
	os.MkdirAll("out", 0755)
	outPath := filepath.Join("out", txid+".json")
	outData, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("marshaling report: %w", err)
	}
	if err := os.WriteFile(outPath, outData, 0644); err != nil {
		return nil, fmt.Errorf("writing output file: %w", err)
	}

	return report, nil
}
