package block

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sort"

	"chainlens/encoding"
	"chainlens/tx"
	"chainlens/types"
)

// AnalyzeBlockFile processes block and undo files, writing per-block JSON reports.
func AnalyzeBlockFile(blkPath, revPath, xorPath string) error {
	xorKey, err := os.ReadFile(xorPath)
	if err != nil {
		return fmt.Errorf("reading xor key: %w", err)
	}

	blkData, err := XORDecode(blkPath, xorKey)
	if err != nil {
		return fmt.Errorf("reading block file: %w", err)
	}

	revData, err := XORDecode(revPath, xorKey)
	if err != nil {
		return fmt.Errorf("reading rev file: %w", err)
	}

	blocks, err := ParseBlkFile(blkData)
	if err != nil {
		return fmt.Errorf("parsing block file: %w", err)
	}

	undos, err := ParseRevFile(revData)
	if err != nil {
		return fmt.Errorf("parsing rev file: %w", err)
	}

	if len(blocks) != len(undos) {
		return fmt.Errorf("block count (%d) != undo count (%d)", len(blocks), len(undos))
	}

	sortBlocksByHeight(blocks)

	os.MkdirAll("out", 0755)

	// Only process the first block from the file.
	report, err := analyzeBlock(blocks[0], undos[0])
	if err != nil {
		return fmt.Errorf("analyzing block 0: %w", err)
	}

	outPath := filepath.Join("out", report.BlockHeader.BlockHash+".json")
	data, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return fmt.Errorf("marshaling block report: %w", err)
	}
	if err := os.WriteFile(outPath, data, 0644); err != nil {
		return fmt.Errorf("writing %s: %w", outPath, err)
	}

	return nil
}

// AnalyzeBlockFileReturn is like AnalyzeBlockFile but returns reports in memory.
func AnalyzeBlockFileReturn(blkPath, revPath, xorPath string) ([]*types.BlockReport, error) {
	xorKey, err := os.ReadFile(xorPath)
	if err != nil {
		return nil, fmt.Errorf("reading xor key: %w", err)
	}

	blkData, err := XORDecode(blkPath, xorKey)
	if err != nil {
		return nil, fmt.Errorf("reading block file: %w", err)
	}

	revData, err := XORDecode(revPath, xorKey)
	if err != nil {
		return nil, fmt.Errorf("reading rev file: %w", err)
	}

	blocks, err := ParseBlkFile(blkData)
	if err != nil {
		return nil, fmt.Errorf("parsing block file: %w", err)
	}

	undos, err := ParseRevFile(revData)
	if err != nil {
		return nil, fmt.Errorf("parsing rev file: %w", err)
	}

	if len(blocks) != len(undos) {
		return nil, fmt.Errorf("block count (%d) != undo count (%d)", len(blocks), len(undos))
	}

	sortBlocksByHeight(blocks)

	var reports []*types.BlockReport
	for i, blk := range blocks {
		report, err := analyzeBlock(blk, undos[i])
		if err != nil {
			return nil, fmt.Errorf("analyzing block %d: %w", i, err)
		}
		reports = append(reports, report)
	}
	return reports, nil
}

func analyzeBlock(blk *RawBlock, undo *BlockUndo) (*types.BlockReport, error) {
	// Block hash
	headerHash := encoding.DoubleSHA256(blk.RawHeaderBytes)
	blockHash := reverseHex(headerHash[:])

	// Prev block hash
	prevBlockHash := reverseHex(blk.Header.PrevHash[:])

	// Merkle root from header (for display)
	headerMerkleRoot := reverseHex(blk.Header.MerkleRoot[:])

	// Compute merkle root from transactions
	txids := make([][32]byte, len(blk.Transactions))
	for i, rawTx := range blk.Transactions {
		txids[i] = tx.TxIDInternal(rawTx)
	}
	computedMerkle := ComputeMerkleRoot(txids)
	merkleValid := computedMerkle == blk.Header.MerkleRoot

	if !merkleValid {
		return nil, fmt.Errorf("merkle root mismatch: computed %s, header %s",
			reverseHex(computedMerkle[:]), headerMerkleRoot)
	}

	// Verify undo data has correct number of non-coinbase txs
	nonCoinbaseTxs := len(blk.Transactions) - 1
	if len(undo.Txs) != nonCoinbaseTxs {
		return nil, fmt.Errorf("undo tx count (%d) != non-coinbase tx count (%d)",
			len(undo.Txs), nonCoinbaseTxs)
	}

	// Analyze coinbase
	coinbaseTx := blk.Transactions[0]
	coinbaseScriptHex := hex.EncodeToString(coinbaseTx.Inputs[0].ScriptSig)
	bip34Height, _ := DecodeBIP34Height(coinbaseTx.Inputs[0].ScriptSig)

	var coinbaseOutputSats int64
	for _, out := range coinbaseTx.Outputs {
		coinbaseOutputSats += out.Value
	}

	// Build all transaction reports
	txReports := make([]types.TxReport, len(blk.Transactions))
	var totalFeesSats int64
	var totalWeight int
	scriptTypeCounts := make(map[string]int)

	// Coinbase tx (index 0)
	coinbaseReport := buildCoinbaseTxReport(coinbaseTx)
	txReports[0] = *coinbaseReport
	totalWeight += coinbaseReport.Weight
	for _, out := range coinbaseReport.Vout {
		scriptTypeCounts[out.ScriptType]++
	}

	// Non-coinbase txs
	for i := 1; i < len(blk.Transactions); i++ {
		rawTx := blk.Transactions[i]
		undoTx := undo.Txs[i-1]

		report, err := buildBlockTxReport(rawTx, undoTx)
		if err != nil {
			return nil, fmt.Errorf("analyzing tx %d: %w", i, err)
		}

		txReports[i] = *report
		totalFeesSats += report.FeeSats
		totalWeight += report.Weight

		for _, out := range report.Vout {
			scriptTypeCounts[out.ScriptType]++
		}
	}

	// Compute average fee rate
	var avgFeeRate float64
	totalVbytes := 0
	for i := 1; i < len(txReports); i++ {
		totalVbytes += txReports[i].VBytes
	}
	if totalVbytes > 0 {
		avgFeeRate = math.Round(float64(totalFeesSats)/float64(totalVbytes)*100) / 100
	}

	return &types.BlockReport{
		Ok:   true,
		Mode: "block",
		BlockHeader: types.BlockHeader{
			Version:         blk.Header.Version,
			PrevBlockHash:   prevBlockHash,
			MerkleRoot:      headerMerkleRoot,
			MerkleRootValid: merkleValid,
			Timestamp:       blk.Header.Timestamp,
			Bits:            fmt.Sprintf("%08x", blk.Header.Bits),
			Nonce:           blk.Header.Nonce,
			BlockHash:       blockHash,
		},
		TxCount: len(blk.Transactions),
		Coinbase: types.CoinbaseInfo{
			BIP34Height:       bip34Height,
			CoinbaseScriptHex: coinbaseScriptHex,
			TotalOutputSats:   coinbaseOutputSats,
		},
		Transactions: txReports,
		BlockStats: types.BlockStats{
			TotalFeesSats:     totalFeesSats,
			TotalWeight:       totalWeight,
			AvgFeeRateSatVb:   avgFeeRate,
			ScriptTypeSummary: scriptTypeCounts,
		},
	}, nil
}

// buildCoinbaseTxReport builds a TxReport for the coinbase transaction.
func buildCoinbaseTxReport(rawTx *tx.RawTx) *types.TxReport {
	txid := tx.ComputeTxID(rawTx)
	var wtxid *string
	if rawTx.IsSegwit {
		w := tx.ComputeWtxID(rawTx)
		wtxid = &w
	}

	sizeBytes := len(rawTx.RawBytes)
	var weight, vbytes int
	if !rawTx.IsSegwit {
		weight = sizeBytes * 4
		vbytes = sizeBytes
	} else {
		weight = rawTx.NonWitnessBytes*3 + sizeBytes
		vbytes = (weight + 3) / 4
	}

	var totalOutputSats int64
	voutEntries := make([]types.VoutEntry, len(rawTx.Outputs))
	for i, out := range rawTx.Outputs {
		totalOutputSats += out.Value
		scriptHex := hex.EncodeToString(out.ScriptPubKey)
		scriptType := tx.ClassifyOutputScript(out.ScriptPubKey)
		scriptAsm := tx.DisassembleScript(out.ScriptPubKey)
		address := tx.DeriveOutputAddress(scriptType, out.ScriptPubKey)

		if scriptType == "op_return" {
			opInfo := tx.DecodeOpReturn(out.ScriptPubKey)
			voutEntries[i] = types.NewOpReturnVout(i, out.Value, scriptHex, scriptAsm,
				opInfo.DataHex, opInfo.DataUTF8, opInfo.Protocol)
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
	}

	// Coinbase input
	vinEntries := make([]types.VinEntry, len(rawTx.Inputs))
	for i, in := range rawTx.Inputs {
		vinEntries[i] = types.VinEntry{
			TxID:         in.PrevTxIDHex(),
			Vout:         in.PrevVout,
			Sequence:     in.Sequence,
			ScriptSigHex: hex.EncodeToString(in.ScriptSig),
			ScriptAsm:    tx.DisassembleScript(in.ScriptSig),
			Witness:      tx.WitnessHex(in.Witness),
			ScriptType:   "unknown",
			Address:      nil,
			Prevout: types.PrevoutInfo{
				ValueSats:       0,
				ScriptPubkeyHex: "",
			},
			RelativeTimelock: types.RelativeTimelock{Enabled: false},
		}
	}

	var segwitSavings *types.SegwitSavings
	if rawTx.IsSegwit {
		info := tx.ComputeSegwitSavings(rawTx, weight)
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

	return &types.TxReport{
		Ok:              true,
		Network:         "mainnet",
		Segwit:          rawTx.IsSegwit,
		TxID:            txid,
		WtxID:           wtxid,
		Version:         rawTx.Version,
		Locktime:        rawTx.Locktime,
		SizeBytes:       sizeBytes,
		Weight:          weight,
		VBytes:          vbytes,
		TotalInputSats:  0,
		TotalOutputSats: totalOutputSats,
		FeeSats:         0,
		FeeRateSatVb:    0,
		RBFSignaling:    false,
		LocktimeType:    tx.LocktimeType(rawTx.Locktime),
		LocktimeValue:   rawTx.Locktime,
		SegwitSavings:   segwitSavings,
		Vin:             vinEntries,
		Vout:            voutEntries,
		Warnings:        []types.Warning{},
	}
}

// buildBlockTxReport builds a TxReport for a non-coinbase block transaction.
func buildBlockTxReport(rawTx *tx.RawTx, undoTx UndoTx) (*types.TxReport, error) {
	if len(undoTx.Inputs) != len(rawTx.Inputs) {
		return nil, fmt.Errorf("undo input count (%d) != tx input count (%d)",
			len(undoTx.Inputs), len(rawTx.Inputs))
	}

	txid := tx.ComputeTxID(rawTx)
	var wtxid *string
	if rawTx.IsSegwit {
		w := tx.ComputeWtxID(rawTx)
		wtxid = &w
	}

	var totalInputSats, totalOutputSats int64

	// Build vin
	vinEntries := make([]types.VinEntry, len(rawTx.Inputs))
	for i, in := range rawTx.Inputs {
		undo := undoTx.Inputs[i]
		totalInputSats += undo.ValueSats

		scriptType := tx.ClassifyInputScript(undo.ScriptPubkey, in.ScriptSig, in.Witness)
		address := tx.DeriveInputAddress(undo.ScriptPubkey)
		rtl := tx.DetectRelativeTimelock(in.Sequence, rawTx.Version)

		entry := types.VinEntry{
			TxID:         in.PrevTxIDHex(),
			Vout:         in.PrevVout,
			Sequence:     in.Sequence,
			ScriptSigHex: hex.EncodeToString(in.ScriptSig),
			ScriptAsm:    tx.DisassembleScript(in.ScriptSig),
			Witness:      tx.WitnessHex(in.Witness),
			ScriptType:   scriptType,
			Address:      address,
			Prevout: types.PrevoutInfo{
				ValueSats:       undo.ValueSats,
				ScriptPubkeyHex: undo.ScriptPubkeyHex,
			},
			RelativeTimelock: types.RelativeTimelock{
				Enabled: rtl.Enabled,
				Type:    rtl.Type,
				Value:   rtl.Value,
			},
		}

		if (scriptType == "p2wsh" || scriptType == "p2sh-p2wsh") && len(in.Witness) > 0 {
			lastWitness := in.Witness[len(in.Witness)-1]
			entry.WitnessScriptAsm = tx.DisassembleScript(lastWitness)
		}

		vinEntries[i] = entry
	}

	// Build vout
	voutEntries := make([]types.VoutEntry, len(rawTx.Outputs))
	outputInfos := make([]tx.OutputInfo, len(rawTx.Outputs))
	for i, out := range rawTx.Outputs {
		totalOutputSats += out.Value
		scriptHex := hex.EncodeToString(out.ScriptPubKey)
		scriptType := tx.ClassifyOutputScript(out.ScriptPubKey)
		scriptAsm := tx.DisassembleScript(out.ScriptPubKey)
		address := tx.DeriveOutputAddress(scriptType, out.ScriptPubKey)

		if scriptType == "op_return" {
			opInfo := tx.DecodeOpReturn(out.ScriptPubKey)
			voutEntries[i] = types.NewOpReturnVout(i, out.Value, scriptHex, scriptAsm,
				opInfo.DataHex, opInfo.DataUTF8, opInfo.Protocol)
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
		outputInfos[i] = tx.OutputInfo{ScriptType: scriptType, ValueSats: out.Value}
	}

	sizeBytes := len(rawTx.RawBytes)
	feeSats := totalInputSats - totalOutputSats

	var weight, vbytes int
	if !rawTx.IsSegwit {
		weight = sizeBytes * 4
		vbytes = sizeBytes
	} else {
		weight = rawTx.NonWitnessBytes*3 + sizeBytes
		vbytes = (weight + 3) / 4
	}

	var feeRate float64
	if vbytes > 0 {
		feeRate = math.Round(float64(feeSats)/float64(vbytes)*100) / 100
	}

	rbfSignaling := tx.DetectRBF(rawTx.Inputs)
	warningCodes := tx.GenerateWarnings(feeSats, feeRate, rbfSignaling, outputInfos)
	warnings := make([]types.Warning, len(warningCodes))
	for i, code := range warningCodes {
		warnings[i] = types.Warning{Code: code}
	}
	if warnings == nil {
		warnings = []types.Warning{}
	}

	var segwitSavings *types.SegwitSavings
	if rawTx.IsSegwit {
		info := tx.ComputeSegwitSavings(rawTx, weight)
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

	return &types.TxReport{
		Ok:              true,
		Network:         "mainnet",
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
		LocktimeType:    tx.LocktimeType(rawTx.Locktime),
		LocktimeValue:   rawTx.Locktime,
		SegwitSavings:   segwitSavings,
		Vin:             vinEntries,
		Vout:            voutEntries,
		Warnings:        warnings,
	}, nil
}

// sortBlocksByHeight sorts blocks by BIP34 coinbase height (ascending).
// Blocks in blk*.dat may be stored in network receipt order, while undo records
// in rev*.dat are stored in chain connection order (by height). Sorting blocks
// by height ensures correct 1:1 alignment with undo records.
func sortBlocksByHeight(blocks []*RawBlock) {
	sort.Slice(blocks, func(i, j int) bool {
		hi, _ := DecodeBIP34Height(blocks[i].Transactions[0].Inputs[0].ScriptSig)
		hj, _ := DecodeBIP34Height(blocks[j].Transactions[0].Inputs[0].ScriptSig)
		return hi < hj
	})
}

func reverseHex(data []byte) string {
	reversed := make([]byte, len(data))
	for i := 0; i < len(data); i++ {
		reversed[i] = data[len(data)-1-i]
	}
	return hex.EncodeToString(reversed)
}
