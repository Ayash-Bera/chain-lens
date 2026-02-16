package tx

import "math"

// ComputeFees calculates fee_sats, fee_rate_sat_vb, size_bytes, weight, vbytes.
func ComputeFees(t *RawTx, totalInputSats, totalOutputSats int64) (feeSats int64, feeRate float64, sizeBytes, weight, vbytes int) {
	feeSats = totalInputSats - totalOutputSats
	sizeBytes = len(t.RawBytes)

	if !t.IsSegwit {
		weight = sizeBytes * 4
		vbytes = sizeBytes
	} else {
		// BIP141: weight = base_size * 3 + total_size
		// base_size = non-witness bytes, total_size = full serialized size
		weight = t.NonWitnessBytes*3 + sizeBytes
		vbytes = (weight + 3) / 4
	}

	if vbytes > 0 {
		feeRate = math.Round(float64(feeSats)/float64(vbytes)*100) / 100
	}

	return
}

// SegwitSavingsInfo holds the segwit savings analysis.
type SegwitSavingsInfo struct {
	WitnessBytes    int
	NonWitnessBytes int
	TotalBytes      int
	WeightActual    int
	WeightIfLegacy  int
	SavingsPct      float64
}

// ComputeSegwitSavings computes the segwit discount analysis.
// Returns nil for non-segwit transactions.
func ComputeSegwitSavings(t *RawTx, weight int) *SegwitSavingsInfo {
	if !t.IsSegwit {
		return nil
	}

	totalBytes := len(t.RawBytes)
	witnessBytes := t.WitnessBytes
	nonWitnessBytes := t.NonWitnessBytes
	weightIfLegacy := totalBytes * 4

	var savingsPct float64
	if weightIfLegacy > 0 {
		savingsPct = math.Round((1.0-float64(weight)/float64(weightIfLegacy))*10000) / 100
	}

	return &SegwitSavingsInfo{
		WitnessBytes:    witnessBytes,
		NonWitnessBytes: nonWitnessBytes,
		TotalBytes:      totalBytes,
		WeightActual:    weight,
		WeightIfLegacy:  weightIfLegacy,
		SavingsPct:      savingsPct,
	}
}
