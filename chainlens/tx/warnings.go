package tx

// GenerateWarnings produces the list of warning codes for a transaction.
func GenerateWarnings(feeSats int64, feeRate float64, rbfSignaling bool, outputs []OutputInfo) []string {
	var warnings []string

	if feeSats > 1_000_000 || feeRate > 200 {
		warnings = append(warnings, "HIGH_FEE")
	}

	hasDust := false
	hasUnknown := false
	for _, out := range outputs {
		if out.ScriptType != "op_return" && out.ValueSats < 546 {
			hasDust = true
		}
		if out.ScriptType == "unknown" {
			hasUnknown = true
		}
	}

	if hasDust {
		warnings = append(warnings, "DUST_OUTPUT")
	}

	if hasUnknown {
		warnings = append(warnings, "UNKNOWN_OUTPUT_SCRIPT")
	}

	if rbfSignaling {
		warnings = append(warnings, "RBF_SIGNALING")
	}

	return warnings
}

// OutputInfo holds minimal info needed for warning generation.
type OutputInfo struct {
	ScriptType string
	ValueSats  int64
}
