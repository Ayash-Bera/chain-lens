package web

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"chainlens/block"
	"chainlens/tx"
	"chainlens/types"
)

// txCache holds the last analyzed block's full transaction reports keyed by txid.
// Populated on each block analysis request so the /api/tx/{txid} endpoint can
// serve full vin/vout details without re-parsing files.
var (
	txCacheMu sync.RWMutex
	txCache   = map[string]*types.TxReport{}
)

// webTxSummary is a stripped-down tx report for the block web API.
// Sending full vin/vout arrays (with witness data, ASM, etc.) for every
// transaction in a block blows up the response to 50-200 MB. The block
// UI only needs these summary fields.
type webTxSummary struct {
	TxID        string  `json:"txid"`
	InputCount  int     `json:"input_count"`
	OutputCount int     `json:"output_count"`
	FeeSats     int64   `json:"fee_sats"`
	FeeRate     float64 `json:"fee_rate_sat_vb"`
	VBytes      int     `json:"vbytes"`
	Weight      int     `json:"weight"`
	Segwit      bool    `json:"segwit"`
}

// webBlockReport mirrors BlockReport but replaces the full Transactions
// slice with lightweight summaries.
type webBlockReport struct {
	Ok          bool               `json:"ok"`
	Mode        string             `json:"mode"`
	BlockHeader types.BlockHeader  `json:"block_header"`
	TxCount     int                `json:"tx_count"`
	Coinbase    types.CoinbaseInfo `json:"coinbase"`
	Transactions []webTxSummary   `json:"transactions"`
	BlockStats  types.BlockStats   `json:"block_stats"`
}

func toWebReport(r *types.BlockReport) webBlockReport {
	txSums := make([]webTxSummary, len(r.Transactions))
	for i, t := range r.Transactions {
		txSums[i] = webTxSummary{
			TxID:        t.TxID,
			InputCount:  len(t.Vin),
			OutputCount: len(t.Vout),
			FeeSats:     t.FeeSats,
			FeeRate:     t.FeeRateSatVb,
			VBytes:      t.VBytes,
			Weight:      t.Weight,
			Segwit:      t.Segwit,
		}
	}
	return webBlockReport{
		Ok:           r.Ok,
		Mode:         r.Mode,
		BlockHeader:  r.BlockHeader,
		TxCount:      r.TxCount,
		Coinbase:     r.Coinbase,
		Transactions: txSums,
		BlockStats:   r.BlockStats,
	}
}

func StartServer(port int) {
	mux := http.NewServeMux()

	mux.HandleFunc("/api/health", handleHealth)
	mux.HandleFunc("/api/analyze", handleAnalyzeTx)
	mux.HandleFunc("/api/analyze/tx", handleAnalyzeTx)
	mux.HandleFunc("/api/analyze/block", handleAnalyzeBlock)
	mux.HandleFunc("/api/tx/", handleGetTx)
	mux.Handle("/fixtures/", http.StripPrefix("/fixtures/", http.FileServer(http.Dir("fixtures"))))
	mux.HandleFunc("/", handleIndex)

	addr := fmt.Sprintf(":%d", port)
	fmt.Printf("http://localhost:%d\n", port)

	if err := http.ListenAndServe(addr, mux); err != nil {
		fmt.Fprintf(os.Stderr, "server error: %v\n", err)
		os.Exit(1)
	}
}

func handleHealth(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Write([]byte(`{"ok":true}`))
}

func handleAnalyzeTx(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
		return
	}

	body, err := io.ReadAll(r.Body)
	if err != nil {
		writeError(w, "READ_ERROR", err.Error())
		return
	}

	var fixture tx.FixtureInput
	if err := json.Unmarshal(body, &fixture); err != nil {
		writeError(w, "PARSE_ERROR", err.Error())
		return
	}

	report, err := tx.AnalyzeTx(fixture)
	if err != nil {
		writeError(w, "TX_ERROR", err.Error())
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(report)
}

func handleAnalyzeBlock(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
		return
	}

	// 32 MB in-memory threshold; anything larger spills to temp disk files.
	if err := r.ParseMultipartForm(32 << 20); err != nil {
		writeError(w, "PARSE_ERROR", err.Error())
		return
	}

	tmpDir, err := os.MkdirTemp("", "chainlens-block-*")
	if err != nil {
		writeError(w, "IO_ERROR", err.Error())
		return
	}
	defer os.RemoveAll(tmpDir)

	saveUpload := func(field, name string) (string, error) {
		f, _, err := r.FormFile(field)
		if err != nil {
			return "", err
		}
		defer f.Close()
		path := filepath.Join(tmpDir, name)
		out, err := os.Create(path)
		if err != nil {
			return "", err
		}
		defer out.Close()
		if _, err := io.Copy(out, f); err != nil {
			return "", err
		}
		return path, nil
	}

	blkPath, err := saveUpload("blk", "blk.dat")
	if err != nil {
		writeError(w, "UPLOAD_ERROR", "missing blk file: "+err.Error())
		return
	}
	revPath, err := saveUpload("rev", "rev.dat")
	if err != nil {
		writeError(w, "UPLOAD_ERROR", "missing rev file: "+err.Error())
		return
	}
	xorPath, err := saveUpload("xor", "xor.dat")
	if err != nil {
		writeError(w, "UPLOAD_ERROR", "missing xor file: "+err.Error())
		return
	}

	reports, err := block.AnalyzeBlockFileReturn(blkPath, revPath, xorPath)
	if err != nil {
		writeError(w, "BLOCK_ERROR", err.Error())
		return
	}

	// Cache full transaction details keyed by txid for /api/tx/{txid} lookups.
	newCache := make(map[string]*types.TxReport)
	for ri := range reports {
		for ti := range reports[ri].Transactions {
			t := &reports[ri].Transactions[ti]
			newCache[t.TxID] = t
		}
	}
	txCacheMu.Lock()
	txCache = newCache
	txCacheMu.Unlock()

	// Convert to lightweight summaries before sending — full vin/vout arrays
	// with witness data / ASM make responses balloon to 50-200 MB.
	webReports := make([]webBlockReport, len(reports))
	for i, r := range reports {
		webReports[i] = toWebReport(r)
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(webReports)
}

func handleIndex(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Write([]byte(indexHTML))
}

func handleGetTx(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "GET only", http.StatusMethodNotAllowed)
		return
	}
	txid := strings.TrimPrefix(r.URL.Path, "/api/tx/")
	if txid == "" {
		http.Error(w, "missing txid", http.StatusBadRequest)
		return
	}
	txCacheMu.RLock()
	tx, ok := txCache[txid]
	txCacheMu.RUnlock()
	if !ok {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(tx)
}

func writeError(w http.ResponseWriter, code, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusBadRequest)
	json.NewEncoder(w).Encode(map[string]interface{}{
		"ok": false,
		"error": map[string]string{
			"code":    code,
			"message": msg,
		},
	})
}
