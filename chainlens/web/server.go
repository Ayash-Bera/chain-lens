package web

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"

	"chainlens/block"
	"chainlens/tx"
)

func StartServer(port int) {
	mux := http.NewServeMux()

	mux.HandleFunc("/api/health", handleHealth)
	mux.HandleFunc("/api/analyze/tx", handleAnalyzeTx)
	mux.HandleFunc("/api/analyze/block", handleAnalyzeBlock)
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

	if err := r.ParseMultipartForm(256 << 20); err != nil {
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

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(reports)
}

func handleIndex(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Write([]byte(indexHTML))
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
