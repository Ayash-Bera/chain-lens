package main

import (
	"encoding/json"
	"fmt"
	"os"
	"strconv"

	"chainlens/block"
	"chainlens/tx"
	"chainlens/types"
	"chainlens/web"
)

func main() {
	args := os.Args[1:]

	if len(args) == 0 {
		printError("INVALID_ARGS", "Usage: chainlens <fixture.json> | --block <blk> <rev> <xor> | --web [--port N]")
		os.Exit(1)
	}

	switch args[0] {
	case "--block":
		if len(args) < 4 {
			printError("INVALID_ARGS", "Block mode requires: --block <blk.dat> <rev.dat> <xor.dat>")
			os.Exit(1)
		}
		if err := runBlock(args[1], args[2], args[3]); err != nil {
			printError("BLOCK_ERROR", err.Error())
			os.Exit(1)
		}
	case "--web":
		port := 3000
		if p := os.Getenv("PORT"); p != "" {
			if n, err := strconv.Atoi(p); err == nil {
				port = n
			}
		}
		for i := 1; i < len(args); i++ {
			if args[i] == "--port" && i+1 < len(args) {
				p, err := strconv.Atoi(args[i+1])
				if err == nil {
					port = p
				}
				i++
			}
		}
		runWeb(port)
	default:
		if err := runTx(args[0]); err != nil {
			printError("TX_ERROR", err.Error())
			os.Exit(1)
		}
	}
}

func runTx(fixturePath string) error {
	data, err := os.ReadFile(fixturePath)
	if err != nil {
		return fmt.Errorf("reading fixture: %w", err)
	}

	var fixture tx.FixtureInput
	if err := json.Unmarshal(data, &fixture); err != nil {
		return fmt.Errorf("parsing fixture JSON: %w", err)
	}

	report, err := tx.AnalyzeTx(fixture)
	if err != nil {
		return err
	}

	// Print to stdout
	output, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return fmt.Errorf("marshaling output: %w", err)
	}
	fmt.Println(string(output))
	return nil
}

func runBlock(blkPath, revPath, xorPath string) error {
	return block.AnalyzeBlockFile(blkPath, revPath, xorPath)
}

func runWeb(port int) {
	web.StartServer(port)
}

func printError(code, message string) {
	report := types.ErrorReport{
		Ok: false,
		Error: types.ErrorInfo{
			Code:    code,
			Message: message,
		},
	}
	data, _ := json.Marshal(report)
	fmt.Println(string(data))
}
