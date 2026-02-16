# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project Overview

Chain Lens is a Bitcoin transaction analyzer with two deliverables:

1. **CLI analyzer** (`cli.sh`) -- parses raw Bitcoin transactions and block files, outputs machine-checkable JSON reports
2. **Web visualizer** (`web.sh`) -- human-friendly transaction explorer with diagrams and plain-English explanations

The project is a skeleton/challenge repo. The shell entry points (`cli.sh`, `web.sh`, `setup.sh`) exist but contain TODOs. Implementation language is up to the developer.

## Shell & Environment

- Always use the **fish shell** for commands
- Use **Foundry** when applicable

## Commands

```fish
# Install dependencies (also decompresses block fixtures)
bash setup.sh

# Run CLI on a single transaction fixture
bash cli.sh fixtures/transactions/tx_legacy_p2pkh.json

# Run CLI in block mode
bash cli.sh --block fixtures/blocks/blk04330.dat fixtures/blocks/rev04330.dat fixtures/blocks/xor.dat

# Start web visualizer (default port 3000, honors PORT env var)
bash web.sh

# Run full grading suite (transactions + blocks)
bash grade.sh

# Run only transaction grader
bash grader/grade_transactions.sh

# Run only block grader
bash grader/grade_blocks.sh
```

## Repository Structure

```
cli.sh              # Entry point: transaction/block parsing CLI
web.sh              # Entry point: web visualizer server
setup.sh            # Dependency installation (run once before grading)
grade.sh            # Top-level grader runner (calls both sub-graders)
grader/
  grade_transactions.sh   # Validates CLI JSON output against fixture schema + expected values
  grade_blocks.sh         # Validates block-mode JSON output schema + consistency
  lib/common.sh           # Shared assertion helpers, color output, run_cli with 60s timeout
  expected/transactions/  # Partial expected values for each fixture (keyed fields like txid, fees, etc.)
fixtures/
  transactions/     # 7 JSON fixtures (raw_tx + prevouts)
  blocks/           # 2 blk/rev .dat.gz pairs + xor.dat (decompress via setup.sh)
demo.md             # Must contain only a link to the demo video
```

## CLI Modes

**Transaction mode:** `cli.sh <fixture.json>` -- reads fixture JSON with `raw_tx` hex + `prevouts` array, writes `out/<txid>.json`, prints JSON to stdout, exits 0/1.

**Block mode:** `cli.sh --block <blk.dat> <rev.dat> <xor.dat>` -- XOR-decodes Bitcoin Core data files, parses all blocks, writes `out/<block_hash>.json` per block (no stdout), exits 0/1.

## Output Schema Essentials

Transaction JSON must include: `ok`, `network`, `segwit`, `txid`, `wtxid` (null if non-segwit), `version`, `locktime`, `size_bytes`, `weight`, `vbytes`, `total_input_sats`, `total_output_sats`, `fee_sats`, `fee_rate_sat_vb`, `rbf_signaling`, `locktime_type`, `locktime_value`, `segwit_savings` (null if non-segwit), `vin[]`, `vout[]`, `warnings[]`.

Error output: `{"ok":false,"error":{"code":"...","message":"..."}}`

**Input script types:** `p2pkh`, `p2sh-p2wpkh`, `p2sh-p2wsh`, `p2wpkh`, `p2wsh`, `p2tr_keypath`, `p2tr_scriptpath`, `unknown`

**Output script types:** `p2pkh`, `p2sh`, `p2wpkh`, `p2wsh`, `p2tr`, `op_return`, `unknown`

**Warning codes:** `HIGH_FEE` (fee > 1M sats or rate > 200 sat/vB), `DUST_OUTPUT` (non-op_return output < 546 sats), `UNKNOWN_OUTPUT_SCRIPT`, `RBF_SIGNALING`

## Grading Details

- The grader uses `jq` for all JSON assertions -- `jq` must be installed
- `run_cli` has a **60-second timeout** per invocation
- Transaction grader checks: valid JSON, schema types, cross-field consistency (fee = input - output, fee_rate ~ fee/vbytes, vbytes ~ ceil(weight/4)), segwit_savings consistency, warning logic, and comparison against expected values
- Block grader checks: exit code, output files exist in `out/`, schema validation, tx_count == transactions array length, merkle_root_valid == true, sum of non-coinbase fees == total_fees_sats
- Block fixtures must be decompressed first (`setup.sh` does this)

## Web Visualizer Requirements

- Must serve `GET /api/health` returning `200 {"ok":true}`
- Must honor `PORT` env var (default 3000)
- Must print URL to stdout on startup, then keep running
- Needs: fixture upload/paste, block file upload, visual tx flow diagram, script type labels, fee/weight display

## Key Bitcoin Protocol Details

- `prevouts` in fixtures are NOT ordered same as inputs -- match by `(txid, vout)`
- `wtxid` must be `null` for non-segwit transactions
- `segwit_savings` must be `null` for non-segwit transactions
- OP_RETURN: concatenate all data pushes, detect `omni` (prefix `6f6d6e69`) and `opentimestamps` (prefix `0109f91102`)
- Script disassembly uses `OP_PUSHBYTES_<n> <hex>` format for direct pushes
- For `p2wsh`/`p2sh-p2wsh` inputs, include `witness_script_asm` (disassembly of last witness item)
- Block mode: XOR-decode with key file, parse 80-byte headers, verify merkle root, decode BIP34 height from coinbase
- Block undo data uses Bitcoin Core's compressed script format (nSize 0=P2PKH, 1=P2SH, 2/3=compressed P2PK, 4/5=uncompressed P2PK, >=6 raw script)
