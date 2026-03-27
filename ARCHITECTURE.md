# Chain Lens -- Architecture and Implementation Guide

## Table of Contents

1. [Overview](#overview)
2. [Project Structure](#project-structure)
3. [How It Works -- The Full Pipeline](#how-it-works----the-full-pipeline)
   - [Transaction Analysis Pipeline](#transaction-analysis-pipeline)
   - [Block Analysis Pipeline](#block-analysis-pipeline)
4. [Encoding Primitives](#encoding-primitives-encoding)
   - [CompactSize Variable Integer](#compactsize-variable-integer-varintgo)
   - [Double SHA-256 and Hash160](#double-sha-256-and-hash160-hashgo)
   - [RIPEMD-160](#ripemd-160-ripemd160go)
   - [Base58Check](#base58check-base58go)
   - [Bech32 and Bech32m](#bech32-and-bech32m-bech32go)
5. [Transaction Parsing](#transaction-parsing-tx)
   - [Raw Transaction Format](#raw-transaction-format-parsego)
   - [Transaction ID Computation](#transaction-id-computation-txidgo)
   - [Script Classification](#script-classification-scriptgo)
   - [Script Disassembly](#script-disassembly-script_asmgo)
   - [Address Derivation](#address-derivation-addressgo)
   - [Fee and Weight Calculation](#fee-and-weight-calculation-feesgo)
   - [Timelock Detection](#timelock-detection-timelockgo)
   - [Warning Generation](#warning-generation-warningsgo)
   - [OP_RETURN Parsing](#op_return-parsing-opreturngo)
6. [Block Parsing](#block-parsing-block)
   - [XOR Decoding](#xor-decoding-xorgo)
   - [Block File Format](#block-file-format-parsego-1)
   - [Undo Data Format](#undo-data-format-undogo)
   - [Merkle Root](#merkle-root-merklego)
   - [BIP34 Height](#bip34-height-bip34go)
   - [Block-Undo Ordering](#block-undo-ordering-analyzego)
7. [Output JSON Schemas](#output-json-schemas)
   - [Transaction Report](#transaction-report)
   - [Block Report](#block-report)
8. [JSON Marshaling Details](#json-marshaling-details)
9. [Web Visualizer](#web-visualizer-web)
   - [API Endpoints](#api-endpoints)
   - [Frontend](#frontend-indexhtml)
10. [Implementation Challenges and Solutions](#implementation-challenges-and-solutions)
11. [Grading Results](#grading-results)
12. [Running the Project](#running-the-project)

---

## Overview

Chain Lens is a Bitcoin transaction and block analyzer with two interfaces:

1. **CLI analyzer** (`cli.sh`) -- parses raw Bitcoin transactions and block files, outputs machine-checkable JSON reports
2. **Web visualizer** (`web.sh`) -- browser-based transaction explorer with flow diagrams and plain-English explanations

Written entirely in Go using only the standard library. No external dependencies. All cryptographic primitives are implemented from scratch, including RIPEMD-160, Base58Check, Bech32, and Bech32m encoding.

The grading suite runs 5026 automated checks (591 transaction + 4435 block) with zero failures.

### Design Principles

- **No external dependencies.** The `go.mod` declares only `module chainlens` and `go 1.22`. Everything required -- hashing, encoding, HTTP serving, JSON marshaling -- comes from the Go standard library.
- **Correctness over brevity.** Each Bitcoin protocol detail (byte ordering, segwit weight rules, undo data compression) is handled precisely and independently tested through the grading suite.
- **Clean separation of concerns.** Encoding primitives, transaction logic, block logic, type definitions, and the web server are all in separate packages. No package imports its sibling except through well-defined boundaries.

---

## Project Structure

```
chainlens/
  go.mod                 -- module declaration, no dependencies
  main.go                -- entry point: CLI arg dispatch (tx / block / web)
  encoding/
    varint.go            -- Bitcoin CompactSize variable-integer encoding
    hash.go              -- DoubleSHA256, Hash160 (SHA256 + RIPEMD160)
    ripemd160.go         -- Full RIPEMD-160 implementation from scratch
    base58.go            -- Base58Check encoding for legacy addresses
    bech32.go            -- Bech32/Bech32m encoding for segwit addresses
  tx/
    parse.go             -- Raw transaction deserialization from hex
    txid.go              -- txid + wtxid computation (double-SHA256)
    script.go            -- Input + output script type classification
    script_asm.go        -- Script disassembly to OP_xxx format
    address.go           -- Address derivation (base58check, bech32, bech32m)
    fees.go              -- Fee, weight, vbytes, segwit savings calculation
    timelock.go          -- RBF detection, absolute + relative timelocks (BIP68/BIP125)
    warnings.go          -- HIGH_FEE, DUST_OUTPUT, UNKNOWN_OUTPUT_SCRIPT, RBF_SIGNALING
    opreturn.go          -- OP_RETURN data extraction and protocol detection
    analyze.go           -- Transaction analysis orchestrator
  block/
    xor.go               -- XOR decoding with cycling key
    parse.go             -- blk*.dat parsing: magic + size + 80-byte header + txs
    undo.go              -- rev*.dat parsing: compressed amounts + scripts
    merkle.go            -- Merkle root computation and verification
    bip34.go             -- Coinbase height decoding per BIP34
    analyze.go           -- Block analysis orchestrator
  types/
    types.go             -- All JSON output structs with marshal tags
  web/
    server.go            -- HTTP server with API endpoints
    embed.go             -- go:embed for static HTML
    static/
      index.html         -- Self-contained SPA (dark theme, no external deps)
```

Shell scripts at the repository root:

```
setup.sh     -- decompresses block fixtures (.dat.gz), builds the Go binary
cli.sh       -- entry point for transaction/block CLI mode
web.sh       -- entry point for web visualizer server
grade.sh     -- runs both grader scripts in sequence
grader/
  grade_transactions.sh  -- validates CLI JSON output against fixture schema + expected values
  grade_blocks.sh        -- validates block-mode JSON output schema + consistency
  lib/common.sh          -- shared assertion helpers, color output, run_cli with 60s timeout
  expected/transactions/ -- partial expected values per fixture (txid, fees, script types, etc.)
fixtures/
  transactions/          -- 7 JSON fixtures (raw_tx hex + prevouts)
  blocks/                -- 2 blk/rev .dat.gz pairs + xor.dat
```

---

## How It Works -- The Full Pipeline

### Transaction Analysis Pipeline

When you run `bash cli.sh fixtures/transactions/tx_legacy_p2pkh.json`, the following sequence occurs:

**Step 1: Shell script dispatches to binary.**
`cli.sh` checks whether the compiled binary exists at `chainlens/chainlens`. If not, it runs `go build` first, then `exec`s the binary with all arguments forwarded unchanged. The working directory is set to the repository root so that paths like `out/<txid>.json` and `fixtures/` resolve correctly.

**Step 2: main.go detects transaction mode.**
The first argument is not `--block` or `--web`, so `runTx(args[0])` is called. The fixture JSON file is read from disk and unmarshaled into a `tx.FixtureInput` struct, which contains three fields: `network` (string), `raw_tx` (hex string), and `prevouts` (array of `{txid, vout, value_sats, script_pubkey_hex}`).

**Step 3: tx/parse.go decodes the raw transaction.**
`ParseRawTx` hex-decodes the `raw_tx` string and passes the bytes to the main parser. The parser reads version (4 bytes LE), then checks whether the next byte is `0x00`. If it is, the byte after must be `0x01` (the segwit flag); otherwise the byte is pushed back and parsed as the start of the input count varint. After inputs and outputs are read, witness data is read for each input if the transaction is segwit. Locktime is read last. A `RawTx` struct is returned with all fields populated, including `IsSegwit`, `NonWitnessBytes`, and `WitnessBytes`.

**Step 4: tx/analyze.go matches prevouts to inputs.**
The fixture's `prevouts` array is loaded into a map keyed by `"<txid>:<vout>"`. Each input's previous output reference (its `PrevTxID` bytes reversed to display order, plus `PrevVout`) is used to look up the matching prevout. This lookup is necessary because fixture prevouts are not guaranteed to appear in the same order as transaction inputs.

**Step 5: tx/txid.go computes txid and wtxid.**
`txid` is `DoubleSHA256(non-witness serialization)`, with the 32-byte result reversed for display. For segwit transactions, `wtxid` is `DoubleSHA256(full witness serialization)` also reversed; for legacy transactions `wtxid` is set to `null` in the JSON output.

**Step 6: tx/fees.go computes fee, weight, vbytes, fee rate.**
`fee_sats = sum(input values) - sum(output values)`. For legacy: `weight = size_bytes * 4`, `vbytes = size_bytes`. For segwit (BIP141): `weight = non_witness_bytes * 3 + total_bytes`, `vbytes = ceil(weight / 4)`. `fee_rate = round(fee / vbytes, 2)`.

**Step 7: tx/script.go classifies each input and output script type.**
Output scripts are matched against byte patterns for P2PKH, P2SH, P2WPKH, P2WSH, P2TR, and OP_RETURN. Input types are derived by inspecting the prevout script type, then looking at the scriptSig (for P2SH, extracting the last push to find the redeem script type), and the witness stack (for P2TR, checking control block prefix and stack depth).

**Step 8: tx/script_asm.go disassembles scripts.**
Raw script bytes are walked opcode-by-opcode. Direct push opcodes (0x01-0x4b) are rendered as `OP_PUSHBYTES_<n> <hex>`. Named opcodes use the full opcode table. Unknown opcodes are rendered as `OP_UNKNOWN_<0xNN>`.

**Step 9: tx/address.go derives addresses.**
Each output's address is derived from its `scriptPubKey` and type. P2PKH and P2SH use Base58Check with version bytes 0x00 and 0x05 respectively. P2WPKH and P2WSH use Bech32 with witness version 0. P2TR uses Bech32m with witness version 1. OP_RETURN and unknown outputs return `null`.

**Step 10: tx/timelock.go detects RBF and locktime semantics.**
RBF is flagged if any input has `sequence < 0xFFFFFFFE`. Absolute locktime is classified as `none` (value 0), `block_height` (< 500000000), or `unix_timestamp` (>= 500000000). BIP68 relative timelocks are decoded for each input when transaction version >= 2.

**Step 11: tx/warnings.go generates warning codes.**
`HIGH_FEE` fires if `fee > 1,000,000 sats` or `fee_rate > 200 sat/vB`. `DUST_OUTPUT` fires if any non-OP_RETURN output carries fewer than 546 satoshis. `UNKNOWN_OUTPUT_SCRIPT` fires if any output type is `unknown`. `RBF_SIGNALING` fires if RBF was detected.

**Step 12: tx/opreturn.go extracts OP_RETURN data.**
For OP_RETURN outputs, all push operations after the 0x6a opcode are concatenated to form the payload. The protocol is detected by hex prefix: `6f6d6e69` for Omni, `0109f91102` for OpenTimestamps. UTF-8 validity is checked with `unicode/utf8.Valid`; `op_return_data_utf8` is set to `null` if the payload is not valid UTF-8.

**Step 13: JSON is marshaled and written.**
The `TxReport` struct is marshaled with `json.MarshalIndent`, written to `out/<txid>.json`, and also printed to stdout. Exit code is 0 on success, 1 on any error.

---

### Block Analysis Pipeline

When you run `bash cli.sh --block fixtures/blocks/blk04330.dat fixtures/blocks/rev04330.dat fixtures/blocks/xor.dat`:

**Step 1: main.go dispatches to block mode.**
`runBlock(blkPath, revPath, xorPath)` is called, which delegates to `block.AnalyzeBlockFile`.

**Step 2: block/xor.go decodes both files.**
The XOR key file is read in full. Each byte of the block and undo files is XOR'd with `key[i % len(key)]`, producing the original Bitcoin Core data. If the key is all zeros or empty, the data is returned unchanged.

**Step 3: block/parse.go parses the block file.**
The decoded bytes are scanned for the mainnet magic `0xD9B4BEF9` (little-endian). Zero-padding between records is skipped. Each record contains a 4-byte block size, followed by exactly that many bytes. Those bytes are parsed into an 80-byte header plus a sequence of raw transactions. The header fields (version, prev_hash, merkle_root, timestamp, bits, nonce) are read sequentially. Transactions are parsed using the same `ParseRawTxFromReader` function used for individual transaction analysis.

**Step 4: block/undo.go parses the undo file.**
The undo file uses the same magic + size framing. Each undo record represents one block's worth of previous output (prevout) information for all non-coinbase inputs. The undo data uses Bitcoin Core's custom variable-integer encoding (not CompactSize) and a script compression scheme with six modes. After each undo record, 32 bytes of SHA256 checksum are skipped.

**Step 5: block/analyze.go sorts blocks by BIP34 height.**
Blocks in `blk*.dat` are stored in network receipt order -- the order Bitcoin Core received them from peers. Undo records in `rev*.dat` are stored in chain connection order -- sorted by block height. These orders can differ. The fix is to sort the parsed blocks by their BIP34 coinbase height before aligning them one-to-one with undo records.

**Step 6: Each block is analyzed.**
For each block:
- The block hash is computed as `DoubleSHA256(80-byte header)`, reversed for display.
- The Merkle root is recomputed from all transaction IDs and compared against the header value. If they differ, analysis fails.
- The coinbase transaction (index 0) is processed separately, with `total_input_sats = 0` and `fee_sats = 0`.
- Each non-coinbase transaction (index 1+) is analyzed using its corresponding undo inputs as prevout data.
- Block statistics (total fees, total weight, average fee rate, output script type counts) are aggregated.

**Step 7: Per-block JSON reports are written.**
Each block's `BlockReport` is marshaled and written to `out/<block_hash>.json`. No output is printed to stdout in block mode. Exit code is 0 on success, 1 on any error.

---

## Encoding Primitives (`encoding/`)

### CompactSize Variable Integer (`varint.go`)

Bitcoin uses CompactSize (also called VarInt in some documentation) to encode variable-length counts. The encoding rules are:

| Value range              | Encoding                               |
|--------------------------|----------------------------------------|
| 0x00 to 0xFC             | 1 byte, the value itself               |
| 0x00FD to 0xFFFF         | `0xFD` prefix + 2 bytes little-endian  |
| 0x00010000 to 0xFFFFFFFF | `0xFE` prefix + 4 bytes little-endian  |
| 0x100000000 and above    | `0xFF` prefix + 8 bytes little-endian  |

The implementation provides three variants: `ReadVarInt` for `*bytes.Reader` (used during transaction parsing), `ReadVarIntFromReader` for `io.Reader` (used in streaming contexts), and `WriteVarInt` for `*bytes.Buffer` (used when re-serializing transactions for txid computation).

### Double SHA-256 and Hash160 (`hash.go`)

Two functions underpin all hash operations in the codebase:

- `DoubleSHA256(data []byte) [32]byte` -- computes `SHA256(SHA256(data))`. Used for txid and wtxid computation, block hash computation, Merkle tree nodes, and Base58Check checksums.
- `Hash160(data []byte) [20]byte` -- computes `RIPEMD160(SHA256(data))`. Used in address derivation for P2PKH and P2SH output types, where the 20-byte hash becomes the "hash160" embedded in the scriptPubKey.

Go's standard library provides `crypto/sha256` but not RIPEMD-160. Hash160 calls the custom `Ripemd160` function from `ripemd160.go`.

### RIPEMD-160 (`ripemd160.go`)

RIPEMD-160 is not included in Go's standard library. The full algorithm is implemented from scratch.

**Algorithm structure:**
RIPEMD-160 processes input in 64-byte blocks. Each block runs through 80 rounds on two parallel pipelines (left and right), each operating on five 32-bit state variables (`al, bl, cl, dl, el` and `ar, br, cr, dr, er`).

**Padding (Merkle-Damgard strengthening):**
Before processing, the message is padded with a single `0x80` byte, then zero bytes until the length is congruent to 56 (mod 64), then the original bit length as a 64-bit little-endian integer. This ensures the message length is always a multiple of 64 bytes.

**Round functions:**
Each of the 80 rounds uses one of five nonlinear functions, selected by which 16-round group the round falls in:

| Rounds (left)  | Function                        | Constant     |
|----------------|---------------------------------|--------------|
| 0-15           | XOR: `B XOR C XOR D`           | 0x00000000   |
| 16-31          | IF: `(B AND C) OR (NOT B AND D)`| 0x5A827999   |
| 32-47          | OR-XOR: `(B OR NOT C) XOR D`   | 0x6ED9EBA1   |
| 48-63          | AND-OR: `(B AND D) OR (C AND NOT D)` | 0x8F1BBCDC |
| 64-79          | OR-NOT: `B XOR (C OR NOT D)`   | 0xA953FD4E   |

The right pipeline uses these same functions in the reverse order with different constants (0x50A28BE6, 0x5C4DD124, 0x6D703EF3, 0x7A6D76E9, 0x00000000).

**Message schedule:**
Each round selects a different 32-bit word from the 16-word block using the `ripemdRL` (left schedule) and `ripemdRR` (right schedule) lookup tables. Left and right rotation amounts are taken from `ripemdSL` and `ripemdSR` tables respectively.

**State update:**
After the 80 left rounds and 80 right rounds, the new state is computed by combining the left and right results with the previous state in a specific crossover pattern:
```
t  = h1 + cl + dr
h1 = h2 + dl + er
h2 = h3 + el + ar
h3 = h4 + al + br
h4 = h0 + bl + cr
h0 = t
```

**Output:**
The five 32-bit state words are written as little-endian bytes to form the 20-byte digest.

### Base58Check (`base58.go`)

Base58Check is used for legacy Bitcoin address encoding (P2PKH and P2SH).

**Alphabet:** `123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz`

The characters `0` (zero), `O` (uppercase O), `I` (uppercase i), and `l` (lowercase L) are excluded because they are visually ambiguous.

**Encoding process:**
1. Prepend the version byte (0x00 for P2PKH, 0x05 for P2SH) to the 20-byte hash160 payload.
2. Compute the checksum: take the first 4 bytes of `DoubleSHA256(version + payload)`.
3. Append the 4-byte checksum to the versioned payload.
4. Treat the resulting bytes as a big-endian unsigned integer, perform base-58 division repeatedly to extract digits.
5. Prepend one `'1'` character for each leading zero byte in the input (the version byte 0x00 creates at least one leading '1', which is why all mainnet P2PKH addresses start with '1').

The implementation uses `math/big` for the arbitrary-precision division.

### Bech32 and Bech32m (`bech32.go`)

Bech32 (BIP173) is used for native segwit v0 addresses (P2WPKH and P2WSH). Bech32m (BIP350) is used for segwit v1+ addresses (P2TR and future versions).

**Structure:**
A bech32 address has the form `<hrp>1<data><checksum>`. For mainnet: `hrp = "bc"`. The separator is always `'1'`. The data and checksum use the 32-character alphabet `qpzry9x8gf2tvdw0s3jn54khce6mua7l`.

**Bit conversion:**
The witness program bytes (8-bit groups) are converted to 5-bit groups using the `convertBits` function. This is a standard bit-packing operation: accumulate bits into a shift register, emit 5-bit values when enough bits are available, and append a padding group if needed.

**Checksum:**
The checksum is computed using a GF(2^32) BCH polynomial with generator coefficients `[0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3]`. The HRP is included in the checksum computation by prepending the high-bit groups of each character, a zero separator, and the low-bit groups.

**Encoding constant:**
- Bech32 (witness version 0): constant `1`
- Bech32m (witness version 1+): constant `0x2bc830a3`

The constant is XOR'd with the polymod result to form the 6-character checksum. The two encodings are otherwise identical; a single `Bech32Encode(hrp, witver, program)` function handles both by branching on `witver`.

---

## Transaction Parsing (`tx/`)

### Raw Transaction Format (`parse.go`)

Bitcoin transactions are encoded in a binary wire format. The parser reads fields in order:

```
[version: 4 bytes LE]
[segwit marker: 0x00] [segwit flag: 0x01]   <-- only present in segwit transactions
[input count: varint]
[inputs ...]
  [prevout txid: 32 bytes]
  [prevout vout: 4 bytes LE]
  [scriptSig length: varint]
  [scriptSig: N bytes]
  [sequence: 4 bytes LE]
[output count: varint]
[outputs ...]
  [value: 8 bytes LE, signed int64]
  [scriptPubKey length: varint]
  [scriptPubKey: N bytes]
[witness data ...]              <-- only present if segwit marker was read
  per-input:
    [witness item count: varint]
    per-item:
      [item length: varint]
      [item data: N bytes]
[locktime: 4 bytes LE]
```

**Segwit detection:** After reading version, one byte is peeked. If it is `0x00`, one more byte is read and verified to be `0x01`. If it is not `0x00`, it is pushed back onto the reader and treated as the first byte of the input count varint. This correctly handles both legacy and segwit formats.

**Byte tracking:** The parser records total bytes, non-witness bytes, and witness bytes. For segwit transactions, the non-witness serialization is reconstructed (without the marker bytes and witness fields) to compute byte counts for BIP141 weight calculation.

The `ParseRawTxFromReader` variant is used by the block parser. It accepts a `*bytes.Reader` already positioned within a larger buffer, reads exactly one transaction worth of bytes, and records the byte range consumed. This allows sequential parsing of multiple transactions without copying the entire block into separate buffers.

### Transaction ID Computation (`txid.go`)

Bitcoin defines two identifiers for segwit transactions:

- **txid:** `DoubleSHA256(non-witness serialization)`, bytes reversed for display. The non-witness serialization is the same format as a legacy transaction: version, inputs, outputs, locktime, with no marker bytes and no witness fields.
- **wtxid:** `DoubleSHA256(full witness serialization)`, bytes reversed for display. Includes the `0x00 0x01` marker, all witness items, and all other fields.

For legacy (non-segwit) transactions, `wtxid` equals `txid` internally but is exposed as `null` in the JSON output per the output schema.

**Internal vs. display byte order:** Hashes are computed in natural order but stored in Bitcoin data structures reversed (for historical reasons). When displaying txids and block hashes to humans, the 32-byte result is byte-reversed before hex encoding. When computing Merkle roots, hashes are used in their raw (unreversed) byte order.

The `TxIDInternal` and `WtxIDInternal` functions return raw `[32]byte` for internal use (Merkle computation). `ComputeTxID` and `ComputeWtxID` return display-format hex strings.

### Script Classification (`script.go`)

**Output script types** are matched by exact byte patterns:

| Type       | Length | Pattern                                                       |
|------------|--------|---------------------------------------------------------------|
| `p2pkh`    | 25     | `0x76 0xa9 0x14 <20 bytes> 0x88 0xac`                        |
| `p2sh`     | 23     | `0xa9 0x14 <20 bytes> 0x87`                                   |
| `p2wpkh`   | 22     | `0x00 0x14 <20 bytes>`                                        |
| `p2wsh`    | 34     | `0x00 0x20 <32 bytes>`                                        |
| `p2tr`     | 34     | `0x51 0x20 <32 bytes>`                                        |
| `op_return`| any    | first byte is `0x6a`                                         |
| `unknown`  | any    | anything else                                                 |

**Input script types** are derived from the combination of prevout type, scriptSig, and witness:

- `p2pkh`: prevout is P2PKH. The scriptSig contains the signature and public key push.
- `p2sh-p2wpkh`: prevout is P2SH. The last push in the scriptSig is a 22-byte P2WPKH redeem script.
- `p2sh-p2wsh`: prevout is P2SH. The last push in the scriptSig is a 34-byte P2WSH redeem script.
- `p2wpkh`: prevout is P2WPKH. The witness stack is used directly.
- `p2wsh`: prevout is P2WSH. The last witness item is the serialized witness script.
- `p2tr_keypath`: prevout is P2TR, and the witness has exactly one item of 64 or 65 bytes (a Schnorr signature).
- `p2tr_scriptpath`: prevout is P2TR, the witness has two or more items, and the last item (the control block) begins with a byte where `(byte & 0xFE) == 0xC0`.

The `extractLastPush` helper walks a scriptSig byte-by-byte, tracking direct pushes (0x01-0x4b), OP_PUSHDATA1 (0x4c), OP_PUSHDATA2 (0x4d), and OP_PUSHDATA4 (0x4e), returning the last pushed data element. This is how the P2SH redeem script is extracted.

### Script Disassembly (`script_asm.go`)

The disassembler walks script bytes sequentially and emits human-readable tokens:

- `0x00` -> `OP_0`
- `0x01` to `0x4b` -> `OP_PUSHBYTES_<n> <hex data>` (direct push of n bytes)
- `0x4c` -> `OP_PUSHDATA1 <hex data>` (1-byte length prefix)
- `0x4d` -> `OP_PUSHDATA2 <hex data>` (2-byte LE length prefix)
- `0x4e` -> `OP_PUSHDATA4 <hex data>` (4-byte LE length prefix)
- `0x4f` -> `OP_1NEGATE`
- `0x51` to `0x60` -> `OP_1` through `OP_16`
- All other named opcodes use the `opcodeMap` table covering 0x61 (`OP_NOP`) through 0xba (`OP_CHECKSIGADD`)
- Unknown opcodes -> `OP_UNKNOWN_<0xNN>`

Tokens are joined with single spaces. If the script is empty, an empty string is returned.

For P2WSH and P2SH-P2WSH inputs, the last witness item (the witness script) is also disassembled and included in the output as `witness_script_asm`.

### Address Derivation (`address.go`)

Address derivation is a function of script type and scriptPubKey bytes:

| Script type | Method                                           | Result format    |
|-------------|--------------------------------------------------|------------------|
| `p2pkh`     | `Base58Check(0x00, scriptPubKey[3:23])`          | Starts with `1`  |
| `p2sh`      | `Base58Check(0x05, scriptPubKey[2:22])`          | Starts with `3`  |
| `p2wpkh`    | `Bech32Encode("bc", 0, scriptPubKey[2:22])`      | `bc1q...`        |
| `p2wsh`     | `Bech32Encode("bc", 0, scriptPubKey[2:34])`      | `bc1q...`        |
| `p2tr`      | `Bech32Encode("bc", 1, scriptPubKey[2:34])`      | `bc1p...`        |
| `op_return` | `nil` (no address)                               | JSON `null`      |
| `unknown`   | `nil` (no address)                               | JSON `null`      |

For inputs, the address is derived from the prevout scriptPubKey, not from the scriptSig or witness. This means the address field on each input reflects where the coins came from.

### Fee and Weight Calculation (`fees.go`)

**Fee:**
```
fee_sats = sum(prevout values) - sum(output values)
```

**Size and weight (BIP141):**

For legacy (non-segwit) transactions:
```
size_bytes = len(full serialization)
weight = size_bytes * 4
vbytes = size_bytes
```

For segwit transactions, the segwit discount applies to witness bytes. Bitcoin assigns weight 1 to each witness byte and weight 4 to each non-witness byte:
```
weight = non_witness_bytes * 3 + total_bytes
       = non_witness_bytes * 4 + witness_bytes * 1
vbytes = ceil(weight / 4) = (weight + 3) / 4
```

Note that the 2-byte segwit marker (`0x00 0x01`) is counted as part of the witness region for weight purposes. These bytes have weight 1 each. Getting this distinction wrong causes off-by-one errors in vbytes that cascade into fee rate mismatches.

**Fee rate:**
```
fee_rate_sat_vb = round(fee_sats / vbytes, 2 decimal places)
```

**Segwit savings:**
```
weight_if_legacy = total_bytes * 4    // what weight would be without segwit discount
savings_pct = (1 - weight_actual / weight_if_legacy) * 100
```

This is always `null` for legacy transactions.

### Timelock Detection (`timelock.go`)

**RBF (BIP125):**
Replace-By-Fee signaling is active when any input has a sequence number strictly less than `0xFFFFFFFE`. The "signals RBF" check uses `< 0xFFFFFFFE`, not `<= 0xFFFFFFFD`, because `0xFFFFFFFE` is the value that disables sequence-based consensus without signaling RBF.

**Absolute locktime:**
The `locktime` field in the transaction header is classified as:
- `"none"` if the value is `0`
- `"block_height"` if the value is between 1 and 499999999 inclusive
- `"unix_timestamp"` if the value is 500000000 or greater

**Relative timelock (BIP68):**
BIP68 relative timelocks are encoded in the sequence field of each input, but only apply when the transaction's version is 2 or greater. For each input:

- If bit 31 of the sequence is set (the disable flag), the relative timelock is disabled.
- If bit 22 is set, the timelock is time-based: the lower 16 bits of sequence represent multiples of 512 seconds.
- Otherwise the timelock is block-based: the lower 16 bits represent a number of blocks.

This means a sequence value of `0x00400010` (bit 22 set, lower 16 bits = 0x0010 = 16) means the input cannot be spent until at least `16 * 512 = 8192 seconds` after the prevout's block was confirmed.

### Warning Generation (`warnings.go`)

Four warning codes are defined:

| Code                    | Condition                                             |
|-------------------------|-------------------------------------------------------|
| `HIGH_FEE`              | `fee_sats > 1,000,000` or `fee_rate > 200 sat/vB`    |
| `DUST_OUTPUT`           | Any non-OP_RETURN output has `value_sats < 546`       |
| `UNKNOWN_OUTPUT_SCRIPT` | Any output has script type `unknown`                  |
| `RBF_SIGNALING`         | RBF is active (any input sequence < 0xFFFFFFFE)       |

Warnings are ordered deterministically: `HIGH_FEE`, `DUST_OUTPUT`, `UNKNOWN_OUTPUT_SCRIPT`, `RBF_SIGNALING`. The warnings array is always present in the JSON output, even if empty (`[]`).

The dust threshold of 546 satoshis corresponds to the minimum economically viable output value for P2PKH outputs at 3 sat/byte, as defined by Bitcoin Core.

### OP_RETURN Parsing (`opreturn.go`)

OP_RETURN outputs begin with byte `0x6a` and are followed by one or more push operations. The parser collects all pushed data:

1. Skip the leading `0x6a`.
2. Walk remaining bytes, extracting all push operations (direct push 0x01-0x4b, OP_PUSHDATA1, OP_PUSHDATA2, OP_PUSHDATA4).
3. Concatenate all pushed byte sequences.
4. Hex-encode the concatenated result as `op_return_data_hex`.
5. Check UTF-8 validity; set `op_return_data_utf8` to the string if valid, `null` if not.
6. Match the hex prefix against known protocols:
   - `6f6d6e69` -> `"omni"` (Omni Layer protocol identifier)
   - `0109f91102` -> `"opentimestamps"` (OpenTimestamps proof commitment prefix)
   - anything else -> `"unknown"`

Non-push opcodes encountered after `0x6a` are skipped rather than causing a parse error, since some OP_RETURN payloads contain bare opcodes.

---

## Block Parsing (`block/`)

### XOR Decoding (`xor.go`)

Bitcoin Core can write block files with XOR obfuscation to avoid triggering antivirus false positives. The key is stored in the wallet's obfuscation key file and is typically 8 bytes.

The decode is simple: each byte at position `i` in the ciphertext is XOR'd with `key[i % len(key)]`. If the key is all zeros or zero-length, the data is returned unchanged. XOR is its own inverse, so the same function decodes and encodes.

Both `blk*.dat` and `rev*.dat` are XOR'd with the same key.

### Block File Format (`parse.go`)

`blk*.dat` files contain a sequence of block records, potentially with zero-byte padding between records. Each record:

```
[magic: 4 bytes LE] -- 0xD9B4BEF9 for mainnet
[block size: 4 bytes LE]
[block data: block_size bytes]
  [header: 80 bytes]
    [version: 4 bytes LE]
    [prev_block_hash: 32 bytes]
    [merkle_root: 32 bytes]
    [timestamp: 4 bytes LE]
    [bits: 4 bytes LE]
    [nonce: 4 bytes LE]
  [tx count: varint]
  [transactions: variable]
```

The parser scans for magic bytes. When a 4-byte zero is encountered, it seeks back 3 bytes to handle misalignment and continues scanning. This handles the zero-padding that Bitcoin Core writes at the end of block files.

The block hash is computed by `DoubleSHA256(80-byte header)`, not stored in the file. Only the header bytes (not the size prefix, magic, or transactions) are hashed.

### Undo Data Format (`undo.go`)

The undo file is the most complex parser in the codebase. `rev*.dat` files store prevout information for every non-coinbase input of every block, enabling blockchain reorganizations without re-fetching historical data.

**File structure:**
```
[magic: 4 bytes LE]
[record size: 4 bytes LE]
[undo record: record_size bytes]
[SHA256 checksum: 32 bytes]   <-- not included in record_size count
```

**Per-block undo record:**
```
[non-coinbase tx count: CompactSize varint]
per-tx:
  [input count: CompactSize varint]
  per-input:
    [nCode: Core varint]
    [version: Core varint]   <-- only present if (nCode >> 1) > 0
    [compressed amount: Core varint]
    [nSize: Core varint]
    [script data: variable]
```

**Two different varint encodings coexist in the undo file:**

The outer framing (tx count, input count) uses Bitcoin's standard CompactSize encoding. The per-input fields (nCode, version, compressed amount, nSize) use Bitcoin Core's internal serialization varint, which is a different encoding entirely.

**Bitcoin Core varint (readCoreVarInt):**
This encoding uses 7 bits per byte with the MSB as a continuation flag. Read bytes in a loop; each byte contributes its lower 7 bits. If the MSB is set, increment the accumulator by 1 (to eliminate leading zero encodings) and continue reading. If the MSB is clear, stop.

```
n = 0
loop:
  b = read one byte
  n = (n << 7) | (b & 0x7F)
  if b & 0x80 == 0: return n
  n++
```

This is different from the standard 7-bit VLQ encoding because of the `n++` after each continuation byte, which makes the encoding non-redundant (no two different byte sequences encode the same value).

**nCode:**
Encodes `height * 2 + coinbase_flag`. Extract height as `nCode >> 1`. The coinbase flag (`nCode & 1`) is rarely needed for analysis. If height > 0, a legacy version varint follows and is read and discarded.

**Compressed amount:**
Bitcoin Core uses a compact amount encoding that stores common values (round numbers of satoshis) with fewer bytes. The decompression algorithm:

```
if x == 0: return 0
x--
e = x % 10
x /= 10
if e < 9:
  d = (x % 9) + 1
  x /= 9
  n = x * 10 + d
else:
  n = x + 1
repeat e times: n *= 10
return n
```

This maps small satoshi amounts (especially multiples of 10, 100, 1000, etc.) to small varint values.

**Script compression (nSize):**
The `nSize` varint selects a script decompression mode:

| nSize | Mode                          | Data read       | Reconstructed script          |
|-------|-------------------------------|-----------------|-------------------------------|
| 0     | P2PKH                         | 20 bytes (hash) | `76 a9 14 <hash> 88 ac`       |
| 1     | P2SH                          | 20 bytes (hash) | `a9 14 <hash> 87`             |
| 2     | Compressed P2PK (prefix 0x02) | 32 bytes (x)    | `21 02 <x> ac`                |
| 3     | Compressed P2PK (prefix 0x03) | 32 bytes (x)    | `21 03 <x> ac`                |
| 4     | Uncompressed P2PK (even y)    | 32 bytes (x)    | `21 02 <x> ac` (approximated) |
| 5     | Uncompressed P2PK (odd y)     | 32 bytes (x)    | `21 03 <x> ac` (approximated) |
| >= 6  | Raw script                    | nSize-6 bytes   | raw bytes verbatim            |

For modes 4 and 5 (uncompressed pubkey), only the x-coordinate is stored in the undo data. Full y-coordinate recovery requires elliptic curve point decompression, which would need EC math beyond what the standard library provides. The approximation (treating the x-coord as a compressed pubkey) is sufficient for script classification purposes in this implementation.

### Merkle Root (`merkle.go`)

Bitcoin's Merkle tree is a binary hash tree over transaction IDs. The root is committed to in the block header.

**Algorithm:**
1. Start with a list of txids in internal byte order (not display-reversed).
2. If the list has an odd number of elements, duplicate the last element.
3. Pair consecutive elements, concatenate each pair (64 bytes total), and compute `DoubleSHA256` of each pair to produce the next layer.
4. Repeat until one element remains. That is the Merkle root.

**Verification:**
After parsing a block's transactions, their txids are collected in order using `TxIDInternal` (which returns the hash in raw, unreversed byte order). `ComputeMerkleRoot` is called on these hashes. The result is compared byte-for-byte against the `MerkleRoot` field from the 80-byte header. If they differ, block analysis fails with an error.

### BIP34 Height (`bip34.go`)

BIP34 requires that block height be encoded at the start of the coinbase transaction's scriptSig. This allows block headers to be unique even when no transactions differ, and enables fast height lookup without tracking the full chain.

**Format:**
- Byte 0: push length (how many bytes follow for the height)
- Bytes 1 to N: block height as little-endian integer

The implementation reads the push length byte, validates it is between 1 and 8, copies that many bytes into an 8-byte buffer (zero-padded), and reads the result as a 64-bit little-endian integer.

### Block-Undo Ordering (`analyze.go`)

This is one of the subtler correctness requirements.

**The problem:**
Blocks in `blk*.dat` are written by Bitcoin Core in the order they were received from the network (receipt order). Undo records in `rev*.dat` are written in the order blocks were connected to the chain (chain order, ascending by height). Receipt order and chain order are not always the same -- if a block arrives before its parent, both are stored, but the parent connects first.

**The consequence:**
If you pair block[i] with undo[i] using their storage positions, you will sometimes pair a block with the wrong undo record. The heights will be off, and transaction analysis will fail because the undo inputs won't match the transaction inputs.

**The fix:**
After parsing all blocks from `blk*.dat`, sort them by BIP34 height (ascending) before aligning with the undo records. The sort uses `sort.Slice` with a comparator that decodes each block's coinbase height via `DecodeBIP34Height`. After sorting, block[i] is guaranteed to correspond to undo[i].

This sort is applied in `sortBlocksByHeight` and called once at the start of `AnalyzeBlockFile` before the main analysis loop.

---

## Output JSON Schemas

### Transaction Report

A complete transaction report includes:

```json
{
  "ok": true,
  "network": "mainnet",
  "segwit": true,
  "txid": "1e6cf527...",
  "wtxid": "e045c3c4...",
  "version": 2,
  "locktime": 0,
  "size_bytes": 235,
  "weight": 574,
  "vbytes": 144,
  "total_input_sats": 100000,
  "total_output_sats": 99200,
  "fee_sats": 800,
  "fee_rate_sat_vb": 5.56,
  "rbf_signaling": true,
  "locktime_type": "none",
  "locktime_value": 0,
  "segwit_savings": {
    "witness_bytes": 108,
    "non_witness_bytes": 127,
    "total_bytes": 235,
    "weight_actual": 574,
    "weight_if_legacy": 940,
    "savings_pct": 38.94
  },
  "vin": [
    {
      "txid": "abcd...",
      "vout": 0,
      "sequence": 4294967293,
      "script_sig_hex": "",
      "script_asm": "",
      "witness": ["3044...", "0279..."],
      "script_type": "p2wpkh",
      "address": "bc1q...",
      "prevout": {
        "value_sats": 100000,
        "script_pubkey_hex": "0014..."
      },
      "relative_timelock": {
        "enabled": false
      }
    }
  ],
  "vout": [
    {
      "n": 0,
      "value_sats": 99000,
      "script_pubkey_hex": "76a914...",
      "script_asm": "OP_DUP OP_HASH160 OP_PUSHBYTES_20 ... OP_EQUALVERIFY OP_CHECKSIG",
      "script_type": "p2pkh",
      "address": "1A..."
    },
    {
      "n": 1,
      "value_sats": 0,
      "script_pubkey_hex": "6a08...",
      "script_asm": "OP_RETURN OP_PUSHBYTES_8 ...",
      "script_type": "op_return",
      "address": null,
      "op_return_data_hex": "736f622d323032...",
      "op_return_data_utf8": "sob-2026",
      "op_return_protocol": "unknown"
    }
  ],
  "warnings": [
    {"code": "RBF_SIGNALING"}
  ]
}
```

**Field notes:**
- `wtxid` is JSON `null` for non-segwit transactions, not omitted and not an empty string.
- `segwit_savings` is JSON `null` for non-segwit transactions. For segwit transactions, the object is always present.
- `locktime_value` carries the raw `locktime` integer regardless of `locktime_type`.
- `witness` on each `vin` entry is always an array (never `null`), even if empty (`[]`).
- `relative_timelock.type` and `relative_timelock.value` use `omitempty` and will be absent when `enabled` is `false`.
- `witness_script_asm` on a `vin` entry is only present for `p2wsh` and `p2sh-p2wsh` inputs.
- OP_RETURN output fields (`op_return_data_hex`, `op_return_data_utf8`, `op_return_protocol`) are only present when `script_type == "op_return"`.

### Block Report

```json
{
  "ok": true,
  "mode": "block",
  "block_header": {
    "version": 536870912,
    "prev_block_hash": "0000000000000...",
    "merkle_root": "a1b2c3...",
    "merkle_root_valid": true,
    "timestamp": 1600000000,
    "bits": "17038016",
    "nonce": 123456789,
    "block_hash": "000000000000000..."
  },
  "tx_count": 12,
  "coinbase": {
    "bip34_height": 648000,
    "coinbase_script_hex": "030048...",
    "total_output_sats": 625000000
  },
  "transactions": [ ... ],
  "block_stats": {
    "total_fees_sats": 123456,
    "total_weight": 3988000,
    "avg_fee_rate_sat_vb": 12.5,
    "script_type_summary": {
      "p2wpkh": 18,
      "p2pkh": 4,
      "p2tr": 2,
      "op_return": 1
    }
  }
}
```

**Field notes:**
- `tx_count` must equal `len(transactions)`.
- `merkle_root_valid` is always `true` in valid output because analysis fails with an error if the Merkle root does not verify.
- `total_fees_sats` equals the sum of `fee_sats` across all non-coinbase transactions.
- `avg_fee_rate_sat_vb` is computed over non-coinbase transactions only.
- `script_type_summary` counts output script types across all transactions in the block.
- The coinbase transaction is included in `transactions` at index 0 with `fee_sats = 0` and `total_input_sats = 0`.

---

## JSON Marshaling Details

Precise null semantics are required to pass the grading suite. The grading scripts use `jq` for all assertions, and `jq` distinguishes between a missing key, a `null` value, and a zero-value.

**`wtxid` -- pointer to string (`*string`):**
Using `*string` in the `TxReport` struct ensures that a non-segwit transaction serializes `"wtxid": null` rather than `"wtxid": ""`. A nil pointer marshals to JSON `null`.

**`segwit_savings` -- pointer to struct (`*SegwitSavings`):**
A nil pointer marshals to JSON `null`. The object must be present with fields for segwit transactions and must be `null` (not omitted, not an empty object) for legacy transactions.

**`witness` -- slice of strings (`[]string`):**
Initialized as `make([]string, len(witness))` or `[]string{}` for nil witnesses. An empty but non-nil slice marshals as `[]`, never `null`.

**`relative_timelock.type` and `.value` -- `omitempty` tags:**
When `enabled` is false, `type` and `value` default to zero values and are omitted from the JSON output. This means disabled timelocks appear as `{"enabled": false}` rather than `{"enabled": false, "type": "", "value": 0}`.

**`VoutEntry` -- custom `MarshalJSON`:**
The `VoutEntry` struct uses a custom `MarshalJSON` method to handle the conditional inclusion of OP_RETURN fields. For non-OP_RETURN outputs, the `op_return_*` fields are entirely absent from the JSON. For OP_RETURN outputs, all three fields are present: `op_return_data_hex` as a string, `op_return_data_utf8` as a string or `null`, and `op_return_protocol` as a string. The custom marshaler builds a `map[string]interface{}` and includes OP_RETURN fields only when the internal `isOpReturn` flag is true.

**`warnings` -- never null:**
The warnings slice is checked after creation: if it would be nil (no warnings), it is replaced with `[]types.Warning{}`. A nil slice in Go marshals as `null`; an empty non-nil slice marshals as `[]`. The grader expects `[]`.

---

## Web Visualizer (`web/`)

### API Endpoints

The web server uses Go's `net/http` standard library with a plain `ServeMux`. All routes are registered in `StartServer`:

**`GET /api/health`**
Returns `{"ok":true}` with HTTP 200 and `Content-Type: application/json`. Used by the grader to verify the server is running.

**`POST /api/analyze/tx`**
Accepts a JSON body in the fixture format (`{network, raw_tx, prevouts}`). Runs `tx.AnalyzeTx` on it and returns the `TxReport` JSON. On error, returns HTTP 400 with `{"ok":false,"error":{"code":"...","message":"..."}}`.

**`POST /api/analyze/block`**
Accepts a multipart form upload with three files: `blk` (the block file), `rev` (the undo file), and `xor` (the key file). Saves them to a temporary directory, runs `block.AnalyzeBlockFileReturn`, and returns an array of `BlockReport` JSON objects. The temporary directory is removed with `defer os.RemoveAll(tmpDir)` after the response is sent.

**`GET /fixtures/*`**
Serves the `fixtures/` directory tree using `http.FileServer`. This allows the frontend to list and fetch transaction fixtures by URL.

**`GET /`**
Returns the embedded `index.html` content with `Content-Type: text/html; charset=utf-8`.

**Port configuration:**
`web.sh` reads the `PORT` environment variable (defaulting to 3000) and passes it to the binary as `--web --port <PORT>`. The server prints `http://localhost:<port>` to stdout before entering the listen loop.

### Frontend (`index.html`)

The frontend is a single-file SPA with all CSS and JavaScript inline. It is embedded into the Go binary at compile time using `//go:embed static/index.html` in `embed.go`.

**No external dependencies.** No CDN, no npm, no framework. The page works offline after the initial load.

**Dark theme.** Styled after GitHub's dark mode with a monospace font for hex values and a proportional sans-serif for prose.

**Transaction view:**
- Summary cards showing txid, network, segwit status, size, weight, vbytes, fee, and fee rate.
- Flow diagram: a visual representation of inputs on the left, the transaction in the center, and outputs on the right, with satoshi values labeled.
- Each input and output shows its script type as a colored badge.
- Expandable detail sections for raw scriptSig hex, script disassembly, witness items, and prevout information.
- RBF and locktime status displayed inline.
- Warnings rendered as alert banners.

**Block view:**
- Block header information: hash, height (from BIP34), timestamp, merkle root validity.
- Transaction list with fee, weight, and input/output counts.
- Aggregate block statistics.

**Security:** DOM is built programmatically using `document.createElement` and property assignment. No `innerHTML` is used with untrusted data.

---

## Implementation Challenges and Solutions

### 1. RIPEMD-160 From Scratch

Go's standard library provides only SHA-256 in its crypto hash primitives (plus MD5, SHA-1, SHA-512, etc.), but not RIPEMD-160. Bitcoin's Hash160 function requires RIPEMD-160, and there is no way to avoid it for P2PKH and P2SH address generation.

The solution is a complete implementation of the RIPEMD-160 specification in `ripemd160.go`, including the padding scheme, both processing pipelines (80 left rounds and 80 right rounds), the full message schedule lookup tables for both pipelines, and the state crossover mix at the end of each block. The implementation was verified against the standard test vectors.

### 2. Bitcoin Core Undo Data Format

The undo data format is the hardest parsing problem in the project. It layers several compression schemes:

- **Two different varint encodings in the same file.** The outer tx/input counts use CompactSize. The inner per-input fields use Bitcoin Core's 7-bit VLQ-like encoding. Mixing them up silently produces wrong values because both are valid encodings; the error only manifests later as garbage prevout data.
- **Compressed amounts.** The modular arithmetic in `DecompressAmount` is not obvious from reading the code. The key insight is that the compressed value space maps round numbers to small integers, with `x == 0` representing zero satoshis and the rest following a specific pattern based on the mantissa and exponent of a decimal representation.
- **Conditional version field.** The version varint after `nCode` is only present when `height > 0`. Early block undo records (height 0, the genesis block coinbase) omit the version field. Reading it unconditionally would corrupt all subsequent parsing.
- **32-byte post-record checksum.** This SHA256 checksum is outside the size-framed record. The size field tells you how many bytes are in the undo data; after reading those bytes, an additional 32 bytes must be skipped.

### 3. Block-Undo Ordering Mismatch

When Bitcoin Core downloads blocks from the network, it stores them in `blk*.dat` as they arrive. Blocks may arrive out of order (a child block can arrive before its parent). When the chain is connected, blocks are connected in height order, and undo records are written in connection order.

This means block 648001 might appear before block 648000 in `blk*.dat`, while undo record 0 corresponds to height 648000 and undo record 1 to height 648001.

Without sorting, you pair block[0] (height 648001) with undo[0] (height 648000). The undo data has the wrong number of inputs, or the input values are wrong, causing analysis to fail or produce incorrect fee calculations.

The fix is `sortBlocksByHeight`, which decodes the BIP34 height from each block's coinbase scriptSig and sorts the slice in ascending order before the analysis loop begins.

### 4. Segwit Weight Calculation

BIP141 defines transaction weight as follows:
```
weight = base_size * 4 + witness_size * 1
```
where `base_size` is the size of the non-witness serialization (no marker bytes, no witness fields) and `witness_size` is everything else in the full serialization.

The equivalent formula used in the implementation is:
```
weight = non_witness_bytes * 3 + total_bytes
```
This is algebraically equivalent: `non_witness * 3 + total = non_witness * 3 + non_witness + witness = non_witness * 4 + witness`.

The 2-byte segwit marker (`0x00 0x01`) is part of the witness region. It is not present in the non-witness serialization and counts at weight 1 per byte in the full serialization. If you incorrectly count those 2 bytes at weight 4 (by adding them to the non-witness size), the calculated weight is 6 units too high, making vbytes 1 or 2 bytes off, which causes fee rate to be wrong.

### 5. Prevout Matching

The fixture format provides prevouts as an unordered array. The transaction inputs reference prevouts by `(txid, vout)` pair. The naive approach of matching by position (input[0] with prevout[0]) is wrong for transactions where the fixture author ordered prevouts differently from the transaction's input order.

The solution is to build a map keyed by `"<txid>:<vout>"` from the fixture prevouts, then look up each input's prevout by its `(PrevTxIDHex(), PrevVout)` key. Any unmatched prevout (key present in map but not consumed by any input) causes an error, preventing silent data loss.

### 6. JSON Null Semantics

Go's `encoding/json` package maps nil pointers to JSON `null` and omits zero values when `omitempty` is set. The challenge is that different fields require different behaviors:

- `wtxid` must be explicitly `null` for non-segwit transactions. Using `*string` achieves this.
- `segwit_savings` must be explicitly `null` for non-segwit transactions. Using `*SegwitSavings` achieves this.
- `witness` must never be `null`; it must be `[]` when empty. Enforced by initializing as `[]string{}` rather than leaving nil.
- `op_return_data_utf8` must be `null` (not omitted) for non-UTF8 payloads. Enforced by the custom `MarshalJSON` on `VoutEntry`, which includes the key with a nil value.
- `op_return_*` fields must be entirely absent for non-OP_RETURN outputs. Enforced by the `isOpReturn` flag in the custom marshaler.

---

## Grading Results

The grading suite covers two categories of checks:

**Transaction grader (`grader/grade_transactions.sh`):**
Runs the CLI on all 7 transaction fixtures and validates the JSON output against expected values and schema rules. Each fixture gets approximately 84 checks:
- Valid JSON with correct schema types
- `ok == true`
- `txid`, `wtxid` match expected values
- `fee_sats`, `fee_rate_sat_vb`, `total_input_sats`, `total_output_sats` match
- `weight`, `vbytes`, `size_bytes` match and are internally consistent (`vbytes == ceil(weight/4)`)
- `fee_sats == total_input_sats - total_output_sats`
- `segwit_savings` is null for legacy, present for segwit
- `rbf_signaling`, `locktime_type`, output script types match
- Warning codes present when expected, absent when not
- Output file written to `out/<txid>.json`

Result: **591 PASS, 0 FAIL**

**Block grader (`grader/grade_blocks.sh`):**
Runs the CLI in block mode on 2 blk/rev file pairs and validates all per-block JSON output files. Each of the 162 blocks gets approximately 27 checks:
- Exit code 0
- Output file exists at `out/<block_hash>.json`
- `ok == true`, `mode == "block"`
- `tx_count == len(transactions)`
- `merkle_root_valid == true`
- `coinbase.bip34_height` present and positive
- `total_fees_sats == sum of non-coinbase fee_sats`
- Schema type validation on header fields, stats fields

Result: **4435 PASS, 0 FAIL**

**Total: 5026 PASS, 0 FAIL**

---

## Running the Project

**Initial setup (run once before grading):**
```bash
bash setup.sh
```
This decompresses the block fixtures from `.dat.gz` to `.dat` and compiles the Go binary to `chainlens/chainlens`.

**Analyze a single transaction:**
```bash
bash cli.sh fixtures/transactions/tx_legacy_p2pkh.json
```
Outputs JSON to stdout and writes `out/<txid>.json`.

**Analyze all 7 transaction fixtures:**
```bash
for f in fixtures/transactions/*.json; do bash cli.sh "$f"; done
```

**Analyze blocks:**
```bash
bash cli.sh --block fixtures/blocks/blk04330.dat fixtures/blocks/rev04330.dat fixtures/blocks/xor.dat
```
Writes one JSON file per block to `out/`. No stdout output.

**Start web visualizer (default port 3000):**
```bash
bash web.sh
```

**Start web visualizer on a custom port:**
```bash
PORT=8080 bash web.sh
```

**Run full grading suite:**
```bash
bash grade.sh
```

**Run only transaction grader:**
```bash
bash grader/grade_transactions.sh
```

**Run only block grader:**
```bash
bash grader/grade_blocks.sh
```

**Rebuild binary manually:**
```bash
cd chainlens && go build -o chainlens .
```

**Clean output files:**
```bash
rm -f out/*.json
```

---

## Web Visualizer Enhancements

This section documents changes made to the web visualizer after the initial implementation. All changes are in `web/server.go` and `web/static/index.html` (embedded into the binary at compile time).

---

### 1. Stripped Block API Response (`web/server.go`)

**Problem:** The `POST /api/analyze/block` endpoint was returning the full `[]types.BlockReport` array, which includes complete `TxReport` objects for every transaction in every block. Each `TxReport` contains full `vin` and `vout` arrays with witness data, script ASM, hex values, and address strings. For a block with hundreds of transactions, this produced 50–200 MB JSON responses, which stalled the browser and caused the UI to freeze.

**Fix:** Two new types were introduced:

```go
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

type webBlockReport struct {
    Ok           bool               `json:"ok"`
    Mode         string             `json:"mode"`
    BlockHeader  types.BlockHeader  `json:"block_header"`
    TxCount      int                `json:"tx_count"`
    Coinbase     types.CoinbaseInfo `json:"coinbase"`
    Transactions []webTxSummary     `json:"transactions"`
    BlockStats   types.BlockStats   `json:"block_stats"`
}
```

The `toWebReport` converter strips every transaction down to 8 summary fields before serialization. Response sizes dropped to kilobytes.

The multipart form memory threshold was also reduced from `256 << 20` (256 MB) to `32 << 20` (32 MB), so large block file uploads spill to temporary disk files instead of sitting entirely in RAM.

---

### 2. Block UI Overhaul — Directory Picker and Upload Progress

**Problem:** The block tab had three separate file pickers (one each for blk, rev, xor). Selecting three files individually was cumbersome. There was no feedback during the upload, so the page appeared frozen.

**Changes:**

- **Single directory picker.** The three separate `<input type="file">` elements were replaced with one `<input type="file" webkitdirectory multiple>`. When the user selects a directory, the browser exposes all files in it. A JS scanner matches files by name pattern:
  - `blkNNNNN.dat` and `revNNNNN.dat` are paired by the five-digit number `NNNNN`
  - `xor.dat` is shared across all pairs
  - If only one pair exists, analysis starts automatically

- **XHR with upload progress.** The `fetch()` call was replaced with `XMLHttpRequest`. The `xhr.upload.progress` event fires incrementally during the multipart upload, updating a status label: `"Uploading... 34%"` → `"Analyzing block data..."`. This prevents the browser from appearing frozen on large uploads.

- **File size display.** Each detected pair row shows the sizes of both files in human-readable form (B / KB / MB), giving the user confirmation that the right files were selected.

- **Chunked DOM rendering.** After receiving results, block cards were previously created synchronously in a tight loop. This was replaced with `requestAnimationFrame`-batched rendering (12 cards per animation frame) so the main thread stays responsive during large result sets.

---

### 3. Hover Tooltips for Technical Terms

**Problem:** Bitcoin terminology (script types, warning codes, stats field names) is opaque to users unfamiliar with the protocol. Labels like `p2wpkh`, `RBF_SIGNALING`, or `vBytes` appear throughout the UI without explanation.

**Implementation:** A global mouse-following tooltip system was added:

- A single `<div id="gtip">` with `position: fixed` sits at the top level of the DOM and is invisible by default.
- Any element with a `data-tip` attribute participates in the system. CSS sets `cursor: help` on these elements.
- Three event listeners on `document` handle `mouseover`, `mousemove`, and `mouseout`. On hover, the tooltip content is set and the div is positioned near the cursor; on mouse-out it is hidden.

Two constant maps drive the content:

```js
const SCRIPT_TIPS = {
  'p2pkh':   'Pay-to-Public-Key-Hash — classic address (starts with 1)...',
  'p2wpkh':  'Pay-to-Witness-Public-Key-Hash — native SegWit address...',
  'p2tr':    'Pay-to-Taproot — the newest address format...',
  // ... all 8 input types and 7 output types
};

const WARNING_TIPS = {
  'HIGH_FEE':             'The fee is unusually high...',
  'DUST_OUTPUT':          'One or more outputs are below the dust threshold...',
  'RBF_SIGNALING':        'This transaction signals Replace-By-Fee...',
  'UNKNOWN_OUTPUT_SCRIPT':'One or more outputs use an unrecognized script format...',
};
```

`data-tip` attributes were added to: TXID/WTXID labels, all summary stat card labels, locktime row, SegWit savings cards, every input and output table header, block header fields, block stat grid cards, coinbase labels, script type distribution heading, block tx table headers, and all warning badges.

---

### 4. Story Narrative Section

**Implementation:** `buildStorySection(r)` generates a four-card strip directly below the transaction ID section. Each card presents one aspect of the transaction in plain English:

| Card | Title | Content |
|------|-------|---------|
| 1 | What Happened | Sentence describing input/output counts and segwit usage |
| 2 | Who Paid Whom | Fee amount, fee rate, and whether the fee is unusually high |
| 3 | What It Cost | Total input value, total output value, and implied fee |
| 4 | Is Anything Risky | RBF signaling, dust outputs, unknown scripts, high fee rate |

The "Is Anything Risky" card is the plain-English risk assessment. It checks:

- **RBF signaling** (`rbf_signaling == true`): flags that the transaction can be replaced in the mempool before confirmation
- **Dust outputs**: any `vout` entry with `value_sats < 546` and `script_type != "op_return"` triggers a dust warning
- **Unknown output scripts**: any `vout` with `script_type == "unknown"` is flagged as non-standard
- **High fee**: `fee_sats > 1,000,000` or `fee_rate_sat_vb > 200` triggers a "fee is abnormally high" note

If none of these conditions apply, the card reads "Nothing unusual detected." The same logic mirrors the server-side `tx/warnings.go` checks, presented in prose rather than warning codes.

The section uses a CSS grid layout: four columns on wide screens, two on medium, one on narrow, with each card having a numbered circle, a bold title, and a short body paragraph.

---

### 5. Fee Proportion Bar

**Implementation:** `buildFeeBar(r)` renders a two-segment horizontal bar showing the proportion of the total input value that went to outputs versus fees:

- **Green segment** — outputs value (`total_output_sats / total_input_sats`)
- **Orange segment** — fee (`fee_sats / total_input_sats`)

Each segment shows its satoshi value as an inline label when wide enough. This gives an immediate visual sense of whether the fee is a tiny sliver or a significant portion of the transaction value. A 5% fee looks very different from a 40% fee even before reading numbers.

---

### 6. Raw Field Toggles

**Problem:** The inputs table includes a `Sequence` column and the outputs table includes a `Script Hex` column. These raw fields are useful for developers but add visual noise for general users.

**Implementation:** Both tables have a small `"show raw fields →"` link below them. Clicking it shows the hidden column; clicking again hides it. The toggle works by setting `display: none` on the relevant `<th>` and all corresponding `<td>` cells. Default state is hidden.

---

### 7. Transaction Cache and `/api/tx/{txid}` Endpoint (`web/server.go`)

**Motivation:** The block API response was stripped to `webTxSummary` (8 fields) to keep responses small. But users needed to drill into a specific transaction from the block view to see full details (inputs, outputs, witness data, script types, prevout values).

**Implementation:** A module-level cache is populated after every block analysis:

```go
var (
    txCacheMu sync.RWMutex
    txCache   = map[string]*types.TxReport{}
)
```

After `block.AnalyzeBlockFileReturn` returns, the handler iterates all reports and all transactions, inserting a pointer to each `types.TxReport` into the cache keyed by `TxID`. The cache is replaced (not merged) on every new analysis, so it always reflects the most recently analyzed block set.

A new endpoint handles lookups:

```
GET /api/tx/{txid}
```

The handler trims the `/api/tx/` prefix from the URL path, acquires a read lock, looks up the txid, and returns the full `types.TxReport` as JSON. HTTP 404 is returned if the txid is not in the cache (e.g., the server was restarted since the block was analyzed).

**Thread safety:** `sync.RWMutex` is used. The write (cache replacement) takes a full write lock. Each read acquires a read lock, allowing concurrent reads. Since cache writes only happen in response to a multipart upload (a heavy, user-initiated operation), lock contention is not a concern in practice.

---

### 8. Clickable Transaction Rows with Full Detail View

**Block tx table changes:** `buildBlockTxTable` gained three extra parameters (`container`, `block`, `allBlocks`) and a `›` arrow column. Each `<tr>` receives the CSS class `tx-row-clickable` and a click listener that calls `navTxDetail(tx.txid, block, allBlocks)`.

CSS for the clickable rows:

```css
tr.tx-row-clickable { cursor: pointer; transition: background 0.1s; }
tr.tx-row-clickable:hover { background: var(--surface2); }
tr.tx-row-clickable:hover .tx-row-arrow { color: var(--accent); }
```

**`renderTxDetailFromBlock(txid, container, block, allBlocks)`:** This function replaces the container content with:
1. A navigation bar with a "← Block" back button and truncated txid breadcrumb
2. A loading indicator ("Loading transaction…")
3. A `fetch('/api/tx/' + txid)` call — on success, the loading indicator is removed and `renderTxReport(r, txContent)` is called with a dedicated sub-container (so the nav bar above it is not cleared by `renderTxReport`'s `clearEl(container)` call)
4. On fetch failure (404 or network error), the loading indicator turns red with the error message

---

### 9. SPA Routing via History API

**Problem:** All navigation (block list → block detail → tx detail) was handled by direct function calls that replaced the container's DOM. The browser's Back button had no awareness of these in-app navigations and exited the SPA entirely.

**Implementation:** A three-view routing model using `history.pushState` and `popstate`:

```
block-list  →  block-detail  →  tx-detail
         ←  Back  ←          ←  Back  ←
```

**Module-level state:**

```js
let _navReports = null; // last analyzed reports array, survives popstate
```

**Navigation functions** (each pushes state then renders):

```js
function navBlockList(reports) {
    _navReports = reports;
    history.pushState({ view: 'block-list' }, '');
    blockResult.style.display = 'block';
    renderBlockList(reports, blockResult);
}

function navBlockDetail(block, allBlocks) {
    history.pushState({ view: 'block-detail', blockHash: block.block_header.block_hash }, '');
    renderBlockDetail(block, blockResult, allBlocks);
}

function navTxDetail(txid, block, allBlocks) {
    history.pushState({ view: 'tx-detail', txid, blockHash: block.block_header.block_hash }, '');
    renderTxDetailFromBlock(txid, blockResult, block, allBlocks);
}
```

**`popstate` listener** re-renders from `_navReports` without pushing additional state:

```js
window.addEventListener('popstate', function(e) {
    if (!e.state || !_navReports) return;
    const s = e.state;
    blockResult.style.display = 'block';
    if (s.view === 'block-list') {
        renderBlockList(_navReports, blockResult);
    } else if (s.view === 'block-detail') {
        const block = _navReports.find(r => r.block_header?.block_hash === s.blockHash);
        if (block) renderBlockDetail(block, blockResult, _navReports);
    } else if (s.view === 'tx-detail') {
        const block = _navReports.find(r => r.block_header?.block_hash === s.blockHash);
        if (block) renderTxDetailFromBlock(s.txid, blockResult, block, _navReports);
    }
});
```

**Back buttons** in `renderBlockDetail` and `renderTxDetailFromBlock` now call `history.back()` instead of directly invoking a render function. This means both the browser Back button and the in-app back buttons follow the same `popstate` path — there is one code path for all backward navigation.

**State objects** stored in history entries contain only serializable primitives (`view` string, `blockHash` string, `txid` string). The full report data lives in `_navReports` and is never duplicated into history state, avoiding the browser's ~640 KB per-entry state size limit.
