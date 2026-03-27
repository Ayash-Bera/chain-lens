# Demo Video Steps

Target length: under 90 seconds. Stay in the browser the entire time — no code walkthrough.

**Fixture to use:** `fixtures/transactions/tx_segwit_p2wpkh_p2tr.json`
(covers SegWit, Taproot, OP_RETURN, RBF, and fee data in one transaction)

---

## Before recording

1. Run `bash web.sh` and open `http://localhost:3000`
2. Open `fixtures/transactions/tx_segwit_p2wpkh_p2tr.json` in a text editor and keep it ready to copy

---

## Steps

**1. What a transaction is (5s)**
Point to the two-tab UI and say: "A Bitcoin transaction spends old locked coins and creates new ones. Let me load a real one."

**2. Load the fixture (5s)**
Paste the fixture JSON into the text box, click Analyze. The result appears.

**3. Transaction ID (5s)**
Point to the TXID at the top: "This 64-character hash uniquely identifies this transaction on the blockchain."

**4. Inputs and outputs — story strip and flow diagram (10s)**
Point to the "What happened" story card: "X inputs were spent, Y outputs were created." Then point to the flow diagram — inputs on the left, outputs on the right, arrows showing value flow.

**5. Fee and fee rate (10s)**
Point to the fee story card and the stat bar: "The fee is inputs minus outputs. Miners collect it for including the transaction in a block. Fee rate is how much you paid per virtual byte."

**6. Weight / vbytes (10s)**
Point to the Weight and vBytes stats: "Bitcoin blocks have a size limit measured in Weight Units. vBytes is weight divided by 4 — the unit miners use to price block space."

**7. SegWit vs legacy, wtxid (10s)**
Point to the SegWit badge and the WTXID field: "SegWit moves signature data to a separate witness section. The TXID hashes without it, fixing a malleability bug. The WTXID includes it."

**8. SegWit discount visualization (5s)**
Scroll to the SegWit Savings section and point to the bar: "The filled bar is actual weight, the track is what it would cost as a legacy transaction. That's the discount."

**9. Script and address types + OP_RETURN payload (10s)**
Point to the output type tags in the outputs table (P2WPKH, P2TR, OP_RETURN): "Each output has a lock. P2WPKH is native SegWit. Taproot is the newest format — private and efficient. OP_RETURN stores arbitrary data on-chain and is unspendable." Click "show raw fields" on the outputs table and point to `op_return_data_utf8` and `op_return_protocol`.

**10. RBF signaling (5s)**
Point to the RBF warning chip: "RBF means this transaction can be replaced with a higher-fee version before confirmation. Controlled by the nSequence field on inputs."

**11. Timelocks (5s)**
Point to the Locktime stat row: "Absolute locktime prevents mining before a certain block height or timestamp. Per-input relative timelocks (BIP68) set a minimum wait after the previous output confirmed."

**12. Warnings (5s)**
Point to the warning chips: "The analyzer flags anything suspicious — high fees, dust outputs too small to spend, non-standard scripts, or RBF signaling."

**13. Raw fields — script asm and witness data (5s)**
Click "show raw fields" on the inputs table and point to `script_asm`, `witness[0]`, `witness[1]`: "These are the raw technical details — the script disassembly and the witness stack items."
