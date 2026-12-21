[🏠 Index](README.md) · [⚡ Quick start](00-quick-start.md) · [← Previous: Sending transactions](11-usage/sending-transactions.md) · [Next: Testing and compatibility →](13-testing.md)

---

# Metrics and performance

## Contents

- [Size impact](#size-impact)
- [Signature metrics (CSV)](#signature-metrics-csv)
- [DSA microbenchmark: verification cost in gas](#dsa-microbenchmark-verification-cost-in-gas)
- [Performance design](#performance-design)
- [Standard Besu metrics](#standard-besu-metrics)

## Size impact

Bytes that a signature adds to a payload, compared with ECDSA:

| DSA | Signature | Public key carried | Total | × ECDSA |
|---|---|---|---|---|
| `SECP256K1` | 65 | 0 | 65 | 1 |
| `FALCON512` | ≈ 655 | 896 | ≈ 1 551 | ≈ 24 |
| `SECP256K1-FALCON512` | ≈ 720 | 896 | ≈ 1 616 | ≈ 25 |
| `MLDSA44` | 2 420 | 1 312 | 3 732 | 57 |
| `SECP256K1-MLDSA44` | 2 485 | 1 312 | 3 797 | 58 |
| `MLDSA65` | 3 309 | 1 952 | 5 261 | 81 |
| `MLDSA87` | 4 627 | 2 592 | 7 219 | 111 |

A simple transfer is about 110 bytes with ECDSA and about 3.9 KB with `SECP256K1-MLDSA44`. The size affects block size,
gossip bandwidth, transaction pool memory and storage. It does not affect gas (see
[Transactions → Gas](04-transactions.md#gas)). With a hybrid node DSA, every consensus message and commit seal also
carries about 3.8 KB of signature and key.

## Signature metrics (CSV)

The node records the time taken by every signing, verification and public-key recovery operation in CSV files. The
classes are in `crypto/algorithms/.../crypto/pqc/metrics/` (`CSVWriter`, `MetricWriters`).

| File | Header | Written when |
|---|---|---|
| `/usr/app/sign-metrics.csv` | `DSASigningTime(ns),Algorithm,Context` | the node signs with its node key (consensus, seals, discovery, node records) |
| `/usr/app/verify-metrics.csv` | `DSAVerificationTime(ns),isSignatureValid,Algorithm,Context` | a signature is verified (transactions, consensus messages, seals, Clique headers, discovery packets, ENRs) |
| `/usr/app/pkr-metrics.csv` | `PKRTime(ns),isRecovered,Algorithm,Context` | a public key is recovered (transactions, delegations, RLPx handshake, ENRs) |

- **`Algorithm`** shows which part of a hybrid did the work. For example, `SECP256K1-(MLDSA44)` means the ML-DSA half was
  verified, and `(SECP256K1)-MLDSA44` means the ECDSA half was recovered.
- **`Context`** names the operation, for example `tx`, `delegation`, `qbft-commit`, `qbft-commit-seal`,
  `clique-block-header`, `discv4-packet`, `node-record` or `rlpx-handshake`.

Behaviour:

- Metrics are **always on** when `/usr/app/` is writable, which is the case in the Docker image used by
  [besu-qbft](11-usage/running-a-network.md). Elsewhere, the directory usually does not exist, and samples are silently
  discarded.
- Samples are written by one background daemon thread through a bounded queue (100 000 entries). When the queue is full,
  samples are dropped, with a single warning. Writing metrics never blocks consensus.
- Files are appended across restarts. A file with an outdated header is renamed with a timestamp suffix.

In besu-qbft, `/usr/app` is the node's directory, so the files appear in `node-N/` on the host:

```bash
head -3 besu-qbft/node-1/verify-metrics.csv
```

```text
DSAVerificationTime(ns),isSignatureValid,Algorithm,Context
412350,yes,SECP256K1-(MLDSA44),tx
198220,yes,SECP256K1-(MLDSA44),qbft-commit
```

The values above illustrate the format. They are not reference measurements.

## DSA microbenchmark: verification cost in gas

Verifying a post-quantum signature is more expensive than recovering an ECDSA key. The microbenchmark measures that cost
and expresses it in gas. Its `gas (relative)` column is the CPU part of the base cost each `dsaType` pays (see
[Gas](04-transactions.md#gas)); re-run it before changing those prices.

Sources, in `crypto/algorithms/src/jmh/java/org/hyperledger/besu/crypto/`:

| Class | Role |
|---|---|
| `SignatureCostBenchmark` | A JMH benchmark parameterized over every `DSAParametersSet` |
| `SignatureGasReport` | Runs the benchmark and prints the gas table |

### Running it

```bash
./gradlew :crypto:algorithms:signatureGasReport
```

To measure only some algorithms (the `SECP256K1` baseline must be included):

```bash
./gradlew :crypto:algorithms:signatureGasReport -PjmhArgs="-p dsaType=SECP256K1,MLDSA44,SECP256K1-MLDSA44"
```

The default settings are 5 × 1 s warm-up, 10 × 1 s measurement and 3 forks per algorithm, so a full run takes several
minutes. Run it on an idle machine.

### What it measures

- The cost of **authenticating one signature the way the node does**:
  - for recoverable algorithms (`SECP256K1`, `SECP256R1`), public-key recovery;
  - for the others, `verify()`;
  - for hybrids, both halves **one after the other**: recovery of the ECDSA half, then verification of the post-quantum
    half over `hash ‖ σ₁`. This gives CPU cost, not the parallel wall-clock time of the node.
- 64 different key/message/signature fixtures, each checked at set-up to authenticate correctly.
- The validator's verification cache is bypassed, so this is the cost of a transaction seen for the first time.

### Reading the report

| Column | Meaning |
|---|---|
| `dsaType` | the algorithm |
| `time (us/op)` | average time per authentication, in microseconds |
| `± error` | 99.9 % confidence interval |
| `ratio` | time relative to `SECP256K1` |
| `gas (relative)` | `3000 × ratio`: anchored to the 3000 gas that `ECRECOVER` costs. Independent of the machine |
| `conserv. (rel.)` | `3000 × (time + error) / (baseline − error)`: an upper bound to round the price up to |
| `gas (absolute)` | `time × 100 Mgas/s` (1 gas = 10 ns, the target of Besu's `evmtool`). Depends on the machine |

All algorithms are measured in the same run, so load on the machine mostly cancels out in the relative columns. Prefer
`gas (relative)` or `conserv. (rel.)` when comparing algorithms or proposing prices.

### Reference results

The run below, of 6 November 2026, is the one the [base costs](04-transactions.md#gas) in
`PragueGasCalculator#dsaBaseCost` come from.

| Setting | Value |
|---|---|
| Baseline (`SECP256K1`) | 40.278 µs/op |
| `SECP256K1` / `SECP256R1` | native implementations |
| Iterations | 3 forks × 10 × 1 s (warm-up 5 × 1 s) |
| JVM | OpenJDK 64-Bit Server VM 21.0.12.1+1-1-24.04.4-Ubuntu |
| JMH | 1.37 |
| Machine | Linux amd64, Intel Core Ultra 7 165U, 14 CPUs |

#### Measurements

`± error` is the half-width of the 99.9 % confidence interval.

| `dsaType` | time (µs/op) | ± error | min – max | ratio | gas (relative) | conserv. (rel.) | gas (absolute) |
|---|--:|--:|--:|--:|--:|--:|--:|
| **`SECP256K1`** (baseline) | 40.278 | 1.500 (3.7 %) | 36.0 – 44.3 | 1.00 | 3 000 | 3 233 | 4 028 |
| `SECP256R1` | 182.973 | 4.808 (2.6 %) | 173.4 – 194.4 | 4.54 | 13 629 | 14 528 | 18 298 |
| `MLDSA44` | 78.949 | 2.580 (3.3 %) | 73.8 – 87.6 | 1.96 | 5 881 | 6 308 | 7 895 |
| `MLDSA65` | 119.633 | 1.006 (0.8 %) | 117.1 – 123.9 | 2.97 | 8 911 | 9 334 | 11 964 |
| `MLDSA87` | 195.789 | 1.478 (0.8 %) | 191.7 – 202.6 | 4.86 | 14 583 | 15 262 | 19 579 |
| `FALCON512` | 42.731 | 1.252 (2.9 %) | 40.6 – 51.3 | 1.06 | 3 183 | 3 403 | 4 274 |
| `SECP256K1-MLDSA44` | 112.638 | 1.861 (1.7 %) | 108.2 – 118.3 | 2.80 | 8 390 | 8 859 | 11 264 |
| `SECP256K1-FALCON512` | 80.560 | 3.836 (4.8 %) | 76.6 – 109.5 | 2.00 | 6 001 | 6 530 | 8 056 |

`gas (absolute)` = 4 028 gas × ratio, where 4 028 gas = 40.278 µs/op at 100 Mgas/s on this machine.

#### Total gas per `dsaType`

The base cost each flexible transaction pays, `16 960 + gas (relative) + 16 × (signature bytes + key bytes)` (see
[Gas](04-transactions.md#gas) for each term). Most of it pays for the bytes the transaction carries, not for the CPU.

| `dsaType` | sig bytes | key bytes | fixed | CPU gas | bytes gas | **total gas** |
|---|--:|--:|--:|--:|--:|--:|
| `SECP256K1` | 65 | 0 | 16 960 | 3 000 | 1 040 | **21 000** |
| `SECP256R1` | 65 | 0 | 16 960 | 13 629 | 1 040 | **31 629** |
| `MLDSA44` | 2 420 | 1 312 | 16 960 | 5 881 | 59 712 | **82 553** |
| `MLDSA65` | 3 309 | 1 952 | 16 960 | 8 911 | 84 176 | **110 047** |
| `MLDSA87` | 4 627 | 2 592 | 16 960 | 14 583 | 115 504 | **147 047** |
| `FALCON512` | 752 (max) | 896 | 16 960 | 3 183 | 26 368 | **46 511** |
| `SECP256K1-MLDSA44` | 2 485 | 1 312 | 16 960 | 8 390 | 60 752 | **86 102** |
| `SECP256K1-FALCON512` | 817 (max) | 896 | 16 960 | 6 001 | 27 408 | **50 369** |

![Total gas per dsaType: fixed 16 960, CPU gas and signature and key bytes, stacked](images/signature-gas.svg)

Calldata, access list, code delegations and contract creation are
not included: they are charged as for any other transaction.

## Performance design

Measures taken so that post-quantum verification can run on every node and at every stage (see
[Transactions → Validation](04-transactions.md#where-transaction-signatures-are-checked)):

| Measure | Effect |
|---|---|
| Account DSA instances built **once** at start-up and shared | Previously, building instances took about 22 ms per lookup for `SECP256K1-MLDSA44`, 84 % of QBFT CPU time |
| Successful verifications cached by transaction hash (100 000 entries) | Each transaction is verified once per node, although it passes through pool admission, selection, proposal validation and import |
| Sender cache checked before key resolution | No repeated key recovery |
| Recoverable DSAs skip `verify()` | Recovery already authenticates the signature |
| Hybrid halves verified in parallel | Lower latency for hybrid verification |
| Consensus messages decoded once | Each message is verified once instead of twice |
| Metrics on a background thread with a bounded queue | Writing metrics cannot stall the node |
| Pool memory accounting includes keys and signatures | Pool limits stay accurate with multi-kilobyte transactions |

## Standard Besu metrics

The standard Besu metrics (`--metrics-enabled`) are unchanged.

---

[🏠 Index](README.md) · [⚡ Quick start](00-quick-start.md) · [← Previous: Sending transactions](11-usage/sending-transactions.md) · [Next: Testing and compatibility →](13-testing.md)
