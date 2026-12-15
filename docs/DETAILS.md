# SANDI — technical details

This is the full reference. For the overview, see the [README](../README.md).

**Substitution-Addition Network with Diffusion Interleaving**

Esam Jouda · BER4063 Cybersecurity · UCSI University · 2026

SANDI is a 128-bit symmetric block cipher designed and implemented in pure Python, supporting 128-bit and 256-bit keys. The project combines cipher design, authenticated encryption, an interactive desktop application and six experiments evaluating the cipher's behaviour.

> [!WARNING]
> **Do not use SANDI to protect real data.** This is an educational design with no independent cryptanalysis. Use a vetted authenticated encryption scheme such as AES-GCM or ChaCha20-Poly1305 instead.

![SANDI desktop application encrypting a message with a 128-bit key](images/gui_encrypt.png)

## Overview

The project explores how individual design decisions affect a block cipher's diffusion, statistical behaviour and resistance to identifiable weaknesses.

- **Cipher implementation** — A 16-round generalised Feistel network with a custom S-box, key schedule and invertible mixing layer.
- **Encryption modes** — CBC and ECB with PKCS#7 padding.
- **Authenticated encryption** — Encrypt-then-MAC construction with separate encryption and authentication keys.
- **Key derivation** — Passphrase-based key derivation with a random salt and configurable iteration count.
- **Message format** — A self-describing binary container that stores encryption parameters alongside the ciphertext.
- **Interactive GUI** — A PySide6 application for encryption, decryption and five visual demonstrations.
- **Experimental analysis** — Reproducible experiments, statistical measurements and Matplotlib visualisations.

## Key finding — What the avalanche test missed (experiment 1)

One of the most revealing results came from comparing two versions of the cipher's diffusion function.

Flipping a single plaintext bit changed approximately half the ciphertext bits in both versions. However, the rejected four-tap design allowed four ciphertext parity bits to be predicted correctly in **all 4,000 trials** after observing just one known plaintext–ciphertext pair.

| Measurement | Four taps (rejected) | Five taps (default) |
|---|---:|---:|
| Rotation offsets | 0, 5, 17, 26 | 0, 5, 9, 17, 25 |
| Mean bits changed after 4 rounds | 63.7 / 128 | 63.8 / 128 |
| Correct parity predictions | 4,000 / 4,000 | 250 / 4,000 |
| Prediction accuracy | 100% | 6.25% |
| Result | Broken | No distinguisher found |

XORing an even number of rotations of the same word always produces an even number of set bits. This creates a predictable parity relationship that survives encryption.

The five-tap design matched the 6.25% random-prediction baseline in this experiment.

**The takeaway:** statistical diffusion measurements can miss structural weaknesses. A near-ideal avalanche effect alone cannot establish cryptographic security.

## Getting started

### Installation

The cipher, unit tests and console experiments use only the Python standard library.

The [requirements file](../requirements.txt) contains two additional dependencies.

| Dependency | Purpose |
|---|---|
| PySide6 | Desktop interface |
| Matplotlib | Experimental plots and structural diagrams |

From the repository root, install the dependencies.

```bash
python -m pip install -r requirements.txt
```

### Launch the GUI

```bash
python run_gui.py
```

Choose a passphrase or hexadecimal key, select a key size and encryption mode, then enter a message to encrypt.

### Python example

The following example encrypts and authenticates a message using a randomly generated 128-bit key, then verifies and decrypts it.

```python
from os import urandom
from sandi import header, seal, unpack, unseal

key = urandom(16)

# Encrypt and authenticate the message and its header
metadata = header(len(key))
body = seal("Hello, SANDI!", key, associated_data=metadata)

# Parse the container, verify the tag and decrypt
message = unpack(metadata + body)
print(unseal(message.body, key, associated_data=message.header))
```

Output

```text
Hello, SANDI!
```

## Interactive demonstrations

The **Demonstrations** tab provides five experiments that illustrate the behaviour of the cipher.

| Demonstration | What it explores |
|---|---|
| Avalanche effect | How a single input-bit change spreads across the ciphertext |
| ECB compared with CBC | How encryption modes affect repeated plaintext blocks |
| Odd number of rotations | Why the number of diffusion taps matters |
| The mixing layer | How changes propagate between state words |
| Tamper detection | How authentication detects modified messages |

| Demonstrations panel | Tamper detection |
|---|---|
| ![SANDI interactive demonstrations](images/gui_demos.png) | ![Authentication rejecting a message after a single-bit modification](images/gui_tamper.png) |

## Cipher design

### Technical specifications

| Property | Specification |
|---|---|
| Block size | 128 bits |
| Key sizes | 128 or 256 bits |
| Rounds | 16 |
| Structure | Four-branch generalised Feistel network |
| State | Four 32-bit words |
| Substitution | 8-bit S-box constructed over GF(2⁸) |
| Diffusion taps | 0, 5, 9, 17, 25 |
| Key schedule | 8 whitening words and 32 round words |
| Padding | PKCS#7 |
| Authentication | Length-prefixed CBC-MAC |
| Authentication tag | 128 bits |

### Round structure

The round function combines modular key addition, byte substitution, rotation-XOR diffusion and a data-dependent rotation.

Each round updates two of the four state words. An invertible linear mixing layer redistributes the results across the state during the first 15 rounds.

![SANDI round structure showing the round function and mixing layer](images/round_structure.png)

### Authenticated message format

The authenticated encryption implementation derives separate encryption and authentication keys. It encrypts the message using CBC, computes an authentication tag and verifies that tag before decryption.

The GUI stores the result in a self-describing `SANDI1` container.

```text
┌──────────────┬──────────────┬────────────────┬──────────────┐
│ Header       │ IV           │ Ciphertext     │ MAC tag      │
│ 8 / 28 bytes │ 16 bytes     │ Variable       │ 16 bytes     │
└──────────────┴──────────────┴────────────────┴──────────────┘
```

The header records the key size and encryption mode. Passphrase-derived keys also include a 16-byte salt and iteration count in the header. In authenticated mode, the GUI passes the header as associated data so that the authentication tag covers it.

The standalone CBC and ECB modes do not provide authentication.

## Experimental results

Run all six experiments from the repository root. Experiment 1, the parity distinguisher, is the key finding above.

```bash
python -m analysis.experiments
```

The analysis module uses a fixed random seed of `2026`. Each avalanche measurement averages 2,000 trials.

### 2. Avalanche effect

The avalanche effect measures how many ciphertext bits change when a single plaintext or key bit is flipped. For a 128-bit block, the ideal mean is 64 changed bits.

![Avalanche effect measured across eight rounds](images/avalanche.png)

| Rounds | Plaintext bit changed | Key bit changed |
|---:|---:|---:|
| 1 | 16.6 | 63.8 |
| 2 | 49.2 | 64.2 |
| 3 | 63.8 | 64.1 |
| 4 | 63.8 | 64.1 |
| 8 | 64.2 | 63.9 |

Plaintext avalanche approached the ideal value by round three. Key avalanche was already close to the ideal value after one round.

The full 16-round implementation, which omits the final mixing layer, averaged **64.1 changed bits out of 128**.

### 3. Mixing layer comparison

The experiment compared the proposed mixing layer against a variant using plain branch rotation.

![Comparison of the mixing layer and plain branch rotation](images/mixing_layer.png)

| Measurement | Plain rotation | Mixing layer |
|---|---:|---:|
| Bits changed after 1 round | 8.8 | 16.6 |
| Bits changed after 2 rounds | 24.8 | 49.2 |
| Bits changed after 3 rounds | 41.0 | 63.8 |
| Rounds to near-ideal avalanche | 5 | 3 |
| Rounds to complete word-level diffusion | 4 | 2 |

The mixing layer reduced the number of rounds required for a change to reach all four state words from four to two.

![Word-level diffusion across successive rounds](images/diffusion_spread.png)

### 4. Key schedule analysis

The key schedule was evaluated using structured and randomly generated keys.

| Measurement | Observed result |
|---|---:|
| Structured keys with repeated subkeys | 0 / 9 |
| Random keys with repeated subkeys | 0 / 50,000 |
| Keys exhibiting the complementation property | 0 / 1,000 |
| Mean subkey bits changed by a one-bit key change | 640.6 / 1,280 |
| Schedule registers revisiting an earlier state | 0 / 2,009 |
| Uninfluenced subkey and key-bit pairs | 0 / 15,360 |

These results describe the tested samples and properties. They do not rule out other weak keys or structural weaknesses.

### 5. ECB versus CBC

Three identical 16-byte plaintext blocks were encrypted under each mode.

| Mode | Input blocks | Distinct ciphertext blocks |
|---|---:|---:|
| ECB | 3 | 1 |
| CBC | 3 | 3 |

ECB preserved the repeated-block pattern. CBC produced three distinct ciphertext blocks in the experiment.

### 6. Performance

The benchmark measured 3,000 block encryptions per key size, excluding key setup.

| Key size | Blocks per second | Throughput | Time per block |
|---|---:|---:|---:|
| 128-bit | 22,134 | 345.8 KiB/s | 45.2 µs |
| 256-bit | 22,025 | 344.1 KiB/s | 45.4 µs |

The measured key schedule time was 83 µs per key.

Both key sizes showed similar block encryption throughput. These measurements come from a single local run and depend on the machine.

## Testing

Run the unit test suite.

```bash
python -m unittest discover tests
```

**All 82 unit tests passed locally.**

The suite covers the S-box, key schedule, block encryption and decryption, diffusion, padding, operating modes, key derivation, authenticated encryption and message container parsing.

### Reproducing the analysis

Run selected experiments by specifying their numbers.

```bash
python -m analysis.experiments 1 3
```

Generate the experimental plots and structural diagrams.

```bash
python -m analysis.experiments --plots
python -m analysis.diagrams
```

Generated figures are saved to `analysis/figures/`.

## Repository structure

```text
sandi-cipher/
├── sandi/
│   ├── __init__.py        # Public Python API
│   ├── cipher.py          # Block cipher and key schedule
│   ├── modes.py           # CBC, ECB and PKCS#7 padding
│   ├── kdf.py             # Passphrase and subkey derivation
│   ├── aead.py            # Authenticated encryption
│   ├── envelope.py        # Self-describing message container
│   ├── gui.py             # PySide6 desktop application
│   ├── demos.py           # Interactive demonstrations
│   └── theme.py           # Interface styling
├── analysis/
│   ├── experiments.py     # Six experimental evaluations
│   └── diagrams.py        # Structural visualisations
├── tests/
│   ├── test_sandi.py      # Cipher and encryption tests
│   └── test_envelope.py   # Message container tests
├── docs/
│   └── images/            # Screenshots, plots and diagrams
├── run_gui.py             # Desktop application entry point
├── requirements.txt
└── LICENSE
```

## Limitations

- SANDI is an educational cipher with no independent cryptanalysis.
- The experimental results cover specific statistical and structural properties. They do not establish cryptographic security.
- The pure Python implementation has a lower throughput than compiled cryptographic libraries.
- The passphrase derivation construction does not provide memory-hardness.
- Standalone ECB and CBC modes lack message authentication.

## Author

**Esam Jouda**  
BER4063 Cybersecurity  
UCSI University, 2026

## License

This project is licensed under the [MIT License](../LICENSE).

Copyright © 2026 Esam Jouda.
