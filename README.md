# SANDI — an educational 128-bit block cipher

**Esam Jouda** · BER4063 Cybersecurity course project · UCSI University · 2026

> [!WARNING]
> **Do not use SANDI to protect real data.** It is an educational design with no independent cryptanalysis. Use a vetted scheme such as AES-GCM or ChaCha20-Poly1305 instead.

A 16-round, four-branch generalised Feistel cipher (128-bit block, 128- or 256-bit key) implemented in pure Python. It comes with CBC and ECB modes, passphrase key derivation, encrypt-then-MAC authenticated encryption, a self-describing message format, a PySide6 desktop app and six reproducible experiments.

![SANDI desktop application encrypting a message with a 128-bit key](docs/images/gui_encrypt.png)

## Key finding: what the avalanche test missed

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

## Results

- **82 unit tests pass** (`python -m unittest discover tests`).
- Plaintext avalanche reaches the ideal of about 64 changed bits out of 128 by round 3, and the full 16-round cipher averages 64.1.
- The mixing layer spreads a one-bit change to all four state words in 2 rounds instead of 4.
- About 22,000 block encryptions per second in pure Python (machine-dependent).

## Quick start

```bash
git clone https://github.com/esamjouda/sandi-cipher.git
cd sandi-cipher
python -m pip install -r requirements.txt   # PySide6 and matplotlib, for the GUI and plots only
python run_gui.py
python -m analysis.experiments              # all six experiments
python -m unittest discover tests
```

The cipher specification, message format, every experiment table and the repository layout are in **[docs/DETAILS.md](docs/DETAILS.md)**.

## License

MIT, see [LICENSE](LICENSE).
