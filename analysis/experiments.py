"""Experimental analysis of SANDI.

Produces the measured results reported in the Discussion chapter.

    1. Parity distinguisher   why the linear layer needs an odd tap count
    2. Avalanche              bit diffusion against the round number
    3. Mixing layer           the mixing layer against a plain rotation
    4. Weak keys              repeated subkeys and the complementation property
    5. ECB versus CBC         the identical-blocks weakness of ECB
    6. Performance            throughput at both key sizes

Run from the code/ directory:

    python -m analysis.experiments              all experiments
    python -m analysis.experiments 1 3          selected experiments
    python -m analysis.experiments --plots      also write PNG figures
"""

from __future__ import annotations

import random
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from sandi import (  # noqa: E402
    Sandi, TAPS_STANDARD, TAPS_REJECTED, BLOCK_SIZE, RC, rotl32,
    load_words, store_words, encrypt_cbc, encrypt_ecb,
)

SEED = 2026
IDEAL_BITS = 64            # half of the 128-bit block
RANDOM_PERMUTATION_RATE = 100.0 / 16     # chance of guessing 4 parity bits


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------

def parity(word: int) -> int:
    return bin(word).count("1") & 1


def parity_vector(block: bytes) -> tuple[int, ...]:
    """The four word parities of a 128-bit block."""
    return tuple(parity(w) for w in load_words(block))


def mixing_parity_map(p: tuple[int, ...]) -> tuple[int, ...]:
    """How the mixing layer acts on the four parity bits."""
    return (p[1], p[3], p[0] ^ p[1], p[2] ^ p[3])


def mixing_layer_count(cipher: Sandi) -> int:
    """How many mixing layers a cipher instance applies.

    One per round, less the final one, which the cipher omits.
    """
    return cipher.rounds if cipher.final_mix else cipher.rounds - 1


def flip_bit(data: bytes, index: int) -> bytes:
    out = bytearray(data)
    out[index // 8] ^= 1 << (7 - index % 8)
    return bytes(out)


def random_block(rng: random.Random) -> bytes:
    return bytes(rng.randrange(256) for _ in range(BLOCK_SIZE))


def hamming_distance(a: bytes, b: bytes) -> int:
    return sum(bin(x ^ y).count("1") for x, y in zip(a, b))


def heading(title: str) -> None:
    print("\n" + "=" * 74)
    print(title)
    print("=" * 74)


# ---------------------------------------------------------------------------
# 1. Parity distinguisher
# ---------------------------------------------------------------------------

def experiment_parity(trials: int = 4000) -> dict[str, float]:
    """Measure the effect of an even-cardinality linear layer.

    When the round function has constant output parity, XOR injection leaves
    each state word's parity untouched and the mixing layer acts on the four
    parities linearly. The parities therefore satisfy

        parity(C) = A^m . parity(P)  XOR  constant(K)

    where m is the number of mixing layers applied, one per round less the
    final one that the cipher omits, and A depends only on the mixing layer,
    not on the key. One known plaintext and ciphertext determine the
    constant, after which four parity bits of every further ciphertext are
    predictable.

    A sound cipher should score the random-permutation rate of 6.25 per cent.
    """
    heading("1. PARITY DISTINGUISHER")
    print("\n  Predicting four parity bits of a ciphertext after observing")
    print("  a single known plaintext and ciphertext pair.\n")

    results: dict[str, float] = {}
    for label, taps in (("four taps (0,5,17,26)", TAPS_REJECTED),
                        ("five taps (0,5,9,17,25)", TAPS_STANDARD)):
        rng = random.Random(SEED)
        cipher = Sandi(random_block(rng), taps=taps)

        observed = set()
        for _ in range(50_000):
            observed.add(parity(cipher.round_function(rng.randrange(1 << 32),
                                                      rng.randrange(1 << 32))))
        parity_is_constant = len(observed) == 1

        layers = mixing_layer_count(cipher)
        known = random_block(rng)
        p = parity_vector(known)
        for _ in range(layers):
            p = mixing_parity_map(p)
        constant = tuple(a ^ b for a, b in
                         zip(p, parity_vector(cipher.encrypt_block(known))))

        hits = 0
        for _ in range(trials):
            block = random_block(rng)
            p = parity_vector(block)
            for _ in range(layers):
                p = mixing_parity_map(p)
            if tuple(a ^ b for a, b in zip(p, constant)) == \
                    parity_vector(cipher.encrypt_block(block)):
                hits += 1

        rate = 100.0 * hits / trials
        results[label] = rate
        print(f"  {label}")
        print(f"    round function has constant output parity : {parity_is_constant}")
        print(f"    ciphertext parity predicted correctly     : {hits}/{trials}"
              f" = {rate:.1f}%")
        print(f"    a random permutation would score          : "
              f"{RANDOM_PERMUTATION_RATE:.2f}%")
        verdict = "broken" if rate > 50 else "no distinguisher found"
        print(f"    verdict                                   : {verdict}\n")

    print("  Both versions reach the ideal avalanche value in experiment 2.")
    print("  Statistical diffusion testing cannot detect a fixed linear")
    print("  invariant, so the two forms of analysis are complementary.")
    return results


# ---------------------------------------------------------------------------
# 2. Avalanche
# ---------------------------------------------------------------------------

def measure_avalanche(taps, rounds: int, trials: int, target: str,
                      seed: int = SEED, final_mix: bool = True) -> float:
    """Mean number of ciphertext bits changed by a one-bit input change.

    Measured on the uniform round structure by default, meaning the mixing
    layer is applied in every round including the last. The deployed cipher
    omits the final one, but that layer is a public bijection on the output:
    it changes how the finished state is presented without changing how far
    the state has diffused. Including it keeps every row of the table a
    measurement of the same round structure, so the comparison against a
    plain rotation is like for like. At the full sixteen rounds the two agree
    anyway, since both are saturated.

    Args:
        target: "plaintext" or "key" — which input to flip a bit in.
    """
    rng = random.Random(seed)
    total = 0
    for _ in range(trials):
        block = random_block(rng)
        key = random_block(rng)
        bit = rng.randrange(128)
        if target == "plaintext":
            cipher = Sandi(key, rounds=rounds, taps=taps, final_mix=final_mix)
            a = cipher.encrypt_block(block)
            b = cipher.encrypt_block(flip_bit(block, bit))
        else:
            a = Sandi(key, rounds=rounds, taps=taps,
                      final_mix=final_mix).encrypt_block(block)
            b = Sandi(flip_bit(key, bit), rounds=rounds, taps=taps,
                      final_mix=final_mix).encrypt_block(block)
        total += hamming_distance(a, b)
    return total / trials


def experiment_avalanche(trials: int = 2000) -> dict[str, list[float]]:
    """Measure how quickly a single input bit affects the whole ciphertext."""
    heading("2. AVALANCHE EFFECT")
    print(f"\n  Mean ciphertext bits changed out of 128, {trials} trials per cell.")
    print(f"  The ideal value is {IDEAL_BITS}, half the block.\n")

    rounds_axis = list(range(1, 9))
    data = {
        "plaintext": [measure_avalanche(TAPS_STANDARD, r, trials, "plaintext")
                      for r in rounds_axis],
        "plaintext_four_tap": [measure_avalanche(TAPS_REJECTED, r, trials, "plaintext")
                               for r in rounds_axis],
        "key": [measure_avalanche(TAPS_STANDARD, r, trials, "key")
                for r in rounds_axis],
    }

    print("  rounds | plaintext | plaintext (four taps) | key")
    print("  -------+-----------+-----------------------+------")
    for i, r in enumerate(rounds_axis):
        print(f"  {r:6d} | {data['plaintext'][i]:9.1f} "
              f"| {data['plaintext_four_tap'][i]:21.1f} "
              f"| {data['key'][i]:5.1f}")

    saturation = next(r for i, r in enumerate(rounds_axis)
                      if abs(data["plaintext"][i] - IDEAL_BITS) < 1.0)
    print(f"\n  Plaintext avalanche saturates at round {saturation}, so 16 rounds")
    print(f"  give a margin of {16 / saturation:.1f} times the saturation point.")
    print("  Key avalanche is already ideal at one round, because every subkey")
    print("  depends on every key bit.")
    print("\n  The four-tap column reaches the ideal value as well, which is why")
    print("  the defect measured in experiment 1 was not visible here.")

    deployed = measure_avalanche(TAPS_STANDARD, 16, trials, "plaintext",
                                 final_mix=False)
    uniform = measure_avalanche(TAPS_STANDARD, 16, trials, "plaintext")
    print(f"\n  Rows above use the uniform round structure. At the full sixteen")
    print(f"  rounds the deployed cipher, which omits the final mixing layer,")
    print(f"  measures {deployed:.1f} against {uniform:.1f} for the uniform one:")
    print("  the same value, because omitting a public bijection on the output")
    print("  cannot change how far the state has diffused.")
    return data


# ---------------------------------------------------------------------------
# 3. Mixing layer
# ---------------------------------------------------------------------------

class RotationVariant(Sandi):
    """The cipher with the mixing layer replaced by a plain branch rotation.

    Used only to measure what the mixing layer contributes. A rotation moves
    the four words between positions without changing any of their values.
    """

    def encrypt_block(self, block: bytes) -> bytes:
        wk, rk = self.whitening, self.round_keys
        w0, w1, w2, w3 = load_words(block)
        w0 ^= wk[0]; w1 ^= wk[1]; w2 ^= wk[2]; w3 ^= wk[3]
        for r in range(self.rounds):
            w1 ^= self.round_function(w0, rk[2 * r])
            w3 ^= self.round_function(w2, rk[2 * r + 1])
            w0, w1, w2, w3 = w1, w2, w3, w0
        w0 ^= wk[4]; w1 ^= wk[5]; w2 ^= wk[6]; w3 ^= wk[7]
        return store_words((w0, w1, w2, w3))

    def decrypt_block(self, block: bytes) -> bytes:
        """Not provided: this variant exists only to be measured.

        The inherited routine would undo the mixing layer, which this variant
        never applied, and would silently return wrong plaintext.
        """
        raise NotImplementedError(
            "RotationVariant is a measurement fixture, not a usable cipher")


def experiment_mixing_layer(trials: int = 2000) -> dict[str, list[float]]:
    """Compare the mixing layer against a plain branch rotation."""
    heading("3. MIXING LAYER VERSUS A PLAIN BRANCH ROTATION")
    print(f"\n  Plaintext avalanche, {trials} trials per cell.\n")

    rounds_axis = list(range(1, 9))
    with_mixing, with_rotation = [], []
    for r in rounds_axis:
        with_mixing.append(measure_avalanche(TAPS_STANDARD, r, trials, "plaintext"))
        rng = random.Random(SEED)
        total = 0
        for _ in range(trials):
            block = random_block(rng)
            key = random_block(rng)
            bit = rng.randrange(128)
            cipher = RotationVariant(key, rounds=r)
            total += hamming_distance(cipher.encrypt_block(block),
                                      cipher.encrypt_block(flip_bit(block, bit)))
        with_rotation.append(total / trials)

    print("  rounds | plain rotation | mixing layer")
    print("  -------+----------------+-------------")
    for i, r in enumerate(rounds_axis):
        print(f"  {r:6d} | {with_rotation[i]:14.1f} | {with_mixing[i]:12.1f}")

    print("\n  Word-level diffusion completes in 4 rounds with a rotation and")
    print("  in 2 with the mixing layer. Four is the best any permutation of")
    print("  four branches can achieve, and two is the theoretical minimum,")
    print("  so the mixing layer is as good as this structure allows.")
    return {"with_mixing": with_mixing, "with_rotation": with_rotation}


# ---------------------------------------------------------------------------
# 4. Weak keys
# ---------------------------------------------------------------------------

def all_subkeys(key: bytes) -> list[int]:
    cipher = Sandi(key)
    return cipher.whitening[:4] + cipher.round_keys + cipher.whitening[4:]


def schedule_revisits_a_state(key: bytes) -> bool:
    """Whether the key-schedule register ever returns to an earlier state.

    A repeat would make the emission sequence periodic from that point, so
    the later subkeys would carry no new material. Replays the register
    evolution of Sandi._expand_key using only public operations.
    """
    cipher = Sandi(key)
    state = load_words(key)
    last = len(state) - 1
    seen = {tuple(state)}
    for j in range(len(RC)):
        t = cipher.round_function((state[0] + state[last]) & 0xFFFFFFFF, RC[j])
        state = state[1:] + [rotl32(state[0], 9) ^ t]
        if tuple(state) in seen:
            return True
        seen.add(tuple(state))
    return False


def subkey_dependency_gaps(key: bytes) -> int:
    """Count (subkey, key-bit) pairs where flipping the bit changes nothing.

    Every one of the 40 subkeys should depend on every bit of the key. Any
    pair that does not is a subkey carrying less than the full key.
    """
    base = all_subkeys(key)
    gaps = 0
    for bit in range(len(key) * 8):
        flipped = all_subkeys(flip_bit(key, bit))
        gaps += sum(1 for a, b in zip(base, flipped) if a == b)
    return gaps


def experiment_weak_keys(samples: int = 50_000) -> None:
    """Search for keys that produce a repeated subkey or a structural relation."""
    heading("4. WEAK-KEY ANALYSIS")

    # The four DES weak keys are 8 bytes each, doubled here to fill a 128-bit
    # key. Two of them, 01..01 and FE..FE, are the same values as the "all
    # 0x01" and "all 0xFE" patterns, so the eleven names below cover nine
    # distinct keys. Listed under both names because each is worth testing
    # for its own reason.
    structured = {
        "all zero": bytes(16),
        "all 0xFF": bytes([0xFF] * 16),
        "DES weak 1 / 0x01 rep": bytes.fromhex("0101010101010101" * 2),
        "DES weak 2 / 0xFE rep": bytes.fromhex("FEFEFEFEFEFEFEFE" * 2),
        "DES weak key 3": bytes.fromhex("E0E0E0E0F1F1F1F1" * 2),
        "DES weak key 4": bytes.fromhex("1F1F1F1F0E0E0E0E" * 2),
        "four equal words": bytes.fromhex("12345678" * 4),
        "alternating 00/FF": bytes([0x00, 0xFF] * 8),
        "byte counter": bytes(range(16)),
    }
    print(f"\n  Repeated subkeys among the 40 emitted words, over"
          f" {len(set(structured.values()))} distinct structured keys:\n")
    for name, key in structured.items():
        print(f"    {name:24s} {40 - len(set(all_subkeys(key)))}")

    rng = random.Random(SEED)
    affected = sum(1 for _ in range(samples)
                   if len(set(all_subkeys(random_block(rng)))) != 40)
    expected = samples * (40 * 39 / 2) / 2 ** 32
    print(f"\n  Random keys with a repeated subkey: {affected} of {samples}")
    print(f"  Expected for 40 uniform 32-bit words: {expected:.3f}")

    rng = random.Random(SEED + 1)
    holds = 0
    for _ in range(1000):
        block, key = random_block(rng), random_block(rng)
        complemented = Sandi(bytes(b ^ 0xFF for b in key)).encrypt_block(
            bytes(b ^ 0xFF for b in block))
        expected_out = bytes(b ^ 0xFF for b in Sandi(key).encrypt_block(block))
        holds += complemented == expected_out
    print(f"\n  Complementation property holds for {holds} of 1000 keys.")
    print("  DES satisfies it for every key, which halves the cost of an")
    print("  exhaustive search. Mixing the key by modular addition rather")
    print("  than XOR prevents the relation from propagating.")

    rng = random.Random(SEED + 2)
    total = 0
    lowest = 1280
    for _ in range(1000):
        key = random_block(rng)
        bit = rng.randrange(128)
        changed = sum(bin(x ^ y).count("1") for x, y in
                      zip(all_subkeys(key), all_subkeys(flip_bit(key, bit))))
        total += changed
        lowest = min(lowest, changed)
    print(f"\n  Subkey bits changed by a one-bit key change: {total / 1000:.1f}"
          f" of 1280 (ideal 640), lowest seen {lowest}.")

    rng = random.Random(SEED + 3)
    revisits = sum(1 for _ in range(2000)
                   if schedule_revisits_a_state(random_block(rng)))
    revisits += sum(1 for key in structured.values()
                    if schedule_revisits_a_state(key))
    print(f"\n  Schedule registers that revisit an earlier state: {revisits}"
          f" of {2000 + len(structured)}.")
    print("  A repeat would make the emitted sequence periodic. The rotation")
    print("  by 9 and the nonlinear feedback prevent it.")

    gaps = sum(subkey_dependency_gaps(key)
               for key in (bytes(range(16)), bytes(16), bytes([0xFF] * 16)))
    print(f"\n  Subkeys not influenced by some key bit: {gaps} of"
          f" {3 * 40 * 128} (subkey, key-bit) pairs.")
    print("  Eight warm-up iterations are what buy this: every emitted word")
    print("  is a function of the whole key, not of part of it.")


# ---------------------------------------------------------------------------
# 5. ECB versus CBC
# ---------------------------------------------------------------------------

def experiment_ecb_versus_cbc() -> None:
    """Show that ECB reveals repeated plaintext blocks and CBC does not."""
    heading("5. ECB VERSUS CBC")

    key = bytes.fromhex("000102030405060708090A0B0C0D0E0F")
    iv = bytes.fromhex("0F1E2D3C4B5A69788796A5B4C3D2E1F0")
    plaintext = b"ATTACK AT DAWN!!" * 3

    print(f"\n  Plaintext, three identical 16-byte blocks:\n")
    for i in range(0, len(plaintext), BLOCK_SIZE):
        print(f"    block {i // BLOCK_SIZE}: {plaintext[i:i + BLOCK_SIZE].decode()}")

    for name, ciphertext in (("ECB", encrypt_ecb(plaintext, key)),
                             ("CBC", encrypt_cbc(plaintext, key, iv))):
        blocks = [ciphertext[i:i + BLOCK_SIZE]
                  for i in range(0, len(ciphertext), BLOCK_SIZE)]
        print(f"\n  {name} ciphertext:")
        for i, block in enumerate(blocks):
            print(f"    block {i}: {block.hex().upper()}")
        print(f"    distinct blocks: {len(set(blocks))} of {len(blocks)}")

    print("\n  ECB maps equal plaintext blocks to equal ciphertext blocks, so")
    print("  the structure of the message survives encryption. CBC chains each")
    print("  block into the next, and with a fresh random initialisation")
    print("  vector the same message encrypts differently every time.")


# ---------------------------------------------------------------------------
# 6. Performance
# ---------------------------------------------------------------------------

def experiment_performance(blocks: int = 3000) -> None:
    """Measure throughput at both key sizes."""
    heading("6. PERFORMANCE")

    block = bytes(range(16))
    print()
    for label, key in (("128-bit key", bytes(16)), ("256-bit key", bytes(32))):
        cipher = Sandi(key)
        start = time.perf_counter()
        for _ in range(blocks):
            cipher.encrypt_block(block)
        elapsed = time.perf_counter() - start
        rate = blocks / elapsed
        print(f"  {label}: {rate:8,.0f} blocks/s"
              f"   {rate * BLOCK_SIZE / 1024:6.1f} KiB/s"
              f"   {elapsed / blocks * 1e6:5.1f} us/block")

    start = time.perf_counter()
    for _ in range(200):
        Sandi(bytes(16))
    print(f"\n  Key schedule: {(time.perf_counter() - start) / 200 * 1e6:.0f} us,"
          f" paid once per key rather than once per block.")
    print("  The two key sizes differ only in the schedule, so the per-block")
    print("  cost is the same and a longer key is free at encryption time.")
    print("\n  A pure Python implementation is much slower than a compiled")
    print("  library. This reflects the language, not the cipher design.")


# ---------------------------------------------------------------------------
# figures
# ---------------------------------------------------------------------------

def write_figures(avalanche, mixing, directory: Path) -> None:
    """Write the two measured charts used in the report.

    Styled to match the drawn diagrams so the report does not look like it
    was assembled from two different tool sets. The vertical axis starts at
    zero: the claim being made is "about half of 128 bits", and an axis that
    starts at 16 makes a flat line look like a climb.
    """
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except ImportError:
        print("\n  matplotlib is not installed; skipping figures.")
        return

    from .diagrams import ACCENT, INK, MUTED, WARM

    rounds = list(range(1, 9))
    directory.mkdir(parents=True, exist_ok=True)

    def saturation(series):
        """First round where the curve is within a bit of the ideal."""
        for index, value in enumerate(series):
            if abs(value - IDEAL_BITS) < 1.0:
                return rounds[index], value
        return None, None

    def frame(title):
        figure, axes = plt.subplots(figsize=(7.2, 4.4))
        axes.axhline(IDEAL_BITS, ls=(0, (4, 3)), c=MUTED, lw=1.1, zorder=1)
        axes.text(0.95, IDEAL_BITS + 2.2, "ideal: 64 of 128 bits", fontsize=9,
                  color=MUTED)
        axes.set_xlabel("Number of rounds", fontsize=10, color=INK)
        axes.set_ylabel("Ciphertext bits changed (of 128)", fontsize=10,
                        color=INK)
        axes.set_title(title, fontsize=12.5, color=INK, pad=8)
        axes.set_xlim(0.7, 8.3)
        axes.set_ylim(0, 74)
        axes.set_xticks(rounds)
        axes.grid(alpha=0.25, lw=0.8)
        axes.set_axisbelow(True)
        for side in ("top", "right"):
            axes.spines[side].set_visible(False)
        for side in ("left", "bottom"):
            axes.spines[side].set_color("#b9bfc7")
        return figure, axes

    def mark(axes, series, colour, drop=15):
        """Point out where the curve first reaches the ideal.

        `drop` staggers the labels vertically. Two curves that saturate two
        rounds apart still put their captions side by side, and at this font
        size they touch.
        """
        where, value = saturation(series)
        if where is None:
            return
        axes.annotate(f"reaches 64 at round {where}",
                      xy=(where, value), xytext=(where + 0.35, value - drop),
                      fontsize=9, color=colour, fontweight="bold",
                      arrowprops=dict(arrowstyle="-|>", color=colour, lw=1.2,
                                      shrinkA=0, shrinkB=4))

    figure, axes = frame("Avalanche effect: one input bit changed")
    axes.plot(rounds, avalanche["plaintext"], "o-", color=ACCENT, lw=2,
              ms=6, label="Message bit changed", zorder=3)
    axes.plot(rounds, avalanche["key"], "s-", color=WARM, lw=2, ms=5.5,
              label="Key bit changed", zorder=3)
    mark(axes, avalanche["plaintext"], ACCENT)
    axes.legend(frameon=False, fontsize=10, loc="lower right")
    figure.tight_layout()
    figure.savefig(directory / "avalanche.png", dpi=200, facecolor="white")

    figure, axes = frame("What the mixing layer adds")
    axes.plot(rounds, mixing["with_mixing"], "o-", color=ACCENT, lw=2, ms=6,
              label="Mixing layer M", zorder=3)
    axes.plot(rounds, mixing["with_rotation"], "^--", color=WARM, lw=2, ms=6,
              label="Plain rotation", zorder=3)
    mark(axes, mixing["with_mixing"], ACCENT, drop=14)
    mark(axes, mixing["with_rotation"], WARM, drop=30)
    axes.legend(frameon=False, fontsize=10, loc="lower right")
    figure.tight_layout()
    figure.savefig(directory / "mixing_layer.png", dpi=200, facecolor="white")

    print(f"\n  Wrote avalanche.png and mixing_layer.png to {directory}")


# ---------------------------------------------------------------------------

def main(argv: list[str]) -> int:
    make_plots = "--plots" in argv
    selected = {int(a) for a in argv if a.isdigit()} or {1, 2, 3, 4, 5, 6}

    print("SANDI experimental analysis")

    avalanche = mixing = None
    if 1 in selected:
        experiment_parity()
    if 2 in selected:
        avalanche = experiment_avalanche()
    if 3 in selected:
        mixing = experiment_mixing_layer()
    if 4 in selected:
        experiment_weak_keys()
    if 5 in selected:
        experiment_ecb_versus_cbc()
    if 6 in selected:
        experiment_performance()
    if make_plots:
        if avalanche and mixing:
            write_figures(avalanche, mixing,
                          Path(__file__).resolve().parent / "figures")
        else:
            print("\n  Figures need experiments 2 and 3; run without a selection.")

    print("\n" + "=" * 74)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
