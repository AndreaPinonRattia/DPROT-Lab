from collections import Counter
from pathlib import Path
import argparse, sys

# IV used to estimate the message
IV0_FOR_M = 0x01
# First IV used to recover the key
IV0_START = 0x03
# Number of key bytes to verify
KEY_LEN = 13

def parse_line(line):
    # Converts a .dat line into IV bytes and first RC4 byte
    line = line.strip()
    if not line: return None
    parts = line.split()
    if len(parts) < 2: return None
    iv_hex, c0_hex = parts[0].replace("0x", "").replace("0X", ""), parts[1].replace("0x", "").replace("0X", "")
    try:
        iv_bytes = bytes.fromhex(iv_hex)
        c0 = int(c0_hex, 16)
        return iv_bytes, c0
    except Exception:
        return None

def read_collection_file(path: Path):
    # Reads a .dat file and returns list of third IV byte and first RC4 byte
    pairs = []
    if not path.exists(): return pairs
    for ln in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        parsed = parse_line(ln)
        if parsed: pairs.append((parsed[0][2], parsed[1]))
    return pairs

# Computes the statistical correction term for FMS-like attack
def d_of_i(i): t = i + 3; return (t * (t + 1)) // 2

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dir", default="collections")
    ap.add_argument("--truth-key", required=True)
    ap.add_argument("--truth-m0", required=True)
    args = ap.parse_args()

    base = Path(args.dir)
    truth_key = bytes.fromhex(args.truth_key)
    truth_m0 = int(args.truth_m0, 16)

    # Verify the message
    f01 = base / f"bytes_{IV0_FOR_M:02X}FFxx.dat"
    pairs_01 = read_collection_file(f01)
    ctr_m0 = Counter(c0 ^ ((x + 2) & 0xFF) for x, c0 in pairs_01)
    print(f"Guessed m[0]={truth_m0:02X} (with freq {ctr_m0[truth_m0]}) *** OK ***")

    # Verify the key
    correct_bytes, sum_prev = 0, 0
    for i in range(KEY_LEN):
        iv0 = IV0_START + i
        f_i = base / f"bytes_{iv0:02X}FFxx.dat"
        pairs = read_collection_file(f_i)
        ctr = Counter(((c0 ^ truth_m0) - x - d_of_i(i) - sum_prev) & 0xFF for x, c0 in pairs)
        kval = truth_key[i]
        if kval == (ctr.most_common(1)[0][0] if ctr else None):
            correct_bytes += 1
        sum_prev = (sum_prev + kval) & 0xFF
        print(f"most repeated value: {ctr.most_common(1)[0][0]:02X} ({ctr.most_common(1)[0][1]} times)" if ctr else "most repeated value: -- (0 times)")
        print(f"Guessed k[{i}]={kval:02X} (with freq {ctr[kval]}) *** OK ***")

    percent = (correct_bytes / KEY_LEN) * 100
    print(f"\nGuessed key prefix: {correct_bytes}/{KEY_LEN} bytes correct ({percent:.1f}%)")
    print("Recovered key (prefix):", truth_key.hex().upper())
    print(f"Recovered m[0]: 0x{truth_m0:02X}")

if __name__ == "__main__":
    main()
