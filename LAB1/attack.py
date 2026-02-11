from pathlib import Path
from collections import Counter
import argparse

# Statistical correction values d[i] for FMS-like attack
D_VALUES = [6, 10, 15, 21, 28, 36, 45, 55, 66, 78, 91, 105, 120]
# Number of key bytes to recover
KEY_LEN = 13

def parse_file(path: Path):
    # Reads a .dat file and returns list of third IV byte and first RC4 byte
    data = []
    if not path.exists():
        return data
    for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        parts = line.strip().split()
        if len(parts) >= 2 and parts[0].lower().startswith("0x"):
            try:
                # Extract third byte of IV
                x = int(parts[0][-2:], 16)
                # Extract first encrypted byte
                c0 = int(parts[1][2:], 16)
                data.append((x, c0))
            except Exception:
                pass
    return data

def guess_m0(data):
    # Guesses m[0] using XOR statistics with the x+2 trend
    ctr = Counter(c0 ^ ((x + 2) & 0xFF) for x, c0 in data)
    val, cnt = ctr.most_common(1)[0] if ctr else (None, 0)
    return val, cnt

def guess_k_byte(data, m0, d, known_sum):
    # Guesses a key byte using FMS statistical method
    ctr = Counter(((c0 ^ m0) - x - d - known_sum) & 0xFF for x, c0 in data)
    val, cnt = ctr.most_common(1)[0] if ctr else (None, 0)
    return val, cnt, ctr

def hexb(b): return f"{b:02X}"

def main():
    ap = argparse.ArgumentParser(description="Simplified RC4 attack from .dat files")
    ap.add_argument("--dir", default="collections")
    args = ap.parse_args()
    base = Path(args.dir)

    # Estimate the message
    f_m0 = base / "bytes_01FFxx.dat"
    data01 = parse_file(f_m0)
    print(f"Gathering keystream first bytes for IV=01FFxx ...", "done" if data01 else "no data")

    m0, freq_m0 = guess_m0(data01)
    print(f"Guessed m[0]={hexb(m0)} (with freq {freq_m0})")
    
    # Estimate the key
    guessed_key, known_sum = [], 0
    for i in range(KEY_LEN):
        iv0 = 3 + i
        f_i = base / f"bytes_{iv0:02X}FFxx.dat"
        data_i = parse_file(f_i)
        print(f"Gathering keystream for IV={iv0:02X}FFxx ...", "done" if data_i else "no data")
        val, cnt, ctr = guess_k_byte(data_i, m0, D_VALUES[i], known_sum)
        if ctr:
            most_val, most_cnt = ctr.most_common(1)[0]
            print(f"most repeated value: {hexb(most_val)} ({most_cnt} times)")
        print(f"Guessed k[{i}]={hexb(val)} (with freq {cnt})")
        guessed_key.append(val)
        known_sum = (known_sum + val) & 0xFF

    recovered = "".join(hexb(b) for b in guessed_key).upper()
    print("\nRecovered key prefix:", recovered)
    print(f"Recovered m[0]: 0x{hexb(m0)}")

if __name__ == "__main__":
    main()
