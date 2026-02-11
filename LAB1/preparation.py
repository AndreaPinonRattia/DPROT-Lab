import secrets
import subprocess
import os
from pathlib import Path

# Output folder for generated files
OUTDIR = "collections"

# List of first IV byte values
IV0_LIST = [0x01, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
            0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F]

def encrypt_first_byte(rc4key_hex: str, m0: int) -> str:
    # Generation of the first encrypted byte with RC4 via Openssl
    cmd = f"openssl enc -rc4 -nosalt -K {rc4key_hex} -provider legacy -provider default"

    # Command execution
    proc = subprocess.run(cmd, shell=True, input=bytes([m0]),
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    # Error check
    if proc.returncode != 0:
        raise RuntimeError(proc.stderr.decode(errors="replace").strip())
    # Empty check
    if not proc.stdout:
        raise RuntimeError("OpenSSL returned empty output")

    # Return first encrypted byte as hex
    return f"{proc.stdout[0]:02X}"

def generate_file(iv0: int, key13: bytes, m0: int):
    # Generation of a file with first encrypted byte for IVs
    Path(OUTDIR).mkdir(parents=True, exist_ok=True)
    filename = os.path.join(OUTDIR, f"bytes_{iv0:02X}FFxx.dat")

    with open(filename, "w", encoding="utf-8") as f:
        for x in range(256):
            # Generation of IV
            iv = bytes([iv0, 0xFF, x])
            rc4key = iv + key13
            try:
                # Generation of first RC4 byte
                c0_hex = encrypt_first_byte(rc4key.hex(), m0)
                f.write(f"0X{iv.hex().upper()} 0X{c0_hex}\n")
            except RuntimeError as e:
                # Error check
                f.write(f"0X{iv.hex().upper()} ERROR: {e}\n")
    print("Generado:", filename)

def main():
    Path(OUTDIR).mkdir(parents=True, exist_ok=True)
    # Generation of random 13 byte key
    key13 = secrets.token_bytes(13)
    # Generation of random 1 byte message
    m0 = secrets.randbelow(256)

    print("Clave 13 bytes (hex):", key13.hex())
    print("m[0] usado (hex):", f"0x{m0:02X}")

    # Generation of files for IVs
    for iv0 in IV0_LIST:
        generate_file(iv0, key13, m0)

if __name__ == "__main__":
    main()
