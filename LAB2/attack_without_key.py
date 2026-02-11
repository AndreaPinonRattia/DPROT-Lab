#!/usr/bin/env python3
"""
CBC-MAC Concatenation Attack
Demonstration of why CBC-MAC is insecure with variable-length messages
"""

import os
import subprocess
from pathlib import Path

def run_openssl(args):
    """Execute an OpenSSL command and return the result"""
    result = subprocess.run(args, capture_output=True, shell=False)
    if result.returncode != 0:
        print(f"OpenSSL Error: {result.stderr.decode()}")
    return result

def cleanup_files():
    """Clean up temporary files from previous executions"""
    temp_files = ['key.txt', 'head.dat', 'mess1.dat', 'mess2.dat', 
                  'head_m1.dat', 'head_m2.dat', 'head_m1.enc', 'head_m2.enc',
                  'tag1.dat', 'tag2.dat', 'padded_head_m1.dat', 'pad1.bin',
                  'forgery.dat', 'forgery.enc', 'forgery_tag.dat']
    for f in temp_files:
        if Path(f).exists():
            os.remove(f)

print("="*70)
print("CBC-MAC CONCATENATION ATTACK")
print("="*70)

# Limpiar archivos anteriores
cleanup_files()

# ============================================================================
# PHASE 1: PREPARATION (Legitimate system - we know the key)
# ============================================================================
print("\n[PHASE 1] PREPARATION - Generating messages and legitimate tags")
print("-"*70)

# Generate random key with AES-128 (16 bytes = 128 bits)
print("1. Generating AES-128 random key...")
key_bytes = os.urandom(16)
key_hex = key_bytes.hex()
with open('key.txt', 'w') as f:
    f.write(key_hex)
print(f"   Generated key: {key_hex}")

# Create 16-byte zero header
print("\n2. Creating 16-byte zero header...")
header = b'\x00' * 16
with open('head.dat', 'wb') as f:
    f.write(header)
print("   Header created (16 bytes of zeros)")

# Create messages
print("\n3. Creating text messages...")
mess1 = b"What about joining me tomorrow for dinner?"
mess2 = b"Oops, Sorry, I just remember that I have a meeting very soon in the morning."
with open('mess1.dat', 'wb') as f:
    f.write(mess1)
with open('mess2.dat', 'wb') as f:
    f.write(mess2)
print(f"   Message 1 ({len(mess1)} bytes): {mess1.decode()}")
print(f"   Message 2 ({len(mess2)} bytes): {mess2.decode()}")

# Concatenate header + message
print("\n4. Concatenating header + messages...")
with open('head_m1.dat', 'wb') as f:
    f.write(header + mess1)
with open('head_m2.dat', 'wb') as f:
    f.write(header + mess2)
print("   Files head_m1.dat and head_m2.dat created")

# Generate CBC-MAC (tags) for both messages
print("\n5. Generating CBC-MAC tags...")
run_openssl(['openssl', 'enc', '-aes-128-cbc', '-K', key_hex, '-iv', '0', 
             '-in', 'head_m1.dat', '-out', 'head_m1.enc'])
run_openssl(['openssl', 'enc', '-aes-128-cbc', '-K', key_hex, '-iv', '0', 
             '-in', 'head_m2.dat', '-out', 'head_m2.enc'])

# Extract the last 16 bytes (the tag)
with open('head_m1.enc', 'rb') as f:
    f.seek(-16, 2)  # 16 bytes from the end
    tag1 = f.read()
with open('head_m2.enc', 'rb') as f:
    f.seek(-16, 2)
    tag2 = f.read()

with open('tag1.dat', 'wb') as f:
    f.write(tag1)
with open('tag2.dat', 'wb') as f:
    f.write(tag2)

print(f"   Tag1: {tag1.hex()}")
print(f"   Tag2: {tag2.hex()}")

# Investigating the padding of the first message
print("\n6. Investigating the padding of the first message...")
run_openssl(['openssl', 'enc', '-d', '-aes-128-cbc', '-K', key_hex, '-iv', '0', 
             '-nopad', '-in', 'head_m1.enc', '-out', 'padded_head_m1.dat'])

with open('padded_head_m1.dat', 'rb') as f:
    padded_m1 = f.read()

# The padding is at the end
original_len = len(header) + len(mess1)
padding = padded_m1[original_len:]
with open('pad1.bin', 'wb') as f:
    f.write(padding)

print(f"   Original length: {original_len} bytes")
print(f"   Length with padding: {len(padded_m1)} bytes")
print(f"   Padding ({len(padding)} bytes): {padding.hex()}")

# ============================================================================
# PHASE 2: ATTACK (Adversary - UNKNOWN key)
# ============================================================================
print("\n" + "="*70)
print("[PHASE 2] ATTACK - Forging message without knowing the key")
print("-"*70)

print("\nInformation available to the adversary:")
print(f"  - Message 1 with header: {len(header + mess1)} bytes")
print(f"  - Message 2 with header: {len(header + mess2)} bytes")
print(f"  - Tag 1: {tag1.hex()}")
print(f"  - Tag 2: {tag2.hex()}")
print(f"  - We do NOT have the secret key")

# Calculate necessary padding
print("\n1. Calculating necessary padding for message 1...")
total_len = len(header) + len(mess1)
blocks_needed = (total_len + 15) // 16  # Round up
next_block_boundary = blocks_needed * 16
padding_needed = next_block_boundary - total_len
print(f"   Total length: {total_len} bytes")
print(f"   Next block boundary: {next_block_boundary} bytes")
print(f"   Padding needed: {padding_needed} bytes")

# Infer padding (n bytes with value n)
inferred_padding = bytes([padding_needed] * padding_needed)
print(f"   Inferred padding: {inferred_padding.hex()}")

# Prepare the second message with XOR
print("\n2. Preparing second message...")
print("   As the header is all zeros, XOR with tag1 is equivalent to replacing the header with tag1")

# Instead of XOR, we simply use tag1 as the "header" of the second message
# because XOR with zeros gives the same value
xored_header = tag1  # Actually: tag1 XOR header, but header = 0x00...

print(f"   'Header' modified for mess2: {xored_header.hex()}")

# Build the forged message
print("\n3. Building forged message...")
print("   Structure: header + mess1 + padding + tag1 + mess2")

forgery = header + mess1 + inferred_padding + tag1 + mess2
with open('forgery.dat', 'wb') as f:
    f.write(forgery)

print(f"   Length of forged message: {len(forgery)} bytes")
print(f"   Components:")
print(f"     - Header: 16 bytes")
print(f"     - Message 1: {len(mess1)} bytes")
print(f"     - Padding: {len(inferred_padding)} bytes")
print(f"     - Tag1: 16 bytes")
print(f"     - Message 2: {len(mess2)} bytes")

# ============================================================================
# PHASE 3: VERIFICATION
# ============================================================================
print("\n" + "="*70)
print("[PHASE 3] VERIFICATION - Checking the attack")
print("-"*70)

# Calculate CBC-MAC of the forged message (we need the key to verify)
print("\n1. Calculating CBC-MAC of the forged message...")
run_openssl(['openssl', 'enc', '-aes-128-cbc', '-K', key_hex, '-iv', '0',
             '-in', 'forgery.dat', '-out', 'forgery.enc'])

with open('forgery.enc', 'rb') as f:
    f.seek(-16, 2)
    forgery_tag = f.read()

with open('forgery_tag.dat', 'wb') as f:
    f.write(forgery_tag)

print(f"   Tag of forged message: {forgery_tag.hex()}")
print(f"   Tag of message 2:      {tag2.hex()}")

# Compare
print("\n2. Comparing tags...")
if forgery_tag == tag2:
    print("   ¡SUCCESS! The tags match.")
    print("   The forged message is valid without knowing the key.")
else:
    print("   The tags do NOT match. The attack failed.")

# Show the content of the forged message
print("\n3. Content of forged message:")
try:
    forgery_text = forgery.decode('utf-8', errors='replace')
    print(f"   {repr(forgery_text)}")
except:
    print("   (contains non-printable bytes)")

print("\n" + "="*70)
print("CONCLUSION:")
print("-"*70)
print("This attack demonstrates why CBC-MAC is insecure with variable-length messages.")
print("An adversary can concatenate two legitimate messages and create a valid forged message without knowing the key.")
print("="*70)