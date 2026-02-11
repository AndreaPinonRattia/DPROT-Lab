# DPROT-Lab

Laboratory reports for the **Data Protection (DPROT)** course of the Master in Cybersecurity (UPC). This repository details the practical implementation and analysis of cryptographic primitives, data integrity structures, and public-key encryption schemes.


---

### Lab 1: Practical Stream Ciphers
The objective of this laboratory is to analyze the security of stream ciphers by focusing on the RC4 algorithm. The work involves a theoretical analysis of the Key Scheduling Algorithm (KSA) and the Pseudo-Random Generation Algorithm (PRGA), followed by the implementation of a practical key-recovery attack. By exploiting statistical biases found in the initial bytes of the RC4 keystream, the project demonstrates how an attacker can reconstruct a secret key through a large-scale simulation of encrypted samples.


### Lab 2: Recreation of known MAC forgery attacks
This assignment explores critical vulnerabilities in Message Authentication Codes (MACs) through the recreation of two classic forgery attacks. It involves the implementation of a CBC-MAC concatenation attack to illustrate the insecurity of this construction when applied to variable-length messages without proper security measures. Additionally, the lab demonstrates a one-pass HMAC length extension attack, exploiting the iterative nature of underlying hash functions to forge valid authentication tags without knowledge of the secret key.


### Lab 3: Building Merkle hash trees
This project focuses on the implementation of a Merkle hash tree as a robust data integrity structure. The work covers the hierarchical construction of the tree using SHA-1 with specific fixed prefixes (0x35 for documents and 0xE8 for internal nodes) to prevent second-preimage attacks, the implementation of dynamic tree updates, and the generation of membership proofs. The final phase involves building a verifier capable of confirming a document's presence in the tree using only the sibling hashes and the public root hash.


### Lab 4: Public Key Encryption
The goal of this lab is to design and implement a secure hybrid encryption protocol based on the Hashed ElGamal scheme. The protocol utilizes Diffie-Hellman key agreement to establish a shared secret, which is then processed through SHA-256 to derive independent keys: one for AES-128-CBC confidentiality and another for HMAC-SHA256 authenticity. The resulting implementation follows a secure Encrypt-then-MAC architecture, encapsulating the public parameters and protected data into a structured PEM-like format.


### Lab 5: Signatures and certificates
This laboratory focuses on the management of digital identities and signatures using Elliptic Curve Cryptography (ECDSA) on the NIST P-256 curve. The project involves creating Certificate Signing Requests (CSR) for a Certification Authority, validating certificate chains, and detecting corruption in Certificate Revocation Lists (CRLs). The assignment concludes with the digital signing of the lab report itself to ensure authenticity and non-repudiation, simulating a real-world Public Key Infrastructure (PKI) workflow.


---

## Authors
Oriol Ramos Puig and Andrea Piñón Rattia 