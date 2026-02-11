#!/bin/bash
# ======================================================================================================================
# MERKLE TREE PROOF OF MEMBERSHIP
# This script generates proof of membership for a given document docN.dat at position k.
# ======================================================================================================================

# Exit if failure
set -e

DOCS_DIR="docs"
PROOF_DIR="proofs"
TREE_FILE="merkle_tree.txt"

# Check arguments
if [[ $# -ne 1 ]]; then
    echo "Error no document specified (docN.dat)"
    exit 1
fi

DOC_FILE="$1"

# Validate document name format
DOC_NAME=$(basename "$DOC_FILE")
if [[ ! "$DOC_NAME" =~ ^doc([0-9]+)\.dat$ ]]; then
    echo "Error wrong document name"
    exit 1
fi

POSITION="${BASH_REMATCH[1]}"

# Check if Merkle tree file exists
if [[ ! -f "$TREE_FILE" ]]; then
    echo "Error Merkle tree not found"
    exit 1
fi

# Create proofs directory
mkdir -p "$PROOF_DIR"
PROOF_FILE="${PROOF_DIR}/proof_doc${POSITION}.txt"

# Extract total documents and depth from header
HEADER=$(head -n 1 "$TREE_FILE")
IFS=':' read -ra HEADER_PARTS <<< "$HEADER"
TOTAL_DOCS="${HEADER_PARTS[4]}"
DEPTH="${HEADER_PARTS[5]}"

# Check valid position
if (( POSITION >= TOTAL_DOCS )); then
    echo "Error invalid position"
    exit 1
fi

# Compute sibling nodes along the path to root
> "$PROOF_FILE"
level=0
index=$POSITION

while (( level < DEPTH - 1 )); do
    if (( index % 2 == 0 )); then
        sibling_index=$((index + 1))
    else
        sibling_index=$((index - 1))
    fi
    grep "^${level}:${sibling_index}:" "$TREE_FILE" >> "$PROOF_FILE" || true
    index=$((index / 2))
    level=$((level + 1))
done