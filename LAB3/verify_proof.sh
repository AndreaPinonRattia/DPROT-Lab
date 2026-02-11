#!/bin/bash
# ======================================================================================================================
# MERKLE TREE PROOF VERIFICATION
# This script verifies that a given document belongs to a Merkle tree.
# ======================================================================================================================

# Exit if failure
set -e

TREE_FILE="merkle_tree.txt"

# Check arguments
if [[ $# -ne 2 ]]; then
    echo "Error no document or proof specified (docN.dat, proof_docN.txt)"
    exit 1
fi

DOC_FILE="$1"
PROOF_FILE="$2"

# Check if files exist
if [[ ! -f "$DOC_FILE" ]]; then
    echo "Error document not found"
    exit 1
fi

if [[ ! -f "$PROOF_FILE" ]]; then
    echo "Error proof not found"
    exit 1
fi

if [[ ! -f "$TREE_FILE" ]]; then
    echo "Error Merkle tree not found"
    exit 1
fi

# Extract document position from filename
DOC_NAME=$(basename "$DOC_FILE")
if [[ ! "$DOC_NAME" =~ ^doc([0-9]+)\.dat$ ]]; then
    echo "Error document name (docN.dat)"
    exit 1
fi
POSITION="${BASH_REMATCH[1]}"

# Extract public info from Merkle tree header
HEADER=$(head -n 1 "$TREE_FILE")
IFS=':' read -ra HEADER_PARTS <<< "$HEADER"
ALG="${HEADER_PARTS[1]}"
ROOT_HASH="${HEADER_PARTS[6]}"

echo "=========================== Verifying Proof ==========================="
echo "Algorithm: $ALG"
echo "Document:  $DOC_FILE (position $POSITION)"
echo "Proof:     $PROOF_FILE"
echo "Expected Root Hash: $ROOT_HASH"
echo

# Compute the hash of the document
DOC_HASH=$(sha256sum "$DOC_FILE" | awk '{print $1}')
echo "Document hash: $DOC_HASH"
echo

# Initialize current hash and position
CURRENT_HASH="$DOC_HASH"
current_index=$POSITION

# Iterate over sibling nodes in the proof file
while IFS=: read -r level index sibling_hash; do
    [[ -z "$sibling_hash" ]] && continue     # Skip empty lines

    # Determine if current node is left or right child
    if (( current_index % 2 == 0 )); then
        # Even index = left child, sibling goes right
        left="$CURRENT_HASH"
        right="$sibling_hash"
        echo "Level $level: Hash(node${level}_${current_index} || node${level}_${index})"
    else
        # Odd index = right child, sibling goes left
        left="$sibling_hash"
        right="$CURRENT_HASH"
        echo "Level $level: Hash(node${level}_${index} || node${level}_${current_index})"
    fi

    # Hash the concatenated pair
    CURRENT_HASH=$(printf "%s%s" "$left" "$right" | xxd -r -p | sha256sum | awk '{print $1}')
    echo "  → $CURRENT_HASH"
    
    # Move to parent node
    current_index=$((current_index / 2))

done < "$PROOF_FILE"

echo
echo "Computed Root Hash: $CURRENT_HASH"
echo

# Compare computed root with public root
if [[ "$CURRENT_HASH" == "$ROOT_HASH" ]]; then
    echo "Valid proof of membership: document $DOC_FILE belongs to the Merkle tree!"
else
    echo "Invalid proof of membership: document $DOC_FILE DOES NOT belong to the Merkle tree :("
fi
echo "======================================================================="