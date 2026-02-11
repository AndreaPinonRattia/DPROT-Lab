#!/bin/bash
# ======================================================================================================================
# MERKLE TREE BUILDER USING SHA-256
# This script takes all .dat files from the "docs" folder, computes their hashes, and constructs a Merkle tree until
# only one root hash remains.
# ======================================================================================================================

# Exit if failure
set -e

# Get all document files (leaves)
DOCS=( docs/*.dat )
n=${#DOCS[@]}  # Number of documents

echo "============= Building Merkle Tree for $n documents ============="

# 1. Compute leaf hashes (Level 0)
for ((i=0; i<n; i++)); do
    sha256sum "${DOCS[$i]}" | awk '{print $1}' > "nodes/node0_$i" # Hash documents using SHA-256 and save as node0_i
    echo "Leaf node0_$i created for ${DOCS[$i]}"
done

# Initialize variables for tree construction
level=0
count=$n

# 2. Build upper levels until only one root node remains
while ((count > 1)); do
    next=$(( (count + 1) / 2 ))      # Number of nodes in next level
    level_next=$((level + 1))        # Next level index

    echo
    echo "------------------ Building level $level_next ------------------"

    for ((i=0; i<next; i++)); do
        left="nodes/node${level}_$((2*i))"
        right="nodes/node${level}_$((2*i+1))"

        # If there is an odd number of nodes, the last one is duplicated
        if [[ ! -f "$right" ]]; then
            cp "$left" "$right"
        fi

        # Read hashes as hex strings
        left_hash=$(cat "$left")
        right_hash=$(cat "$right")
        
        # Concatenate hex strings, convert to binary, then hash
        echo -n "${left_hash}${right_hash}" | xxd -r -p | sha256sum | awk '{print $1}' > "nodes/node${level_next}_$i"
        echo "Created node${level_next}_$i from ($left , $right)"
    done

    # Move to the next level
    level=$level_next
    count=$next
done

ROOT_FILE="nodes/node${level}_0"
ROOT=$(cat "$ROOT_FILE")

echo
echo "===================== Merkle Tree completed ====================="
echo "Root hash: $ROOT"
echo "Stored in: $ROOT_FILE"
echo "================================================================="
