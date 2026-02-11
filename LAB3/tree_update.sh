#!/bin/bash
# ======================================================================================================================
# MERKLE TREE UPDATE & DESCRIPTION
# This script adds a new document, updates only the affected nodes in the Merkle tree and 
# updates the file merkle_tree.txt.
# ======================================================================================================================

# Exit if failure
set -e

ALG="sha256"
DOCS_DIR="docs"
NODES_DIR="nodes"
NODES_BIN_DIR="nodes_bin"
DOC_PREFIX_FILE="doc.pre"
NODE_PREFIX_FILE="node.pre"
OUT_FILE="merkle_tree.txt"

# Check directories
if [ ! -d "$NODES_DIR" ] || [ ! -d "$DOCS_DIR" ] || [ ! -d "$NODES_BIN_DIR" ]; then
    echo "Missing directories"
    exit 1
fi

# 1. Get current number of documents and create new one
n=$(ls -1 ${DOCS_DIR}/doc*.dat 2>/dev/null | wc -l)
NEW_DOC="${DOCS_DIR}/doc${n}.dat"
echo "Document ${n}" > "$NEW_DOC"

new_index=$n
n=$((n + 1))  # Total documents now

echo "============= Updating Merkle Tree: Adding document ============="
echo "Created empty document: $(basename "$NEW_DOC")"

# 2. Compute hash of new leaf (node0_j)
sha256sum "$NEW_DOC" | awk '{print $1}' > "${NODES_DIR}/node0_${new_index}"
echo "Leaf node0_${new_index} created for ${NEW_DOC}"

# Initialize variables for tree construction
level=0
index=$new_index

echo
echo "---------------- Updating affected parent nodes -----------------"

# 3. Update affected nodes up the tree
while true; do
    parent_index=$((index / 2))
    left_index=$((parent_index * 2))
    right_index=$((parent_index * 2 + 1))
    
    left="${NODES_DIR}/node${level}_${left_index}"
    right="${NODES_DIR}/node${level}_${right_index}"
    parent="${NODES_DIR}/node$((level + 1))_${parent_index}"
    
    # Check if left node exists
    if [[ ! -f "$left" ]]; then
        break
    fi
    
    # If there is an odd number of nodes, the last one is duplicated
    if [[ ! -f "$right" ]]; then
        cp "$left" "$right"
        echo "Right node was missing, duplicated node${level}_${left_index}"
        # Convert the new node from hex text to binary
        cleanhex=$(tr -d ' \n\r' < "$right")
        echo -n "$cleanhex" | xxd -r -p > "${NODES_BIN_DIR}/node${level}_${right_index}"
    fi
    
    # Read hashes as hex strings and concatenate
    left_hash=$(cat "$left")
    right_hash=$(cat "$right")
    
    # Convert concatenated hex to binary and hash
    echo -n "${left_hash}${right_hash}" | xxd -r -p | sha256sum | awk '{print $1}' > "$parent"
    echo "Updated node$((level + 1))_${parent_index} from (node${level}_${left_index}, node${level}_${right_index})"
    
    # Convert parent node to binary
    cleanhex=$(tr -d ' \n\r' < "$parent")
    echo -n "$cleanhex" | xxd -r -p > "${NODES_BIN_DIR}/node$((level + 1))_${parent_index}"

    # Move to the next level
    level=$((level + 1))
    index=$parent_index
    
    # Check if we need to create a new root level, when n is a power of 2
    if [[ $index -eq 0 ]]; then
        # Check if there's a sibling at this level that would require a new root
        sibling="${NODES_DIR}/node${level}_1"
        if [[ ! -f "$sibling" ]]; then
            break  
        fi
    fi
done

# 4. Convert new leaf to binary
cleanhex=$(tr -d ' \n\r' < "${NODES_DIR}/node0_${new_index}")
echo -n "$cleanhex" | xxd -r -p > "${NODES_BIN_DIR}/node0_${new_index}"

# 5. Find the root 
max_level=0
for nodefile in ${NODES_DIR}/node*_0; do
    if [[ -f "$nodefile" ]]; then
        lvl=$(basename "$nodefile" | sed -E 's/node([0-9]+)_0/\1/')
        if (( lvl > max_level )); then
            max_level=$lvl
        fi
    fi
done

# 6. Determine tree depth and root hash 
depth=$((max_level + 1))
ROOT_FILE="${NODES_DIR}/node${max_level}_0"
ROOT=$(cat "$ROOT_FILE")
roothex=$(xxd -p -c 256 "${NODES_BIN_DIR}/node${max_level}_0" | tr -d '\n')

# 7. Extract prefixes
docpref=$(xxd -p -c 256 "$DOC_PREFIX_FILE" | tr -d '\n' | tr '[:lower:]' '[:upper:]')
nodepref=$(xxd -p -c 256 "$NODE_PREFIX_FILE" | tr -d '\n' | tr '[:lower:]' '[:upper:]')

# 8. Write header line to output file
echo "MerkleTree:${ALG}:${docpref}:${nodepref}:${n}:${depth}:${roothex}" > "$OUT_FILE"

# 9. Write all node hashes
for nodefile in $(ls ${NODES_BIN_DIR}/node*_* | sort -V); do
    name=$(basename "$nodefile")
    i=$(echo "$name" | sed -E 's/node([0-9]+)_.*/\1/')
    j=$(echo "$name" | sed -E 's/.*_([0-9]+)/\1/')
    hashhex=$(xxd -p -c 256 "$nodefile" | tr -d '\n')
    echo "${i}:${j}:${hashhex}" >> "$OUT_FILE"
done

echo
echo "====================== Merkle Tree updated ======================"
echo "New document added: $(basename "$NEW_DOC")"
echo "Total documents: $n"
echo "Tree depth: $depth"
echo "Root hash: $ROOT"
echo "Stored in: $ROOT_FILE"
echo "Tree description saved in: $OUT_FILE"
echo "================================================================="