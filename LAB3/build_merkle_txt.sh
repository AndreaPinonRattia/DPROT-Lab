#!/bin/bash
# ======================================================================================================================
# MERKLE TREE DESCRIPTOR USING SHA-256
# This script reads all node files from the "nodes" folder, converts them to binary,
# extracts their hashes, and generates the file merkle_tree.txt.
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
if [ ! -d "$NODES_DIR" ] || [ ! -d "$DOCS_DIR" ]; then
    echo "Missing directories"
    exit 1
fi

mkdir -p "$NODES_BIN_DIR"

# 1. Count documents and determine tree depth
n=$(ls -1 ${DOCS_DIR}/doc*.dat 2>/dev/null | wc -l)
max_level=$(ls ${NODES_DIR}/node*_* 2>/dev/null | sed -E 's/.*node([0-9]+)_.*/\1/' | sort -n | tail -n1)
depth=$((max_level + 1))
ROOT_FILE="${NODES_BIN_DIR}/node${max_level}_0"

if [ ! -f "${NODES_DIR}/node${max_level}_0" ]; then
    echo "Root node not found (${NODES_DIR}/node${max_level}_0)"
    exit 1
fi

# 2. Convert nodes from hex text to binary
for f in ${NODES_DIR}/node*_*; do
  cleanhex=$(tr -d ' \n\r' < "$f")
  out="${NODES_BIN_DIR}/$(basename "$f")"
  echo -n "$cleanhex" | xxd -r -p > "$out"
done

# 3. Extract prefixes and root hash
docpref=$(xxd -p -c 256 "$DOC_PREFIX_FILE" | tr -d '\n' | tr '[:lower:]' '[:upper:]')
nodepref=$(xxd -p -c 256 "$NODE_PREFIX_FILE" | tr -d '\n' | tr '[:lower:]' '[:upper:]')
roothex=$(xxd -p -c 256 "$ROOT_FILE" | tr -d '\n')

# 4. Write header line to output file
echo "MerkleTree:${ALG}:${docpref}:${nodepref}:${n}:${depth}:${roothex}" > "$OUT_FILE"

# 5. Write all node hashes
for nodefile in $(ls ${NODES_BIN_DIR}/node*_* | sort -V); do
    name=$(basename "$nodefile")
    i=$(echo "$name" | sed -E 's/node([0-9]+)_.*/\1/')
    j=$(echo "$name" | sed -E 's/.*_([0-9]+)/\1/')
    hashhex=$(xxd -p -c 256 "$nodefile" | tr -d '\n')
    echo "${i}:${j}:${hashhex}" >> "$OUT_FILE"
done

echo "Merkle Tree description generated in merkle_tree.txt"
