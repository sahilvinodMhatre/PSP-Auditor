#!/bin/bash
echo "============================================"
echo "  Building PSP-Auditor..."
echo "============================================"
mkdir -p bin
javac -d bin src/pspauditor/*.java
if [ $? -ne 0 ]; then
    echo ""
    echo "[ERROR] Build FAILED."
    exit 1
fi
echo ""
echo "[OK] Build successful!"
echo "Run: java -cp bin pspauditor.PSPAuditor --help"
