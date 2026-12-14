#!/usr/bin/env bash
set -euo pipefail

BUILD_DIR="${1:-build}"
TOOL="${BUILD_DIR}/lr_offline_tool"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

export ASAN_OPTIONS="detect_leaks=1:halt_on_error=1"
export UBSAN_OPTIONS="print_stacktrace=1:halt_on_error=1"

PASS=0
FAIL=0

run_case() {
    local name="$1"
    shift
    if "$@"; then
        echo "[PASS] ${name}"
        PASS=$((PASS + 1))
    else
        echo "[FAIL] ${name}"
        FAIL=$((FAIL + 1))
    fi
}

python3 tests/gen_test_pcap.py --out "${TMP_DIR}/demo.pcap"

# 1. --analyze normal full PCAP -> full topo_export JSON
run_case "analyze_normal_pcap" bash -c "
    set -euo pipefail
    '${TOOL}' --analyze '${TMP_DIR}/demo.pcap' --out '${TMP_DIR}/topo.json' > '${TMP_DIR}/analyze.log'
    grep -q '\"sctp_associations\"' '${TMP_DIR}/topo.json'
    grep -q '\"ran_nodes\"' '${TMP_DIR}/topo.json'
    grep -q '\"core_nodes\"' '${TMP_DIR}/topo.json'
    grep -q '\"cells\"' '${TMP_DIR}/topo.json'
    grep -q '\"ues\"' '${TMP_DIR}/topo.json'
    grep -q '\"proc_stats\"' '${TMP_DIR}/topo.json'
    grep -q '\"fault_summary\"' '${TMP_DIR}/topo.json'
    grep -q '\"460-11\"' '${TMP_DIR}/topo.json'
    grep -q '\"460-00\"' '${TMP_DIR}/topo.json'
    grep -q 'radio-connection-with-ue-lost' '${TMP_DIR}/topo.json'
"

# 2. --replay-frame single normal frame (Frame 3 = NGSetup)
run_case "replay_frame_3_ngsetup" bash -c "
    set -euo pipefail
    '${TOOL}' --replay-frame 3 '${TMP_DIR}/demo.pcap' | grep -q 'NGAP NGSetup'
"

# 3. --proto s1ap slice filter (decoded signaling must contain S1AP and exclude NGAP)
run_case "proto_filter_s1ap" bash -c "
    set -euo pipefail
    '${TOOL}' --analyze '${TMP_DIR}/demo.pcap' --proto s1ap --out '${TMP_DIR}/s1ap.json' > /dev/null
    python3 -c '
import json, sys
d = json.load(open(sys.argv[1]))
protos = [x[\"proto\"] for k in (\"ran_nodes\", \"core_nodes\", \"cells\", \"ues\", \"proc_stats\") for x in d[k]]
assert \"S1AP\" in protos and \"NGAP\" not in protos, protos
' '${TMP_DIR}/s1ap.json'
"

# 4. --errors-only mode (must report malformed Optional IE, IPv4 frags, 0-len SCTP chunk)
run_case "errors_only_mode" bash -c "
    set -euo pipefail
    '${TOOL}' --analyze '${TMP_DIR}/demo.pcap' --errors-only --out '${TMP_DIR}/err.json' > '${TMP_DIR}/err.log'
    grep -q '\[ERROR\]\[Frame 8\]' '${TMP_DIR}/err.log'
    grep -q '\[ERROR\]\[Frame 9\]' '${TMP_DIR}/err.log'
    grep -q '\[ERROR\]\[Frame 11\]' '${TMP_DIR}/err.log'
"

# 5. --replay-frame malformed Optional IE (Frame 8 must return exit code 3, 0 ASan error)
run_case "replay_malformed_frame_8" bash -c "
    set -euo pipefail
    set +e
    '${TOOL}' --replay-frame 8 '${TMP_DIR}/demo.pcap' 2> '${TMP_DIR}/f8.err'
    rc=\$?
    set -e
    test \"\$rc\" -eq 3
"

# 6. Invalid frame numbers 0 / -1 must return usage exit code 1
run_case "replay_invalid_frame_0_and_neg1" bash -c "
    set -euo pipefail
    set +e
    '${TOOL}' --replay-frame 0 '${TMP_DIR}/demo.pcap' 2>/dev/null
    rc0=\$?
    '${TOOL}' --replay-frame -1 '${TMP_DIR}/demo.pcap' 2>/dev/null
    rc1=\$?
    set -e
    test \"\$rc0\" -eq 1
    test \"\$rc1\" -eq 1
"

# 7. Out-of-range frame number 9999 must return decode/not-found exit code 3
run_case "replay_out_of_range_frame_9999" bash -c "
    set -euo pipefail
    set +e
    '${TOOL}' --replay-frame 9999 '${TMP_DIR}/demo.pcap' 2>/dev/null
    rc=\$?
    set -e
    test \"\$rc\" -eq 3
"

# 8. --help prints usage and exits 0
run_case "cli_help_flag" bash -c "
    set -euo pipefail
    '${TOOL}' --help | grep -q -- '--replay-frame'
    '${TOOL}' --help | grep -q -- '--serve'
"

# 9. Bare positional file & dir auto-detect (default ./topo.json + ./topo.html)
ABS_TOOL="$(cd "$(dirname "${TOOL}")" && pwd)/$(basename "${TOOL}")"
run_case "cli_positional_file_and_dir" bash -c "
    set -euo pipefail
    mkdir -p '${TMP_DIR}/pos_run' '${TMP_DIR}/pos_dir'
    cp '${TMP_DIR}/demo.pcap' '${TMP_DIR}/pos_dir/01.pcap'
    (cd '${TMP_DIR}/pos_run' && '${ABS_TOOL}' '${TMP_DIR}/demo.pcap' > /dev/null)
    test -f '${TMP_DIR}/pos_run/topo.json' && test -f '${TMP_DIR}/pos_run/topo.html'
    rm -f '${TMP_DIR}/pos_run/topo.json' '${TMP_DIR}/pos_run/topo.html'
    (cd '${TMP_DIR}/pos_run' && '${ABS_TOOL}' '${TMP_DIR}/pos_dir' > /dev/null)
    test -f '${TMP_DIR}/pos_run/topo.json' && test -f '${TMP_DIR}/pos_run/topo.html'
"

echo "========================================"
echo "Regression Summary: PASS=${PASS}, FAIL=${FAIL}"
echo "========================================"
test "${FAIL}" -eq 0
