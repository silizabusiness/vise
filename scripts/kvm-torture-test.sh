#!/usr/bin/env bash
# VISE Stage B — Live 2-Node KVM Torture & Security Verification Script
# Target: Two boxd.sh Hackathon KVM Servers (16 vCPU x 32 GiB, Linux >= 6.17, stock Virtax v0.1.25)
# Usage:  sudo ./scripts/kvm-torture-test.sh [--worker2 <ssh-host>]

set -euo pipefail

VISE_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT_DIR="${VISE_ROOT}/benchmarks/kvm-live-$(date +%Y%m%d-%H%M%S)"
mkdir -p "${OUT_DIR}"

echo "================================================================================"
echo "  VISE — Live KVM Security & Torture Suite (Stock Virtax v0.1.25)"
echo "  Host Kernel: $(uname -r) ($(uname -m))"
echo "  Output Dir : ${OUT_DIR}"
echo "================================================================================"

# 1. Verify KVM + Virtax kernel module + Landlock ABI
echo "[1/6] Verifying KVM, /dev/virtax-control, and Landlock LSM..."
test -c /dev/kvm || { echo "ERROR: /dev/kvm missing"; exit 1; }
ls -l /dev/kvm /dev/virtax-control 2>&1 | tee "${OUT_DIR}/01-devices.txt"
cat /sys/kernel/security/lsm | tee "${OUT_DIR}/01-lsm.txt"

# 2. Build & install VISE release binaries
echo "[2/6] Building and installing VISE release binaries to /usr/local/bin..."
cd "${VISE_ROOT}"
cargo build --release
install -m 0755 target/release/vise-jailer /usr/local/bin/vise-jailer
install -m 0755 target/release/vise-escape-suite /usr/local/bin/vise-escape-suite
install -m 0755 target/release/vise-id-bench /usr/local/bin/vise-id-bench
install -m 0755 target/release/vise-rbac /usr/local/bin/vise-rbac

# 3. Execute 8-Vector Adversarial VMM-Escape Suite on Kernel 6.17+
echo "[3/6] Running 8-Vector Adversarial VMM-Escape Suite..."
/usr/local/bin/vise-escape-suite | tee "${OUT_DIR}/03-escape-suite.txt"
/usr/local/bin/vise-escape-suite --json > "${OUT_DIR}/03-escape-suite.json"

# 4. Run full-privilege root vise-jailer probe (verifies cgroupv2 + mount/IPC/UTS ns + UID drop + CapEff=0 + Landlock + seccomp)
echo "[4/6] Running root-privilege vise-jailer --probe (cgroupv2 + namespaces + CapEff=0)..."
/usr/local/bin/vise-jailer \
  --orders /tmp/vise-kvm-orders.sock \
  --storage /tmp/vise-kvm-blocks.sock \
  --probe | tee "${OUT_DIR}/04-jailer-root-probe.json"

# 5. Live Virtax Worker integration check (if virtax-worker + vx are installed)
if command -v virtax-worker >/dev/null 2>&1 && command -v vx >/dev/null 2>&1; then
  echo "[5/6] Stock Virtax detected — verifying live jailed microVMs under --vmm /usr/local/bin/vise-jailer..."
  pgrep -a virtax-vmm | tee "${OUT_DIR}/05-running-vmms.txt" || true
  for pid in $(pgrep virtax-vmm || true); do
    echo "--- /proc/${pid}/status ---" >> "${OUT_DIR}/05-vmm-proc-status.txt"
    grep -E '^(Name|Pid|Uid|Gid|Seccomp|NoNewPrivs|CapEff|CapPrm|CapBnd|CapAmb):' "/proc/${pid}/status" >> "${OUT_DIR}/05-vmm-proc-status.txt" || true
  done
else
  echo "[5/6] Stock virtax-worker/vx not yet installed; run: virtax-worker --vmm /usr/local/bin/vise-jailer ..."
fi

# 6. Fork-safe SPIFFE SVID 1->10 CoW fork + live move() benchmark + RBAC SHA-256 audit verification
echo "[6/6] Running SPIFFE fork-safe identity benchmark & SHA-256 audit chain test..."
/usr/local/bin/vise-id-bench --forks 10 | tee "${OUT_DIR}/06-spiffe-bench.txt"
/usr/local/bin/vise-id-bench --forks 10 --json > "${OUT_DIR}/06-spiffe-bench.json"

echo "================================================================================"
echo "  ALL VISE LIVE KVM CHECKS COMPLETED. Artifacts saved in ${OUT_DIR}"
echo "================================================================================"
