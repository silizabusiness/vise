import React, { useEffect, useRef, useState } from "react";

export interface JailedVmNode {
  id: string;
  worker: "worker-kvm-01" | "worker-kvm-02";
  lineage: string;
  seccompMode: number;
  noNewPrivs: number;
  capEff: string;
  landlockAbi: number;
  jailSetupUs: number;
  vcpu: number;
  ramMib: number;
  spiffeId: string;
  x: number;
  y: number;
  z: number;
}

interface Props {
  vms: JailedVmNode[];
  selectedId: string;
  onSelect: (vm: JailedVmNode) => void;
}

export const ContainmentMatrix3D: React.FC<Props> = ({ vms, selectedId, onSelect }) => {
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const [rotY, setRotY] = useState(0.42);
  const [rotX, setRotX] = useState(0.36);
  const dragging = useRef(false);
  const lastPos = useRef({ x: 0, y: 0 });
  const projectedRef = useRef<{ vm: JailedVmNode; sx: number; sy: number; r: number }[]>([]);

  useEffect(() => {
    let raf = 0;
    let tick = 0;
    const render = () => {
      tick += 0.012;
      const canvas = canvasRef.current;
      if (!canvas) return;
      const dpr = window.devicePixelRatio || 1;
      const rect = canvas.getBoundingClientRect();
      if (canvas.width !== Math.floor(rect.width * dpr) || canvas.height !== Math.floor(rect.height * dpr)) {
        canvas.width = Math.floor(rect.width * dpr);
        canvas.height = Math.floor(rect.height * dpr);
      }
      const ctx = canvas.getContext("2d");
      if (!ctx) return;

      ctx.save();
      ctx.scale(dpr, dpr);
      const W = rect.width;
      const H = rect.height;
      const cx = W / 2;
      const cy = H / 2 + 12;

      // Pure matte obsidian radial backdrop
      const bg = ctx.createRadialGradient(cx, cy, 20, cx, cy, Math.max(W, H) * 0.7);
      bg.addColorStop(0, "#0f141e");
      bg.addColorStop(0.55, "#07090d");
      bg.addColorStop(1, "#050608");
      ctx.fillStyle = bg;
      ctx.fillRect(0, 0, W, H);

      const prefersReduced = window.matchMedia?.("(prefers-reduced-motion: reduce)").matches;
      const curRotY = rotY + (dragging.current || prefersReduced ? 0 : Math.sin(tick * 0.35) * 0.08);
      const cosY = Math.cos(curRotY);
      const sinY = Math.sin(curRotY);
      const cosX = Math.cos(rotX);
      const sinX = Math.sin(rotX);
      const fov = 560;

      const project = (x: number, y: number, z: number) => {
        const x1 = x * cosY - z * sinY;
        const z1 = x * sinY + z * cosY;
        const y2 = y * cosX - z1 * sinX;
        const z2 = y * sinX + z1 * cosX;
        const responsiveZoom = Math.min(1.9, Math.max(0.95, (W / 740) * 1.9));
        const scale = (fov / (fov + z2 + 340)) * responsiveZoom;
        return { sx: cx + x1 * scale, sy: cy + y2 * scale, scale, depth: z2 };
      };

      // Draw machined titanium floor lattice
      ctx.strokeStyle = "rgba(34, 211, 238, 0.08)";
      ctx.lineWidth = 1;
      for (let gx = -220; gx <= 220; gx += 44) {
        const p1 = project(gx, 88, -176);
        const p2 = project(gx, 88, 176);
        ctx.beginPath();
        ctx.moveTo(p1.sx, p1.sy);
        ctx.lineTo(p2.sx, p2.sy);
        ctx.stroke();
      }
      for (let gz = -176; gz <= 176; gz += 44) {
        const p1 = project(-220, 88, gz);
        const p2 = project(220, 88, gz);
        ctx.beginPath();
        ctx.moveTo(p1.sx, p1.sy);
        ctx.lineTo(p2.sx, p2.sy);
        ctx.stroke();
      }

      // Draw worker-kvm-01 and worker-kvm-02 cluster base plates
      const drawWorkerPlate = (wx: number, label: string, accent: string) => {
        const corners = [
          project(wx - 92, 84, -110),
          project(wx + 92, 84, -110),
          project(wx + 92, 84, 110),
          project(wx - 92, 84, 110),
        ];
        ctx.beginPath();
        ctx.moveTo(corners[0].sx, corners[0].sy);
        corners.slice(1).forEach((c) => ctx.lineTo(c.sx, c.sy));
        ctx.closePath();
        ctx.fillStyle = "rgba(17, 19, 24, 0.72)";
        ctx.fill();
        ctx.strokeStyle = accent;
        ctx.lineWidth = 1.2;
        ctx.stroke();

        void label;
      };

      drawWorkerPlate(-115, "WORKER-KVM-01 (16 vCPU · 32 GiB)", "rgba(34, 211, 238, 0.35)");
      drawWorkerPlate(115, "WORKER-KVM-02 (16 vCPU · 32 GiB)", "rgba(16, 185, 129, 0.35)");

      // Draw CoW lineage edges from root vm-golden-01
      const rootVm = vms[0];
      if (rootVm) {
        const rp = project(rootVm.x, rootVm.y, rootVm.z);
        for (let i = 1; i < vms.length; i++) {
          const cp = project(vms[i].x, vms[i].y, vms[i].z);
          ctx.beginPath();
          ctx.moveTo(rp.sx, rp.sy);
          ctx.lineTo(cp.sx, cp.sy);
          ctx.strokeStyle =
            vms[i].worker === "worker-kvm-02"
              ? "rgba(16, 185, 129, 0.35)"
              : "rgba(34, 211, 238, 0.28)";
          ctx.setLineDash([4, 4]);
          ctx.lineWidth = 1.2;
          ctx.stroke();
          ctx.setLineDash([]);
        }
      }

      // Sort VMs back-to-front by 3D depth
      const projected = vms
        .map((vm, idx) => {
          const floatY = vm.y + Math.sin(tick * 1.4 + idx) * 4;
          const p = project(vm.x, floatY, vm.z);
          return { vm, ...p };
        })
        .sort((a, b) => b.depth - a.depth);

      const hitList: { vm: JailedVmNode; sx: number; sy: number; r: number }[] = [];
      const pendingLabels: { id: string; sx: number; sy: number; r: number; isSel: boolean }[] = [];
      const labelRects: { x1: number; x2: number; y1: number; y2: number }[] = [];
      for (const item of projected) {
        const rr = Math.max(16, 24 * item.scale) * 1.45;
        labelRects.push({ x1: item.sx - rr, x2: item.sx + rr, y1: item.sy - rr * 0.85, y2: item.sy + rr * 0.85 });
      }
      ctx.font = "600 11px 'JetBrains Mono', monospace";
      for (const wx of [-115, 115]) {
        const lp = project(wx, 96, -148);
        const txt = wx < 0 ? "WORKER-KVM-01 (16 vCPU · 32 GiB)" : "WORKER-KVM-02 (16 vCPU · 32 GiB)";
        const w2 = ctx.measureText(txt).width;
        labelRects.push({ x1: lp.sx - w2 / 2 - 4, x2: lp.sx + w2 / 2 + 4, y1: lp.sy - 12, y2: lp.sy + 5 });
      }

      for (const item of projected) {
        const { vm, sx, sy, scale } = item;
        const isSel = vm.id === selectedId;
        const r = Math.max(16, 24 * scale);
        hitList.push({ vm, sx, sy, r: r + 8 });

        // Drop pillar to floor
        const floor = project(vm.x, 84, vm.z);
        ctx.beginPath();
        ctx.moveTo(sx, sy + r * 0.7);
        ctx.lineTo(floor.sx, floor.sy);
        ctx.strokeStyle = isSel ? "rgba(34, 211, 238, 0.55)" : "rgba(148, 163, 184, 0.16)";
        ctx.lineWidth = 1;
        ctx.stroke();

        // Outer seccomp-bpf containment ring
        ctx.beginPath();
        ctx.ellipse(sx, sy, r * 1.42, r * 0.62, Math.sin(tick + vm.x) * 0.12, 0, Math.PI * 2);
        ctx.strokeStyle = isSel ? "rgba(34, 211, 238, 0.85)" : "rgba(34, 211, 238, 0.28)";
        ctx.lineWidth = isSel ? 1.8 : 1;
        ctx.stroke();

        // Smoked obsidian hexagonal core
        ctx.beginPath();
        for (let k = 0; k < 6; k++) {
          const ang = (Math.PI / 3) * k - Math.PI / 6;
          const hx = sx + Math.cos(ang) * r;
          const hy = sy + Math.sin(ang) * r * 0.92;
          if (k === 0) ctx.moveTo(hx, hy);
          else ctx.lineTo(hx, hy);
        }
        ctx.closePath();
        const grad = ctx.createLinearGradient(sx - r, sy - r, sx + r, sy + r);
        grad.addColorStop(0, isSel ? "#1f2937" : "#151922");
        grad.addColorStop(1, "#090b0f");
        ctx.fillStyle = grad;
        ctx.fill();
        ctx.strokeStyle = isSel ? "#22D3EE" : "rgba(255,255,255,0.22)";
        ctx.lineWidth = isSel ? 2 : 1.2;
        ctx.stroke();

        // Precision cyan vise jaws left & right
        ctx.strokeStyle = vm.worker === "worker-kvm-02" ? "#10B981" : "#22D3EE";
        ctx.lineWidth = 2.2;
        ctx.beginPath();
        ctx.moveTo(sx - r * 1.2, sy - r * 0.55);
        ctx.lineTo(sx - r * 1.32, sy);
        ctx.lineTo(sx - r * 1.2, sy + r * 0.55);
        ctx.moveTo(sx + r * 1.2, sy - r * 0.55);
        ctx.lineTo(sx + r * 1.32, sy);
        ctx.lineTo(sx + r * 1.2, sy + r * 0.55);
        ctx.stroke();

        // Internal cyan security seam
        ctx.beginPath();
        ctx.moveTo(sx - r * 0.65, sy);
        ctx.lineTo(sx + r * 0.65, sy);
        ctx.strokeStyle = isSel ? "#22D3EE" : "rgba(34, 211, 238, 0.55)";
        ctx.lineWidth = 1.4;
        ctx.stroke();

        pendingLabels.push({ id: vm.id, sx, sy, r, isSel });
        continue;
        // Node label with greedy collision avoidance (above, then below, then stacked)
        ctx.font = "600 12px 'JetBrains Mono', monospace";
        ctx.textAlign = "center";
        const lw = ctx.measureText(vm.id).width + 8;
        const lh = 15;
        const candidates = [sy - r - 10, sy + r + 18, sy - r - 28, sy + r + 36, sy - r - 46, sy + r + 54, sy - r - 64, sy + r + 72];
        let ly = candidates[0];
        let lx = sx;
        let placed = false;
        let bestScore = Infinity;
        outer: for (const cx2 of [sx, sx - 34, sx + 34, sx - 68, sx + 68, sx - 102, sx + 102]) {
          for (const cand of candidates) {
            const rect = { x1: cx2 - lw / 2, x2: cx2 + lw / 2, y1: cand - lh + 3, y2: cand + 3 };
            let overlap = 0;
            for (const o of labelRects) {
              const ox = Math.max(0, Math.min(rect.x2, o.x2) - Math.max(rect.x1, o.x1));
              const oy = Math.max(0, Math.min(rect.y2, o.y2) - Math.max(rect.y1, o.y1));
              overlap += ox * oy;
            }
            if (overlap === 0) { ly = cand; lx = cx2; placed = true; break outer; }
            if (overlap < bestScore) { bestScore = overlap; ly = cand; lx = cx2; }
          }
        }
        void placed;
        labelRects.push({ x1: lx - lw / 2, x2: lx + lw / 2, y1: ly - lh + 3, y2: ly + 3 });
        if (Math.abs(lx - sx) > 1 || ly > sy) {
          ctx.beginPath();
          ctx.moveTo(sx, ly > sy ? sy + r * 0.9 : sy - r - 2);
          ctx.lineTo(lx, ly > sy ? ly - lh + 4 : ly + 3);
          ctx.strokeStyle = "rgba(148, 163, 184, 0.35)";
          ctx.lineWidth = 1;
          ctx.stroke();
        }
        ctx.lineWidth = 4;
        ctx.strokeStyle = "rgba(5, 6, 8, 0.92)";
        ctx.strokeText(vm.id, lx, ly);
        ctx.fillStyle = isSel ? "#22D3EE" : "#e2e8f0";
        ctx.fillText(vm.id, lx, ly);
      }

      // Labels after every node so a nearer microVM cannot paint over a name.
      for (const lab of pendingLabels) {
        const { sx, sy, r, isSel } = lab;
        ctx.font = "600 12px 'JetBrains Mono', monospace";
        ctx.textAlign = "center";
        const lw = ctx.measureText(lab.id).width + 8;
        const lh = 15;
        const candidates = [sy - r - 12, sy + r + 20, sy - r - 30, sy + r + 38, sy - r - 48, sy + r + 56];
        let ly = candidates[0];
        let lx = sx;
        let bestScore = Infinity;
        outer2: for (const cx2 of [sx, sx - 36, sx + 36, sx - 72, sx + 72]) {
          for (const cand of candidates) {
            const rect = { x1: cx2 - lw / 2, x2: cx2 + lw / 2, y1: cand - lh + 3, y2: cand + 3 };
            let overlap = 0;
            for (const o of labelRects) {
              const ox = Math.max(0, Math.min(rect.x2, o.x2) - Math.max(rect.x1, o.x1));
              const oy = Math.max(0, Math.min(rect.y2, o.y2) - Math.max(rect.y1, o.y1));
              overlap += ox * oy;
            }
            const own = { x1: sx - r * 1.45, x2: sx + r * 1.45, y1: sy - r * 1.05, y2: sy + r * 1.05 };
            const ox = Math.max(0, Math.min(rect.x2, own.x2) - Math.max(rect.x1, own.x1));
            const oy = Math.max(0, Math.min(rect.y2, own.y2) - Math.max(rect.y1, own.y1));
            overlap += ox * oy;
            if (overlap === 0) { ly = cand; lx = cx2; break outer2; }
            if (overlap < bestScore) { bestScore = overlap; ly = cand; lx = cx2; }
          }
        }
        labelRects.push({ x1: lx - lw / 2, x2: lx + lw / 2, y1: ly - lh + 3, y2: ly + 3 });
        if (Math.abs(lx - sx) > 1 || ly > sy) {
          ctx.beginPath();
          ctx.moveTo(sx, ly > sy ? sy + r * 0.9 : sy - r - 2);
          ctx.lineTo(lx, ly > sy ? ly - lh + 4 : ly + 3);
          ctx.strokeStyle = "rgba(148, 163, 184, 0.4)";
          ctx.lineWidth = 1;
          ctx.stroke();
        }
        ctx.lineWidth = 4;
        ctx.strokeStyle = "rgba(5, 6, 8, 0.92)";
        ctx.strokeText(lab.id, lx, ly);
        ctx.fillStyle = isSel ? "#22D3EE" : "#e2e8f0";
        ctx.fillText(lab.id, lx, ly);
      }

      ctx.font = "600 11px 'JetBrains Mono', monospace";
      ctx.textAlign = "left";
      ctx.fillStyle = "rgba(34, 211, 238, 0.8)";
      ctx.fillText("WORKER-KVM-01", 16, H - 16);
      ctx.textAlign = "right";
      ctx.fillStyle = "rgba(16, 185, 129, 0.85)";
      ctx.fillText("WORKER-KVM-02", W - 16, H - 16);

      projectedRef.current = hitList;
      ctx.restore();
      raf = requestAnimationFrame(render);
    };

    raf = requestAnimationFrame(render);
    return () => cancelAnimationFrame(raf);
  }, [vms, selectedId, rotX, rotY]);

  const handlePointerDown = (e: React.PointerEvent<HTMLCanvasElement>) => {
    dragging.current = true;
    lastPos.current = { x: e.clientX, y: e.clientY };
  };
  const handlePointerMove = (e: React.PointerEvent<HTMLCanvasElement>) => {
    if (!dragging.current) return;
    const dx = e.clientX - lastPos.current.x;
    const dy = e.clientY - lastPos.current.y;
    lastPos.current = { x: e.clientX, y: e.clientY };
    setRotY((r) => r + dx * 0.008);
    setRotX((r) => Math.max(0.1, Math.min(1.05, r + dy * 0.006)));
  };
  const handlePointerUp = (e: React.PointerEvent<HTMLCanvasElement>) => {
    dragging.current = false;
    const rect = e.currentTarget.getBoundingClientRect();
    const mx = e.clientX - rect.left;
    const my = e.clientY - rect.top;
    for (const item of [...projectedRef.current].reverse()) {
      const dist = Math.hypot(mx - item.sx, my - item.sy);
      if (dist <= item.r) {
        onSelect(item.vm);
        break;
      }
    }
  };

  return (
    <div className="relative w-full h-[420px] rounded-xl overflow-hidden border border-white/10 bg-[#050608]">
      <canvas
        ref={canvasRef}
        onPointerDown={handlePointerDown}
        onPointerMove={handlePointerMove}
        onPointerUp={handlePointerUp}
        onPointerLeave={() => { dragging.current = false; }}
        className="w-full h-full cursor-grab active:cursor-grabbing block"
      />
      <div className="absolute top-3 left-3 flex items-center gap-2 px-3 py-1.5 rounded-lg bg-[#0b0d12]/85 border border-white/10 text-[11px] font-mono text-slate-300 pointer-events-none">
        <span className="w-2 h-2 rounded-full bg-cyan-400 animate-pulse" />
        DRAG TO ORBIT · CLICK MICROVM TO INSPECT KERNEL JAIL
      </div>
    </div>
  );
};
