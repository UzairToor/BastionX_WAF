import { useEffect, useRef } from 'react';
import { CURTAIN, FORT, hitWall } from './fortGeometry';

const TEAL = '43, 179, 163';
const RED = '229, 72, 77';
const LINE = '138, 155, 168';
const GATE = 0.075;
const DRAW_TIME = 1.5;
const GATES = [
  [1, 0],
  [0, 1],
  [-1, 0],
  [0, -1],
];

const ease = (t) => 1 - (1 - Math.min(1, Math.max(0, t))) ** 3;

function spawn() {
  // Allowed requests line up with a gate. The rest come from anywhere.
  if (Math.random() < 0.5) {
    const [gx, gy] = GATES[Math.floor(Math.random() * 4)];
    return { allowed: true, x: gx * 2.4, y: gy * 2.4, tx: gx * 0.13, ty: gy * 0.13, age: 0, life: 3 };
  }
  const angle = Math.random() * Math.PI * 2;
  const x = Math.cos(angle) * 2.4;
  const y = Math.sin(angle) * 2.4;
  const aim = () => (Math.random() - 0.5) * 0.7;
  const hit = hitWall(x, y, aim(), aim());
  return hit && { allowed: false, x, y, tx: hit.x, ty: hit.y, age: 0, life: 2.2 };
}

/**
 * Decorative: requests cross open ground towards a star fort. Some pass through
 * a gate and reach the core, the others break on the wall.
 * phase: idle | checking | denied | granted
 */
export function FortScene({ phase, paused }) {
  const canvasRef = useRef(null);
  const live = useRef({ phase, phaseAge: 0, paused });

  useEffect(() => {
    if (live.current.phase !== phase) live.current.phaseAge = 0;
    live.current.phase = phase;
    live.current.paused = paused;
    live.current.wake?.();
  }, [phase, paused]);

  useEffect(() => {
    const canvas = canvasRef.current;
    const ctx = canvas.getContext('2d');
    const state = live.current;
    let width = 0;
    let height = 0;
    let clock = 0;
    let untilSpawn = 0;
    let requests = [];
    let impacts = [];
    let frame = 0;
    let previous = 0;

    function tracePolygon(scale) {
      ctx.beginPath();
      FORT.forEach(([x, y], i) => ctx[i ? 'lineTo' : 'moveTo'](x * scale, y * scale));
      ctx.closePath();
    }

    function draw() {
      const R = Math.min(width * 0.46, height * 0.44);
      const px = 1 / R;
      const drawn = state.paused ? 1 : ease(clock / DRAW_TIME);
      const granted = state.phase === 'granted' ? ease(state.phaseAge / 0.7) : 0;
      const denied = state.phase === 'denied' ? Math.max(0, 1 - state.phaseAge / 0.9) : 0;
      const dpr = canvas.width / width;

      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      ctx.clearRect(0, 0, width, height);
      ctx.translate(width / 2, height / 2);
      ctx.scale(R, R);
      ctx.lineJoin = 'round';

      // Surveyor's lines and the outer ditch.
      ctx.lineWidth = px;
      ctx.strokeStyle = `rgba(${LINE}, ${0.13 * drawn})`;
      ctx.beginPath();
      for (const [dx, dy] of [[1, 1], [1, -1], [1, 0], [0, 1]]) {
        ctx.moveTo(-dx * 3 * drawn, -dy * 3 * drawn);
        ctx.lineTo(dx * 3 * drawn, dy * 3 * drawn);
      }
      ctx.stroke();
      ctx.setLineDash([5 * px, 7 * px]);
      ctx.strokeStyle = `rgba(${LINE}, ${0.3 * drawn})`;
      tracePolygon(1.24);
      ctx.stroke();
      ctx.setLineDash([]);

      // Requests, each with a short tail.
      for (const q of requests) {
        const t = q.age / q.life;
        const tail = Math.max(0, t - 0.07);
        const x = q.x + (q.tx - q.x) * t;
        const y = q.y + (q.ty - q.y) * t;
        const alpha = Math.min(1, t * 5) * (1 - granted);
        ctx.strokeStyle = `rgba(${q.allowed ? TEAL : LINE}, ${0.5 * alpha})`;
        ctx.lineWidth = 1.5 * px;
        ctx.beginPath();
        ctx.moveTo(q.x + (q.tx - q.x) * tail, q.y + (q.ty - q.y) * tail);
        ctx.lineTo(x, y);
        ctx.stroke();
        ctx.fillStyle = `rgba(${q.allowed ? TEAL : LINE}, ${alpha})`;
        ctx.beginPath();
        ctx.arc(x, y, 2.6 * px, 0, Math.PI * 2);
        ctx.fill();
      }

      // The wall draws itself once, then stands.
      tracePolygon(1);
      ctx.fillStyle = `rgba(23, 32, 38, ${0.88 * drawn})`;
      ctx.fill();
      ctx.setLineDash([9 * drawn, 9]);
      ctx.lineWidth = 3 * px;
      ctx.strokeStyle = `rgb(${TEAL})`;
      ctx.stroke();
      if (denied) {
        ctx.lineWidth = (3 + 5 * denied) * px;
        ctx.strokeStyle = `rgba(${RED}, ${denied})`;
        ctx.stroke();
      }
      ctx.setLineDash([]);
      ctx.lineWidth = px;
      ctx.strokeStyle = `rgba(${TEAL}, ${0.35 * drawn})`;
      tracePolygon(0.86);
      ctx.stroke();

      // Gates: gaps in each straight wall, thrown open after a sign-in.
      const gap = (GATE + granted * 0.17) * drawn;
      for (const [gx, gy] of GATES) {
        const across = (depth, offset) => [gx * depth + gy * offset, gy * depth + gx * offset];
        ctx.lineWidth = 12 * px;
        ctx.strokeStyle = '#172026';
        for (const depth of [CURTAIN, CURTAIN * 0.86]) {
          ctx.beginPath();
          ctx.moveTo(...across(depth, -gap));
          ctx.lineTo(...across(depth, gap));
          ctx.stroke();
        }
        // Passage walls, joining the outer and inner lines.
        ctx.lineWidth = 2 * px;
        ctx.strokeStyle = `rgba(${TEAL}, ${drawn})`;
        for (const side of [-gap, gap]) {
          ctx.beginPath();
          ctx.moveTo(...across(CURTAIN, side));
          ctx.lineTo(...across(CURTAIN * 0.86, side));
          ctx.stroke();
        }
      }

      // Impacts: the wall lights up where a request was stopped.
      for (const hit of impacts) {
        const t = hit.age / 0.8;
        ctx.strokeStyle = `rgba(${RED}, ${1 - t})`;
        ctx.lineWidth = 2 * px;
        ctx.beginPath();
        ctx.arc(hit.x, hit.y, 0.02 + ease(t) * 0.09, 0, Math.PI * 2);
        ctx.stroke();
        ctx.fillStyle = `rgba(${RED}, ${1 - t})`;
        ctx.beginPath();
        ctx.arc(hit.x, hit.y, 3.5 * px, 0, Math.PI * 2);
        ctx.fill();
      }

      // The protected core, and a sweep while credentials are being checked.
      ctx.fillStyle = `rgba(${TEAL}, ${drawn})`;
      ctx.fillRect(-0.07, -0.07, 0.14, 0.14);
      ctx.strokeStyle = `rgba(${TEAL}, ${0.5 * drawn})`;
      ctx.lineWidth = px;
      ctx.strokeRect(-0.13, -0.13, 0.26, 0.26);
      if (state.phase === 'checking') {
        const turn = state.phaseAge * 5;
        ctx.strokeStyle = `rgb(${TEAL})`;
        ctx.lineWidth = 2.5 * px;
        ctx.beginPath();
        ctx.arc(0, 0, 0.27, turn, turn + 1.7);
        ctx.stroke();
      }
      if (granted) {
        ctx.fillStyle = `rgba(${TEAL}, ${0.28 * (1 - granted)})`;
        ctx.beginPath();
        ctx.arc(0, 0, granted * 2.6, 0, Math.PI * 2);
        ctx.fill();
      }
    }

    function advance(dt) {
      clock += dt;
      state.phaseAge += dt;
      untilSpawn -= dt;
      if (clock > DRAW_TIME && untilSpawn <= 0 && state.phase !== 'granted') {
        const next = spawn();
        if (next) requests.push(next);
        untilSpawn = 0.35 + Math.random() * 0.45;
      }
      for (const q of requests) {
        q.age += dt;
        if (q.age >= q.life && !q.allowed) impacts.push({ x: q.tx, y: q.ty, age: 0 });
      }
      requests = requests.filter((q) => q.age < q.life);
      for (const hit of impacts) hit.age += dt;
      impacts = impacts.filter((hit) => hit.age < 0.8);
    }

    function tick(now) {
      frame = 0;
      if (!state.paused) advance(Math.min(0.05, (now - previous) / 1000));
      previous = now;
      if (width && height) draw();
      if (!state.paused) frame = requestAnimationFrame(tick);
    }

    state.wake = () => {
      if (frame) return;
      previous = performance.now();
      frame = requestAnimationFrame(tick);
    };

    const observer = new ResizeObserver(([entry]) => {
      ({ width, height } = entry.contentRect);
      const dpr = Math.min(2, window.devicePixelRatio || 1);
      canvas.width = Math.round(width * dpr);
      canvas.height = Math.round(height * dpr);
      state.wake();
    });
    observer.observe(canvas);

    return () => {
      observer.disconnect();
      cancelAnimationFrame(frame);
      state.wake = undefined;
    };
  }, []);

  return <canvas ref={canvasRef} className="fort-canvas" aria-hidden="true" />;
}
