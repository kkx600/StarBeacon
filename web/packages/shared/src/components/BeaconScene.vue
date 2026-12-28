<script setup lang="ts">
import { onBeforeUnmount, onMounted, ref } from 'vue';
import { palette } from '../theme';
import { landNorth, landRows, landStep } from '../utils/worldLand';

// 登录页背景：缓慢旋转的点阵地球，信号点依次点亮并把光传给下一个。只作装饰，不对应任何真实告警。
type Vector = readonly [number, number, number];
const canvas = ref<HTMLCanvasElement>();
const spin = 0.000045,
  tilt = 0.38,
  travel = 1500,
  rest = 420;
const rgb = (hex: string) => [1, 3, 5].map(at => parseInt(hex.slice(at, at + 2), 16)).join(', ');
const blue = rgb(palette.screenBlue),
  fire = rgb(palette.screenAmber),
  pale = rgb(palette.screenText),
  sky = rgb(palette.screenNumber);

// 固定种子，每次打开的星空和信号点一致。
let seed = 20261228;
const random = () => (seed = (seed * 48271) % 2147483647) / 2147483647;
const vector = (longitude: number, latitude: number): Vector => {
  const a = (longitude * Math.PI) / 180,
    b = (latitude * Math.PI) / 180;
  return [Math.cos(b) * Math.sin(a), Math.sin(b), Math.cos(b) * Math.cos(a)];
};
// 高纬度的经线更密，按纬度抽稀后点距大致相同。
const land: Vector[] = landRows.flatMap((bits, row) => {
  const latitude = landNorth - row * landStep,
    stride = Math.max(1, Math.round(1 / Math.max(0.12, Math.cos((latitude * Math.PI) / 180))));
  return [...bits].flatMap((digit, index) =>
    [0, 1, 2, 3].flatMap(bit =>
      parseInt(digit, 16) & (8 >> bit) && (index * 4 + bit) % stride === 0
        ? [vector(-180 + landStep * (index * 4 + bit + 0.5), latitude)]
        : [],
    ),
  );
});
const beacons: Vector[] = [];
for (let tries = 0; beacons.length < 26 && tries < 4000; tries++) {
  const point = land[Math.floor(random() * land.length)]!;
  if (Math.abs(point[1]) < 0.86 && beacons.every(other => dot(point, other) < 0.93)) beacons.push(point);
}
const stars = Array.from({ length: 170 }, () => ({
  x: random(),
  y: random(),
  size: 0.4 + random() * 1.1,
  phase: random() * Math.PI * 2,
}));

interface Relay {
  from: number;
  to: number;
  started: number;
}
const relays: Relay[] = [],
  lit = new Map<number, number>();
let context: CanvasRenderingContext2D | null = null,
  width = 0,
  height = 0,
  radius = 0,
  centre = { x: 0, y: 0 },
  drift = { x: 0, y: 0 },
  target = { x: 0, y: 0 },
  frame = 0,
  drawn = 0;
const still = typeof matchMedia === 'function' && matchMedia('(prefers-reduced-motion: reduce)').matches;

function dot(a: Vector, b: Vector) {
  return a[0] * b[0] + a[1] * b[1] + a[2] * b[2];
}
/** 旋转并倾斜后投影，z 大于零表示朝向屏幕。 */
function turn(point: Vector, angle: number, scale = 1) {
  const x = point[0] * Math.cos(angle) + point[2] * Math.sin(angle),
    z = point[2] * Math.cos(angle) - point[0] * Math.sin(angle),
    y = point[1] * Math.cos(tilt) - z * Math.sin(tilt);
  return {
    x: centre.x + drift.x + x * radius * scale,
    y: centre.y + drift.y - y * radius * scale,
    z: (z * Math.cos(tilt) + point[1] * Math.sin(tilt)) * scale,
  };
}
function halo(x: number, y: number, size: number, color: string, alpha: number) {
  if (!context) return;
  const light = context.createRadialGradient(x, y, 0, x, y, size);
  light.addColorStop(0, `rgba(${color}, ${alpha})`);
  light.addColorStop(1, `rgba(${color}, 0)`);
  context.fillStyle = light;
  context.fillRect(x - size, y - size, size * 2, size * 2);
}
function paintSky(now: number) {
  if (!context) return;
  for (const star of stars) {
    const shine = still ? 0.5 : 0.35 + 0.3 * Math.sin(now / 1400 + star.phase);
    context.fillStyle = `rgba(${pale}, ${shine})`;
    context.fillRect(star.x * width + drift.x * 0.25, star.y * height + drift.y * 0.25, star.size, star.size);
  }
}
/** 环绕轨道分前后两半绘制，后半被地球遮住。 */
function paintOrbits(now: number, front: boolean) {
  if (!context) return;
  for (const [index, orbit] of [
    { size: 1.32, flat: 0.3, lean: -0.36, speed: 9000 },
    { size: 1.56, flat: 0.22, lean: 0.24, speed: 14000 },
  ].entries()) {
    context.save();
    context.translate(centre.x + drift.x, centre.y + drift.y);
    context.rotate(orbit.lean);
    context.strokeStyle = `rgba(${blue}, ${front ? 0.34 : 0.14})`;
    context.lineWidth = 1;
    context.beginPath();
    context.ellipse(
      0,
      0,
      radius * orbit.size,
      radius * orbit.size * orbit.flat,
      0,
      front ? 0 : Math.PI,
      front ? Math.PI : Math.PI * 2,
    );
    context.stroke();
    const at = still ? 0.8 + index : (now / orbit.speed) * Math.PI * 2 + index * 2;
    if (Math.sin(at) >= 0 === front) {
      const x = Math.cos(at) * radius * orbit.size,
        y = Math.sin(at) * radius * orbit.size * orbit.flat;
      halo(x, y, 13, sky, 0.75);
      context.fillStyle = `rgb(${pale})`;
      context.beginPath();
      context.arc(x, y, 1.9, 0, Math.PI * 2);
      context.fill();
    }
    context.restore();
  }
}
function paintGlobe(angle: number) {
  if (!context) return;
  const x = centre.x + drift.x,
    y = centre.y + drift.y;
  const air = context.createRadialGradient(x, y, radius * 0.9, x, y, radius * 1.28);
  air.addColorStop(0, `rgba(${blue}, 0.34)`);
  air.addColorStop(0.35, `rgba(${blue}, 0.13)`);
  air.addColorStop(1, `rgba(${blue}, 0)`);
  context.fillStyle = air;
  context.beginPath();
  context.arc(x, y, radius * 1.28, 0, Math.PI * 2);
  context.fill();
  const body = context.createRadialGradient(x - radius * 0.35, y - radius * 0.4, radius * 0.1, x, y, radius);
  body.addColorStop(0, palette.sideHover);
  body.addColorStop(0.7, palette.sideDeep);
  body.addColorStop(1, palette.screenWorkspace);
  context.fillStyle = body;
  context.beginPath();
  context.arc(x, y, radius, 0, Math.PI * 2);
  context.fill();
  context.strokeStyle = `rgba(${blue}, 0.5)`;
  context.lineWidth = 1;
  context.stroke();
  // 按明暗分档绘制，减少切换颜色的次数。
  const shades: { x: number; y: number }[][] = [[], [], [], [], []];
  for (const point of land) {
    const at = turn(point, angle);
    if (at.z > 0.02) shades[Math.min(4, Math.floor(at.z * 5))]!.push(at);
  }
  const size = Math.max(1, radius / 190);
  for (const [level, points] of shades.entries()) {
    context.fillStyle = `rgba(${blue}, ${0.16 + level * 0.17})`;
    const side = size * (0.72 + level * 0.12);
    for (const point of points) context.fillRect(point.x - side / 2, point.y - side / 2, side, side);
  }
}
function paintBeacons(now: number, angle: number) {
  if (!context) return;
  for (const [index, point] of beacons.entries()) {
    const at = turn(point, angle);
    if (at.z < 0.08) continue;
    const age = now - (lit.get(index) ?? -1e9),
      heat = still ? 0.55 : Math.max(0.16, 1 - age / 5200);
    halo(at.x, at.y, radius * (0.03 + 0.07 * heat), fire, 0.75 * heat * Math.min(1, at.z * 2));
    context.fillStyle = `rgba(${fire}, ${0.45 + 0.55 * heat})`;
    context.beginPath();
    context.arc(at.x, at.y, Math.max(1.1, radius / 150) * (0.8 + heat), 0, Math.PI * 2);
    context.fill();
    if (age < 1300) {
      const spread = age / 1300;
      context.strokeStyle = `rgba(${fire}, ${0.7 * (1 - spread)})`;
      context.lineWidth = 1.3;
      context.beginPath();
      context.arc(at.x, at.y, 3 + spread * radius * 0.13, 0, Math.PI * 2);
      context.stroke();
    }
  }
}
/** 沿球面大圆取点并抬高中段，形成离开地面的弧线。 */
function arc(a: Vector, b: Vector, t: number, angle: number) {
  const span = Math.acos(Math.max(-1, Math.min(1, dot(a, b)))),
    left = Math.sin((1 - t) * span) / Math.sin(span),
    right = Math.sin(t * span) / Math.sin(span);
  const point: Vector = [a[0] * left + b[0] * right, a[1] * left + b[1] * right, a[2] * left + b[2] * right];
  return turn(point, angle, 1 + Math.sin(Math.PI * t) * Math.min(0.34, span * 0.3));
}
function paintRelays(now: number, angle: number) {
  if (!context) return;
  context.lineCap = 'round';
  for (const relay of relays) {
    const progress = Math.min(1, Math.max(0, (now - relay.started) / travel)),
      head = progress < 0.5 ? 2 * progress ** 2 : 1 - (-2 * progress + 2) ** 2 / 2,
      a = beacons[relay.from]!,
      b = beacons[relay.to]!;
    // 走过的路径留一条淡痕，到达后随停顿时间消失。
    const fade = 1 - Math.max(0, Math.min(1, (now - relay.started - travel) / rest));
    context.strokeStyle = `rgba(${fire}, ${0.3 * fade})`;
    context.lineWidth = 1;
    context.beginPath();
    for (let step = 0, drawing = false; step <= 30; step++) {
      const at = arc(a, b, (head * step) / 30, angle);
      if (at.z < -0.1) drawing = false;
      else if (drawing) context.lineTo(at.x, at.y);
      else {
        context.moveTo(at.x, at.y);
        drawing = true;
      }
    }
    context.stroke();
    for (let piece = 0; piece < 22; piece++) {
      const start = head - 0.55 + (0.55 * piece) / 22,
        end = start + 0.55 / 22;
      if (end <= 0) continue;
      const p = arc(a, b, Math.max(0, start), angle),
        q = arc(a, b, Math.max(0, end), angle);
      if (q.z < -0.1) continue;
      context.strokeStyle = `rgba(${fire}, ${((piece + 1) / 22) ** 1.6 * fade})`;
      context.lineWidth = 0.7 + (1.7 * piece) / 22;
      context.beginPath();
      context.moveTo(p.x, p.y);
      context.lineTo(q.x, q.y);
      context.stroke();
    }
    const tip = arc(a, b, head, angle);
    if (tip.z > -0.1 && progress < 1) halo(tip.x, tip.y, radius * 0.055, fire, 0.95);
  }
}
/** 到达后点亮目标，再传给朝向屏幕一侧较近的另一个信号点。 */
function advance(now: number, angle: number) {
  const facing = (index: number) => turn(beacons[index]!, angle).z;
  for (let index = relays.length - 1; index >= 0; index--) {
    const relay = relays[index]!;
    if (now < relay.started + travel) continue;
    if (now - relay.started - travel < 40) lit.set(relay.to, now);
    if (now < relay.started + travel + rest) continue;
    const next = beacons
      .map((point, at) => ({ at, near: dot(point, beacons[relay.to]!) }))
      .filter(item => item.at !== relay.to && item.at !== relay.from && item.near < 0.88 && facing(item.at) > 0.25)
      .sort((x, y) => y.near - x.near);
    relays.splice(index, 1);
    const choice = next[Math.floor(random() * Math.min(6, next.length))];
    if (choice && facing(relay.to) > 0.1) relays.push({ from: relay.to, to: choice.at, started: now });
  }
  while (relays.length < 4) {
    const seen = beacons.map((_, at) => at).filter(at => facing(at) > 0.3);
    if (seen.length < 2) return;
    const from = seen[Math.floor(random() * seen.length)]!,
      to = seen
        .filter(at => at !== from)
        .sort((x, y) => dot(beacons[y]!, beacons[from]!) - dot(beacons[x]!, beacons[from]!))[
        Math.floor(random() * Math.min(8, seen.length - 1))
      ]!;
    lit.set(from, now);
    relays.push({ from, to, started: now + relays.length * 500 });
  }
}
function paint(now: number) {
  if (!context) return;
  const angle = now * spin - 1.9;
  context.clearRect(0, 0, width, height);
  drift.x += (target.x - drift.x) * 0.05;
  drift.y += (target.y - drift.y) * 0.05;
  if (!still) advance(now, angle);
  paintSky(now);
  paintOrbits(now, false);
  paintGlobe(angle);
  paintBeacons(now, angle);
  if (!still) paintRelays(now, angle);
  paintOrbits(now, true);
}
function tick(now: number) {
  frame = 0;
  if (document.hidden) return;
  if (now - drawn >= 24) {
    drawn = now;
    paint(now);
  }
  frame = requestAnimationFrame(tick);
}
function resume() {
  if (!frame && context && !still && !document.hidden) frame = requestAnimationFrame(tick);
}
function resize() {
  const box = canvas.value?.getBoundingClientRect();
  if (!box?.width || !canvas.value) return;
  const ratio = Math.min(1.75, window.devicePixelRatio || 1);
  width = box.width;
  height = box.height;
  canvas.value.width = Math.round(width * ratio);
  canvas.value.height = Math.round(height * ratio);
  context = canvas.value.getContext('2d');
  context?.setTransform(ratio, 0, 0, ratio, 0, 0);
  radius = Math.min(width * 0.25, height * 0.37);
  centre = { x: width * 0.34, y: height * 0.5 };
  if (still) paint(0);
  resume();
}
// 指针移动时整体轻微偏移，产生纵深感。
function follow(event: PointerEvent) {
  target = { x: (0.5 - event.clientX / width) * 26, y: (0.5 - event.clientY / height) * 18 };
}
let sizes: ResizeObserver | undefined;
onMounted(() => {
  resize();
  sizes = new ResizeObserver(resize);
  sizes.observe(canvas.value!);
  document.addEventListener('visibilitychange', resume);
  if (!still) addEventListener('pointermove', follow, { passive: true });
});
onBeforeUnmount(() => {
  cancelAnimationFrame(frame);
  sizes?.disconnect();
  document.removeEventListener('visibilitychange', resume);
  removeEventListener('pointermove', follow);
});
</script>

<template>
  <canvas ref="canvas" class="beacon-scene" aria-hidden="true"></canvas>
</template>

<style scoped>
.beacon-scene {
  position: absolute;
  inset: 0;
  width: 100%;
  height: 100%;
}
</style>
