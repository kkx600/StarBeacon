<script setup lang="ts">
import { onBeforeUnmount, onMounted, ref, shallowRef, watch } from 'vue';
import { palette } from '@starbeacon/shared/theme.ts';
import { formatNumber } from '@starbeacon/shared/utils/format.ts';
import { placeName, type AttackOrigin, type Flight, type Position } from './attacks';
import { landNorth, landRows, landStep } from '@starbeacon/shared/utils/worldLand.ts';

// 点阵世界地图。新到的告警优先飞行，没有新告警时循环播放最近的记录。
const props = defineProps<{
  origins: readonly AttackOrigin[];
  flights: readonly Flight[];
  home: Position;
  homeName: string;
  /** 国内视图放大到东亚范围，便于看清省级分布。 */
  domestic?: boolean;
}>();
const root = ref<HTMLElement>(),
  canvas = ref<HTMLCanvasElement>(),
  hovered = shallowRef<{ name: string; count: number; x: number; y: number }>();

const world = { west: -180, east: 180, north: landNorth + 1, south: -56 },
  east = { west: 58.5, east: 151.8, north: 54, south: 18 },
  flightTime = 1700,
  rippleTime = 900,
  launchGap = 420,
  most = 16;
const colors: Record<string, string> = {
  critical: palette.screenDanger,
  high: palette.screenDanger,
  medium: palette.screenAmber,
  low: palette.screenNumber,
};
const colorOf = (severity: string) => colors[severity] ?? palette.screenBlue;
const rgb = (hex: string) => [1, 3, 5].map(at => parseInt(hex.slice(at, at + 2), 16)).join(', ');

interface Running {
  flight: Flight;
  started: number;
}
let context: CanvasRenderingContext2D | null = null,
  land: HTMLCanvasElement | undefined,
  width = 0,
  height = 0,
  frame = 0,
  drawn = 0,
  launched = 0,
  replay = 0,
  visible = true;
const running: Running[] = [];
let fresh: Flight[] = [];
const seen = new Set<string>();
const still = typeof matchMedia === 'function' && matchMedia('(prefers-reduced-motion: reduce)').matches;

const project = (point: Position) => {
  const view = props.domestic ? east : world;
  return {
    x: ((point.longitude - view.west) / (view.east - view.west)) * width,
    y: ((view.north - point.latitude) / (view.north - view.south)) * height,
  };
};

// 陆地不变，只在尺寸变化时绘制一次。
function paintLand(ratio: number) {
  land = document.createElement('canvas');
  land.width = Math.round(width * ratio);
  land.height = Math.round(height * ratio);
  const target = land.getContext('2d');
  if (!target) return;
  target.scale(ratio, ratio);
  // 放大后每格再分成九点，保持与全球视图相近的疏密。
  const split = props.domestic ? 3 : 1,
    view = props.domestic ? east : world,
    radius = Math.max(0.7, ((width * landStep) / (view.east - view.west) / split) * 0.3);
  target.fillStyle = `rgba(${rgb(palette.screenBlue)}, 0.5)`;
  for (const [row, bits] of landRows.entries()) {
    const latitude = landNorth - row * landStep;
    for (let digit = 0; digit < bits.length; digit++) {
      const value = parseInt(bits[digit]!, 16);
      for (let bit = 0; bit < 4; bit++) {
        if (!(value & (8 >> bit))) continue;
        const west = -180 + landStep * (digit * 4 + bit);
        for (let part = 0; part < split * split; part++) {
          const { x, y } = project({
            longitude: west + (landStep * ((part % split) + 0.5)) / split,
            latitude: latitude + landStep / 2 - (landStep * (Math.floor(part / split) + 0.5)) / split,
          });
          if (x < 0 || y < 0 || x > width || y > height) continue;
          target.beginPath();
          target.arc(x, y, radius, 0, Math.PI * 2);
          target.fill();
        }
      }
    }
  }
}
function resize() {
  const box = root.value?.getBoundingClientRect();
  if (!box?.width || !canvas.value) return;
  const ratio = Math.min(2, window.devicePixelRatio || 1);
  width = box.width;
  height = box.height;
  canvas.value.width = Math.round(width * ratio);
  canvas.value.height = Math.round(height * ratio);
  context = canvas.value.getContext('2d');
  context?.setTransform(ratio, 0, 0, ratio, 0, 0);
  paintLand(ratio);
  paint(performance.now());
}

function curve(flight: Flight) {
  const from = project(flight.from),
    to = project(flight.to),
    distance = Math.hypot(to.x - from.x, to.y - from.y),
    top = { x: (from.x + to.x) / 2, y: Math.max(6, (from.y + to.y) / 2 - distance * 0.3 - 12) };
  return (t: number) => ({
    x: (1 - t) ** 2 * from.x + 2 * (1 - t) * t * top.x + t ** 2 * to.x,
    y: (1 - t) ** 2 * from.y + 2 * (1 - t) * t * top.y + t ** 2 * to.y,
  });
}
function stroke(
  at: ReturnType<typeof curve>,
  start: number,
  end: number,
  color: string,
  alpha: number,
  thickness: number,
) {
  if (!context || end <= start) return;
  context.beginPath();
  const steps = Math.max(2, Math.ceil((end - start) * 40));
  for (let step = 0; step <= steps; step++) {
    const { x, y } = at(start + ((end - start) * step) / steps);
    if (step) context.lineTo(x, y);
    else context.moveTo(x, y);
  }
  context.strokeStyle = `rgba(${rgb(color)}, ${alpha})`;
  context.lineWidth = thickness;
  context.stroke();
}
function glow(x: number, y: number, radius: number, color: string, alpha: number) {
  if (!context) return;
  const light = context.createRadialGradient(x, y, 0, x, y, radius);
  light.addColorStop(0, `rgba(${rgb(color)}, ${alpha})`);
  light.addColorStop(1, `rgba(${rgb(color)}, 0)`);
  context.fillStyle = light;
  context.beginPath();
  context.arc(x, y, radius, 0, Math.PI * 2);
  context.fill();
}
function ring(x: number, y: number, radius: number, color: string, alpha: number) {
  if (!context) return;
  context.strokeStyle = `rgba(${rgb(color)}, ${alpha})`;
  context.lineWidth = 1.4;
  context.beginPath();
  context.arc(x, y, radius, 0, Math.PI * 2);
  context.stroke();
}
const sizeOf = (count: number) => 2 + Math.min(4.5, Math.log10(count + 1) * 1.3);

function paintOrigins(now: number) {
  if (!context) return;
  const labels: { left: number; right: number; top: number; bottom: number }[] = [];
  context.font = `${Math.round(Math.max(11, width / 110))}px -apple-system, "PingFang SC", "Microsoft YaHei", sans-serif`;
  context.textBaseline = 'middle';
  for (const [index, origin] of props.origins.slice(0, 80).entries()) {
    const { x, y } = project(origin.position),
      size = sizeOf(origin.count),
      beat = still ? 0.4 : ((now / 1900 + index * 0.37) % 1) * 1;
    // 全球视图中省份彼此很近，光晕收小，避免连成一片。
    const dense = !props.domestic && origin.code === 'CN';
    if (x < 0 || y < 0 || x > width || y > height) continue;
    glow(x, y, size * (dense ? 2.2 : 4), palette.screenAmber, dense ? 0.22 : 0.34);
    context.fillStyle = palette.screenAmber;
    context.beginPath();
    context.arc(x, y, size * (dense ? 0.42 : 0.62), 0, Math.PI * 2);
    context.fill();
    if (index < 12 && !dense) ring(x, y, size + beat * 11, palette.screenAmber, 0.5 * (1 - beat));
    // 只标出数量最多且互不遮挡的地区。
    if (index >= (props.domestic ? 30 : 24) || dense) continue;
    const text = placeName(origin),
      span = context.measureText(text).width,
      left = x + size + 5 + span > width ? x - size - 5 - span : x + size + 5,
      box = { left, right: left + span, top: y - 8, bottom: y + 8 };
    if (
      labels.some(
        item =>
          box.left < item.right + 4 && box.right + 4 > item.left && box.top < item.bottom && box.bottom > item.top,
      )
    )
      continue;
    labels.push(box);
    context.fillStyle = `rgba(${rgb(palette.screenText)}, 0.86)`;
    context.fillText(text, left, y);
  }
  const { x, y } = project(props.home),
    beat = still ? 0.5 : (now / 2400) % 1;
  glow(x, y, 30, palette.screenTeal, 0.42);
  ring(x, y, 7 + beat * 20, palette.screenTeal, 0.75 * (1 - beat));
  ring(x, y, 7, palette.screenTeal, 0.95);
  context.fillStyle = palette.screenTeal;
  context.beginPath();
  context.arc(x, y, 3.4, 0, Math.PI * 2);
  context.fill();
}
function paintFlights(now: number) {
  if (!context) return;
  for (let index = running.length - 1; index >= 0; index--) {
    const { flight, started } = running[index]!,
      age = now - started,
      color = colorOf(flight.severity),
      at = curve(flight),
      progress = Math.min(1, age / flightTime),
      // 起飞和落地放缓，中段加速。
      head = progress < 0.5 ? 2 * progress ** 2 : 1 - (-2 * progress + 2) ** 2 / 2;
    if (age > flightTime + rippleTime) {
      running.splice(index, 1);
      continue;
    }
    const fade = age > flightTime ? 1 - (age - flightTime) / rippleTime : 1;
    stroke(at, 0, head, color, 0.2 * fade, 1);
    if (age <= flightTime) {
      const pieces = 9,
        length = 0.3;
      for (let piece = 0; piece < pieces; piece++)
        stroke(
          at,
          Math.max(0, head - length + (length * piece) / pieces),
          Math.max(0, head - length + (length * (piece + 1)) / pieces),
          color,
          0.1 + (0.85 * (piece + 1)) / pieces,
          0.8 + (1.6 * piece) / pieces,
        );
      const point = at(head);
      glow(point.x, point.y, 11, color, 0.9);
      context.fillStyle = palette.screenText;
      context.beginPath();
      context.arc(point.x, point.y, 1.9, 0, Math.PI * 2);
      context.fill();
    } else {
      const point = at(1),
        spread = 1 - fade;
      glow(point.x, point.y, 16, color, 0.55 * fade);
      ring(point.x, point.y, 4 + spread * 24, color, 0.85 * fade);
      ring(point.x, point.y, 2 + spread * 13, color, 0.6 * fade);
    }
  }
}
function paint(now: number) {
  if (!context) return;
  context.clearRect(0, 0, width, height);
  if (land) context.drawImage(land, 0, 0, width, height);
  if (still)
    for (const flight of props.flights.slice(0, 24)) stroke(curve(flight), 0, 1, colorOf(flight.severity), 0.45, 1.1);
  paintOrigins(now);
  paintFlights(now);
}
function launch(now: number) {
  if (now - launched < launchGap || running.length >= most) return;
  const flight = fresh.shift() ?? (props.flights.length ? props.flights[replay++ % props.flights.length] : undefined);
  if (!flight) return;
  launched = now;
  running.push({ flight, started: now });
}
function tick(now: number) {
  frame = 0;
  if (!visible || document.hidden || still) return;
  // 每秒约三十帧，减少长时间展示的占用。
  if (now - drawn >= 32) {
    drawn = now;
    launch(now);
    paint(now);
  }
  frame = requestAnimationFrame(tick);
}
function resume() {
  if (!frame && visible && !document.hidden && !still) frame = requestAnimationFrame(tick);
}
watch(
  () => props.flights,
  flights => {
    const added = flights.filter(item => !seen.has(item.id));
    // 首次载入的是历史记录，之后出现的才是新告警。
    if (seen.size) fresh = [...added.reverse(), ...fresh].slice(0, 40);
    for (const item of added) seen.add(item.id);
    if (seen.size > 5000) {
      seen.clear();
      for (const item of flights) seen.add(item.id);
    }
    if (still) paint(0);
  },
  { immediate: true },
);
watch(
  () => [props.origins, props.home],
  () => {
    if (still) paint(0);
  },
);
watch(
  () => props.domestic,
  () => {
    hovered.value = undefined;
    resize();
  },
);
function hover(event: MouseEvent) {
  const box = canvas.value!.getBoundingClientRect(),
    x = event.clientX - box.left,
    y = event.clientY - box.top;
  const near = props.origins.find(origin => {
    const point = project(origin.position);
    return Math.hypot(point.x - x, point.y - y) <= sizeOf(origin.count) + 7;
  });
  hovered.value = near && { name: placeName(near), count: near.count, ...project(near.position) };
}
let sizes: ResizeObserver | undefined, sight: IntersectionObserver | undefined;
onMounted(() => {
  resize();
  if (typeof ResizeObserver !== 'undefined') {
    sizes = new ResizeObserver(resize);
    sizes.observe(root.value!);
  }
  if (typeof IntersectionObserver !== 'undefined') {
    sight = new IntersectionObserver(([entry]) => {
      visible = !!entry?.isIntersecting;
      resume();
    });
    sight.observe(root.value!);
  }
  document.addEventListener('visibilitychange', resume);
  resume();
});
onBeforeUnmount(() => {
  cancelAnimationFrame(frame);
  sizes?.disconnect();
  sight?.disconnect();
  document.removeEventListener('visibilitychange', resume);
});
</script>

<template>
  <div ref="root" class="attack-map">
    <canvas
      ref="canvas"
      role="img"
      :aria-label="`攻击来源地图，本网络位于${homeName}，涉及 ${origins.length} 个外部地区`"
      @mousemove="hover"
      @mouseleave="hovered = undefined"
    ></canvas>
    <div v-if="hovered" class="attack-tip" :style="{ left: `${hovered.x}px`, top: `${hovered.y}px` }">
      {{ hovered.name }} <strong>{{ formatNumber(hovered.count) }}</strong> 条告警
    </div>
  </div>
</template>

<style scoped>
.attack-map {
  position: relative;
  width: 100%;
  aspect-ratio: 360 / 139;
}
.attack-map canvas {
  display: block;
  width: 100%;
  height: 100%;
}
.attack-tip {
  position: absolute;
  z-index: 2;
  padding: 4px 10px;
  font-size: 12px;
  color: var(--screen-text);
  white-space: nowrap;
  pointer-events: none;
  background: var(--screen-metric);
  border: 1px solid var(--screen-line);
  border-radius: 6px;
  transform: translate(-50%, calc(-100% - 12px));
}
.attack-tip strong {
  color: var(--screen-amber);
}
</style>
