import { createContext, useContext, useId, type CSSProperties, type ReactNode } from 'react'
import { brandDecals, type DecalSlug } from './brandDecals'
import { deviceCatalog, type DeviceKind } from './deviceKinds'
import './iso.css'

// 统一 30° 等轴相机：所有设备站在同一投影坐标系（36 单位底座），可独立用于拓扑图、攻击面卡片与图例库
const C = Math.sqrt(3) / 2
const round = (n: number) => Math.round(n * 100) / 100

export function iso(a: number, b: number, z = 0): [number, number] {
  return [round((a - b) * C), round((a + b) / 2 - z)]
}

const points = (list: [number, number, number][]) =>
  list.map(([a, b, z]) => iso(a, b, z).join(',')).join(' ')

// 生成覆盖任意矩形视口的 30° 等轴网格线（x ± √3·y = c），供节点周围径向遮罩显影
export function isoGridLines(minX: number, maxX: number, minY: number, maxY: number, step = 56): string {
  const s3 = Math.sqrt(3)
  const period = step * 2
  const segs: string[] = []

  // 线族 1: x + √3·y = c
  const c1Min = Math.floor((minX + s3 * minY) / period) - 1
  const c1Max = Math.ceil((maxX + s3 * maxY) / period) + 1
  for (let k = c1Min; k <= c1Max; k++) {
    const c = k * period
    const pts: [number, number][] = []
    const yAtMinX = (c - minX) / s3
    if (yAtMinX >= minY && yAtMinX <= maxY) pts.push([minX, yAtMinX])
    const yAtMaxX = (c - maxX) / s3
    if (yAtMaxX >= minY && yAtMaxX <= maxY) pts.push([maxX, yAtMaxX])
    const xAtMinY = c - s3 * minY
    if (xAtMinY > minX && xAtMinY < maxX) pts.push([xAtMinY, minY])
    const xAtMaxY = c - s3 * maxY
    if (xAtMaxY > minX && xAtMaxY < maxX) pts.push([xAtMaxY, maxY])
    if (pts.length >= 2) {
      segs.push(`M${round(pts[0][0])} ${round(pts[0][1])}L${round(pts[1][0])} ${round(pts[1][1])}`)
    }
  }

  // 线族 2: x - √3·y = c
  const c2Min = Math.floor((minX - s3 * maxY) / period) - 1
  const c2Max = Math.ceil((maxX - s3 * minY) / period) + 1
  for (let k = c2Min; k <= c2Max; k++) {
    const c = k * period
    const pts: [number, number][] = []
    const yAtMinX = (minX - c) / s3
    if (yAtMinX >= minY && yAtMinX <= maxY) pts.push([minX, yAtMinX])
    const yAtMaxX = (maxX - c) / s3
    if (yAtMaxX >= minY && yAtMaxX <= maxY) pts.push([maxX, yAtMaxX])
    const xAtMinY = c + s3 * minY
    if (xAtMinY > minX && xAtMinY < maxX) pts.push([xAtMinY, minY])
    const xAtMaxY = c + s3 * maxY
    if (xAtMaxY > minX && xAtMaxY < maxX) pts.push([xAtMaxY, maxY])
    if (pts.length >= 2) {
      segs.push(`M${round(pts[0][0])} ${round(pts[0][1])}L${round(pts[1][0])} ${round(pts[1][1])}`)
    }
  }

  return segs.join('')
}

// 每个设备实例自带独立光泽与接触阴影渐变，不依赖外部共享 <defs>
const Sheen = createContext<string | undefined>(undefined)

function SheenPoly({ list }: { list: [number, number, number][] }) {
  const id = useContext(Sheen)
  if (!id) return null
  return <polygon className="dv-sheen" points={points(list)} fill={`url(#${id})`} />
}

export interface Volume {
  a: number
  b: number
  ca: number
  cb: number
  z0: number
  z1: number
}

export const volume = (
  a: number,
  b: number,
  z0: number,
  z1: number,
  ca = 0,
  cb = 0,
): Volume => ({ a, b, z0, z1, ca, cb })

// 将平面元素投影到立方体的顶面、右前侧面或左前侧面
export function onFace(g: Volume, side: 'top' | 'right' | 'left') {
  const [x, y] =
    side === 'top'
      ? iso(g.ca, g.cb, g.z1)
      : side === 'right'
        ? iso(g.ca + g.a, g.cb, g.z1)
        : iso(g.ca, g.cb + g.b, g.z1)
  const m =
    side === 'top' ? [C, -0.5, C, 0.5] : side === 'right' ? [C, -0.5, 0, 1] : [C, 0.5, 0, 1]
  return 'matrix(' + [...m.map(round), x, y].join(' ') + ')'
}

export function Solid({
  g,
  className = '',
  top = '',
}: {
  g: Volume
  className?: string
  top?: string
}) {
  const a0 = g.ca - g.a
  const a1 = g.ca + g.a
  const b0 = g.cb - g.b
  const b1 = g.cb + g.b
  return (
    <g className={'dv-solid ' + className}>
      <polygon
        className="dv-l"
        points={points([
          [a0, b1, g.z0],
          [a1, b1, g.z0],
          [a1, b1, g.z1],
          [a0, b1, g.z1],
        ])}
      />
      <polygon
        className="dv-r"
        points={points([
          [a1, b1, g.z0],
          [a1, b0, g.z0],
          [a1, b0, g.z1],
          [a1, b1, g.z1],
        ])}
      />
      <polygon
        className={'dv-t ' + top}
        points={points([
          [a0, b0, g.z1],
          [a1, b0, g.z1],
          [a1, b1, g.z1],
          [a0, b1, g.z1],
        ])}
      />
      <SheenPoly
        list={[
          [a0, b0, g.z1],
          [a1, b0, g.z1],
          [a1, b1, g.z1],
          [a0, b1, g.z1],
        ]}
      />
      <polyline
        className="dv-hl"
        points={points([
          [a0, b1, g.z1],
          [a1, b1, g.z1],
          [a1, b0, g.z1],
        ])}
      />
    </g>
  )
}

function Cylinder({
  r,
  z0,
  z1,
  bands = [],
  top = '',
}: {
  r: number
  z0: number
  z1: number
  bands?: number[]
  top?: string
}) {
  const rx = round(r * 1.2247)
  const ry = round(r * 0.7071)
  const t = -z1
  const b = -z0
  return (
    <g className="dv-solid">
      <path
        className="dv-l dv-fill-only"
        d={`M${-rx} ${t}V${b}A${rx} ${ry} 0 0 0 0 ${b + ry}V${t + ry}A${rx} ${ry} 0 0 1 ${-rx} ${t}Z`}
      />
      <path
        className="dv-r dv-fill-only"
        d={`M0 ${t + ry}V${b + ry}A${rx} ${ry} 0 0 0 ${rx} ${b}V${t}A${rx} ${ry} 0 0 1 0 ${t + ry}Z`}
      />
      {bands.map(z => (
        <path
          key={z}
          className="dv-seam"
          d={`M${-rx} ${-z}A${rx} ${ry} 0 0 0 ${rx} ${-z}`}
        />
      ))}
      <path
        className="dv-outline"
        d={`M${-rx} ${t}V${b}A${rx} ${ry} 0 0 0 ${rx} ${b}V${t}`}
      />
      <ellipse className={'dv-t ' + top} cy={t} rx={rx} ry={ry} />
      <path
        className="dv-hl"
        d={`M${-rx} ${t}A${rx} ${ry} 0 0 0 ${rx} ${t}`}
      />
    </g>
  )
}

function Prism({
  r,
  z0,
  z1,
  sides = 6,
  ca = 0,
  cb = 0,
  top = '',
}: {
  r: number
  z0: number
  z1: number
  sides?: number
  ca?: number
  cb?: number
  top?: string
}) {
  const verts = Array.from({ length: sides }, (_, i) => {
    const t = (i / sides) * Math.PI * 2
    return [ca + Math.cos(t) * r, cb + Math.sin(t) * r] as [number, number]
  })
  const faces = verts
    .map((v, i) => {
      const w = verts[(i + 1) % sides]
      const nx = (v[0] + w[0]) / 2 - ca
      const ny = (v[1] + w[1]) / 2 - cb
      return { v, w, depth: nx + ny, right: nx > ny }
    })
    .sort((x, y) => x.depth - y.depth)
  return (
    <g className="dv-solid">
      {faces.map((f, i) => (
        <polygon
          key={i}
          className={f.right ? 'dv-r' : 'dv-l'}
          points={points([
            [f.v[0], f.v[1], z0],
            [f.w[0], f.w[1], z0],
            [f.w[0], f.w[1], z1],
            [f.v[0], f.v[1], z1],
          ])}
        />
      ))}
      <polygon
        className={'dv-t ' + top}
        points={points(verts.map(([a, b]) => [a, b, z1] as [number, number, number]))}
      />
      <SheenPoly list={verts.map(([a, b]) => [a, b, z1] as [number, number, number])} />
      <polyline
        className="dv-hl"
        points={points(
          faces
            .filter(f => f.depth > 0)
            .flatMap(f => [
              [f.v[0], f.v[1], z1] as [number, number, number],
              [f.w[0], f.w[1], z1] as [number, number, number],
            ]),
        )}
      />
    </g>
  )
}

const Slits = ({ from, to, y0, y1, step = 3 }: Record<string, number>) => (
  <path
    className="dv-slit"
    d={Array.from(
      { length: Math.floor((to - from) / step) + 1 },
      (_, i) => `M${from + i * step} ${y0}V${y1}`,
    ).join('')}
  />
)

const Rows = ({ x0, x1, ys }: { x0: number; x1: number; ys: number[] }) => (
  <path className="dv-slit" d={ys.map(y => `M${x0} ${y}H${x1}`).join('')} />
)

const Ports = ({ x, y, n, gap = 5 }: Record<string, number>) => (
  <>
    {Array.from({ length: n }, (_, i) => (
      <rect
        key={i}
        x={x + i * gap}
        y={y}
        width={gap - 1.4}
        height={2.8}
        className="dv-ink"
      />
    ))}
  </>
)

const Led = ({ x, y, r = 1.3 }: Record<string, number>) => (
  <circle cx={x} cy={y} r={r} className="dv-led" />
)

// OpenXDR 盾牌 X 菱形徽标（与 public/favicon.svg 同源），印在平台核心与流量探针顶面
export function BrandGlyph({ size }: { size: number }) {
  const s = size / 64
  return (
    <g transform={`translate(${round(-32 * s)} ${round(-32 * s)}) scale(${round(s)})`}>
      <path d="M32 3 58 13v19c0 14-11 24-26 30C17 56 6 46 6 32V13L32 3Z" className="dv-brand-main" />
      <path d="m19 19 26 26m0-26L19 45" className="dv-brand-cross" />
      <path d="m32 25 7 7-7 7-7-7 7-7Z" className="dv-brand-accent" />
    </g>
  )
}

function Server({ h, children }: { h: number; children?: ReactNode }) {
  const g = volume(18, 18, 0, h)
  return (
    <>
      <Solid g={g} />
      <g transform={onFace(g, 'left')}>
        <Rows x0={-14} x1={14} ys={[5, 10, 15, 20, 25].filter(y => y < h - 3)} />
      </g>
      <g transform={onFace(g, 'top')}>
        <rect x={-13} y={-13} width={26} height={26} className="dv-inset" />
      </g>
      <g transform={onFace(g, 'right')}>{children}</g>
    </>
  )
}

function Laptop({
  a,
  b,
  h,
  glass,
  children,
}: {
  a: number
  b: number
  h: number
  glass: string
  children?: ReactNode
}) {
  const base = volume(a, b, 0, 3)
  const screen = volume(1.5, b, 3, h, -a + 1.5)
  return (
    <>
      <Solid g={base} />
      <g transform={onFace(base, 'top')}>
        <path
          className="dv-slit"
          d={`M${-a + 6} ${-b + 3}V${b - 3}M${-a + 10} ${-b + 3}V${b - 3}M${-a + 14} ${-b + 3}V${b - 3}`}
        />
      </g>
      <Solid g={screen} />
      <g transform={onFace(screen, 'right')}>
        <rect
          x={-b + 2}
          y={2}
          width={b * 2 - 4}
          height={h - 3 - 5}
          className={glass}
        />
        {children}
      </g>
    </>
  )
}

const shieldPath = (r: number) =>
  `M0 ${-r}L${round(r * 0.82)} ${round(-r * 0.5)}V${round(r * 0.12)}` +
  `C${round(r * 0.82)} ${round(r * 0.62)} ${round(r * 0.42)} ${round(r * 0.86)} 0 ${r}` +
  `C${round(-r * 0.42)} ${round(r * 0.86)} ${round(-r * 0.82)} ${round(r * 0.62)} ${round(-r * 0.82)} ${round(r * 0.12)}` +
  `V${round(-r * 0.5)}Z`

const hexPoints = (cx: number, cy: number, r: number) =>
  Array.from({ length: 6 }, (_, i) => {
    const t = (i / 6) * Math.PI * 2 - Math.PI / 2
    return round(cx + Math.cos(t) * r) + ',' + round(cy + Math.sin(t) * r)
  }).join(' ')

const gearPoints = (r: number, teeth = 8) =>
  Array.from({ length: teeth * 4 }, (_, i) => {
    const t = (i / (teeth * 4)) * Math.PI * 2
    const rr = i % 4 < 2 ? r : r * 0.74
    return round(Math.cos(t) * rr) + ',' + round(Math.sin(t) * rr)
  }).join(' ')

const Signal = ({ y, n = 3, r = 4, gap = 4.5 }: Record<string, number>) => (
  <path
    className="dv-a-wire"
    transform={`translate(0 ${y})`}
    d={Array.from({ length: n }, (_, i) => {
      const rr = r + i * gap
      return `M${-rr} 0A${rr} ${rr} 0 0 1 ${rr} 0`
    }).join('')}
  />
)

const Person = ({ y = 0, s = 1 }: { y?: number; s?: number }) => (
  <g transform={`translate(0 ${y}) scale(${s})`}>
    <circle cy={-3.5} r={2.8} className="dv-a" />
    <path className="dv-a" d="M-5.5 5C-5 0.5 -2.6 -0.5 0 -0.5C2.6 -0.5 5 0.5 5.5 5Z" />
  </g>
)

const Eye = ({ r = 10 }: { r?: number }) => (
  <>
    <path
      className="dv-a-line"
      d={`M${-r} 0C${-r * 0.55} ${-r * 0.62} ${r * 0.55} ${-r * 0.62} ${r} 0C${r * 0.55} ${r * 0.62} ${-r * 0.55} ${r * 0.62} ${-r} 0Z`}
    />
    <circle r={r * 0.27} className="dv-a" />
  </>
)

const Magnifier = ({ r = 6, x = 0, y = 0 }: Record<string, number>) => (
  <g transform={`translate(${x} ${y})`}>
    <circle r={r} className="dv-a-line" />
    <path className="dv-a-line" d={`M${round(r * 0.7)} ${round(r * 0.7)}L${round(r * 1.7)} ${round(r * 1.7)}`} />
  </g>
)

const Waveform = ({ x0, x1, y }: Record<string, number>) => (
  <path
    className="dv-a-line"
    d={`M${x0} ${y}H${x0 + 3}L${x0 + 5} ${y - 4}L${x0 + 8} ${y + 5}L${x0 + 11} ${y - 6}L${x0 + 14} ${y + 3}L${x0 + 16} ${y}H${x1}`}
  />
)

const Bricks = ({ w, rows }: { w: number; rows: number[] }) => (
  <path
    className="dv-seam"
    d={
      rows.map(y => `M${-w} ${y}H${w}`).join('') +
      rows
        .map((y, row) =>
          Array.from({ length: 4 }, (_, i) => {
            const x = round(-w + (i + (row % 2 ? 0.5 : 0.25)) * ((w * 2) / 4))
            return `M${x} ${y}v6`
          }).join(''),
        )
        .join('')
    }
  />
)

function BrandDecal({
  slug,
  size = 12,
  x = 0,
  y = 0,
}: {
  slug: DecalSlug
  size?: number
  x?: number
  y?: number
}) {
  const logo = brandDecals[slug]
  const k = Math.round((size / 24) * 1000) / 1000
  return (
    <path
      d={logo.path}
      className="brand-logo dv-decal"
      data-contrast={logo.contrast}
      style={{ ['--brand-logo-color' as string]: '#' + logo.hex }}
      transform={`translate(${round(x - size / 2)} ${round(y - size / 2)}) scale(${k})`}
    />
  )
}

function TechTile({ slug, h = 22 }: { slug: DecalSlug; h?: number }) {
  const g = volume(18, 18, 0, h)
  return (
    <>
      <Solid g={g} />
      <g transform={onFace(g, 'left')}>
        <Slits from={-13} to={13} y0={4} y1={h - 4} step={4} />
      </g>
      <g transform={onFace(g, 'right')}>
        <rect x={-15} y={3} width={30} height={h - 7} className="dv-badge" />
        <BrandDecal slug={slug} size={h - 10} y={round((3 + h - 4) / 2)} />
      </g>
      <g transform={onFace(g, 'top')}>
        <path className="dv-a-line" d="M-10 0H10" />
        <circle cx={13} cy={0} r={1.4} className="dv-a" />
      </g>
    </>
  )
}

function Gateway({
  children,
  decal,
}: {
  children?: ReactNode
  decal?: DecalSlug
}) {
  const g = volume(18, 18, 0, 22)
  return (
    <>
      <Solid g={g} />
      <g transform={onFace(g, 'left')}>
        <Slits from={-13} to={13} y0={4} y1={18} step={4} />
      </g>
      <g transform={onFace(g, 'right')}>
        {decal ? (
          <>
            <rect x={-15} y={3} width={30} height={12} className="dv-badge" />
            <BrandDecal slug={decal} size={11} y={9} />
            <Led x={13} y={18} r={1.1} />
          </>
        ) : (
          <>
            <Ports x={-13} y={13} n={4} />
            <Led x={11} y={5} />
          </>
        )}
      </g>
      <g transform={onFace(g, 'top')}>{children}</g>
    </>
  )
}

const icons: Record<DeviceKind, () => ReactNode> = {
  edge: () => {
    const g = volume(20, 20, 0, 14)
    return (
      <>
        <Solid g={g} />
        <g transform={onFace(g, 'left')}>
          <Slits from={-15} to={9} y0={4} y1={10} />
        </g>
        <g transform={onFace(g, 'right')}>
          <rect x={-16} y={3.5} width={20} height={2.2} className="dv-a" />
          <Ports x={-16} y={8} n={4} />
          <Led x={13} y={5} />
          <Led x={13} y={9.5} />
        </g>
        <g transform={onFace(g, 'top')}>
          <BrandGlyph size={23} />
        </g>
      </>
    )
  },
  core: () => {
    const g = volume(15, 15, 0, 35)
    return (
      <>
        <Solid g={g} />
        <g transform={onFace(g, 'right')}>
          {[4, 12, 20, 28].map(y => (
            <g key={y}>
              <rect x={-11} y={y} width={18} height={5} className="dv-unit" />
              <Led x={10} y={y + 2.5} r={1.1} />
            </g>
          ))}
        </g>
        <g transform={onFace(g, 'left')}>
          <Slits from={-11} to={11} y0={4} y1={31} step={4} />
        </g>
        <g transform={onFace(g, 'top')}>
          <BrandGlyph size={19} />
        </g>
      </>
    )
  },
  firewall: () => {
    const g = volume(18, 18, 0, 26)
    const bricks = (w: number) =>
      [6.5, 13, 19.5].map(y => `M${-w} ${y}H${w}`).join('') +
      [0, 1, 2, 3]
        .map(row =>
          Array.from({ length: 4 }, (_, i) => {
            const x = -w + (i + (row % 2 ? 0.5 : 0.25)) * ((w * 2) / 4)
            return `M${round(x)} ${row * 6.5}v6.5`
          }).join(''),
        )
        .join('')
    return (
      <>
        <Solid g={g} />
        <g transform={onFace(g, 'left')}>
          <path className="dv-seam" d={bricks(18)} />
        </g>
        <g transform={onFace(g, 'right')}>
          <path className="dv-seam" d={bricks(18)} />
        </g>
        <g transform={onFace(g, 'top')}>
          <path
            className="dv-a-soft"
            d="M0 -11L9 -7V0C9 6 4 9.5 0 11.5C-4 9.5 -9 6 -9 0V-7Z"
          />
        </g>
      </>
    )
  },
  tap: () => {
    const g = volume(10, 10, 0, 7)
    return (
      <>
        <Solid g={g} />
        <g transform={onFace(g, 'top')}>
          <path className="dv-a-line" d="M-8 0H-1M-1 0L6 -5M-1 0L6 5" />
          <circle r={1.8} className="dv-a" cx={-1} />
        </g>
        <g transform={onFace(g, 'right')}>
          <Led x={5} y={3.5} r={1.1} />
        </g>
      </>
    )
  },
  gateway: () => (
    <Gateway>
      <path
        className="dv-a-line"
        d="M-9 -4H8M4 -8L8 -4L4 0M9 5H-8M-4 1L-8 5L-4 9"
      />
    </Gateway>
  ),
  nginx: () => <Gateway decal="nginx" />,
  apache: () => <Gateway decal="apache" />,
  loadbalancer: () => {
    const g = volume(20, 16, 0, 14)
    return (
      <>
        <Solid g={g} />
        <g transform={onFace(g, 'left')}>
          <Ports x={-16} y={5} n={6} />
        </g>
        <g transform={onFace(g, 'right')}>
          <Led x={9} y={5} />
        </g>
        <g transform={onFace(g, 'top')}>
          <path
            className="dv-a-line"
            d="M-13 0H-4M-4 0L9 -8M-4 0H10M-4 0L9 8"
          />
          <circle cx={-4} r={2} className="dv-a" />
        </g>
      </>
    )
  },
  router: () => {
    const top = volume(17, 17, 0, 13)
    return (
      <>
        <Cylinder r={17} z0={0} z1={13} bands={[5]} />
        <g transform={onFace(top, 'top')}>
          <path
            className="dv-a-line"
            d="M3 0H11M8 -3L11 0L8 3M-11 0H-3M-6 -3L-3 0L-6 3M0 3V11M-3 8L0 11L3 8M0 -11V-3M-3 -6L0 -3L3 -6"
          />
        </g>
      </>
    )
  },
  switch: () => {
    const g = volume(22, 14, 0, 10)
    return (
      <>
        <Solid g={g} />
        <g transform={onFace(g, 'left')}>
          <Ports x={-19} y={3.5} n={7} />
          <Led x={18} y={5} r={1.1} />
        </g>
        <g transform={onFace(g, 'top')}>
          <path
            className="dv-a-line"
            d="M-12 -4H10M7 -7L10 -4L7 -1M12 4H-10M-7 1L-10 4L-7 7"
          />
        </g>
      </>
    )
  },
  dns: () => {
    const g = volume(14, 14, 0, 30)
    return (
      <>
        <Solid g={g} />
        <g transform={onFace(g, 'right')}>
          <text x={0} y={11} textAnchor="middle" className="dv-label">
            DNS
          </text>
          <Rows x0={-9} x1={9} ys={[17, 21, 25]} />
        </g>
        <g transform={onFace(g, 'left')}>
          <Slits from={-9} to={9} y0={4} y1={26} step={4.5} />
        </g>
        <g transform={onFace(g, 'top')}>
          <circle r={6.5} className="dv-a-line" />
          <path className="dv-a-line" d="M-6.5 0H6.5M0 -6.5V6.5" />
        </g>
      </>
    )
  },
  internet: () => (
    <>
      <Solid g={volume(15, 15, 0, 5)} />
      <Solid g={volume(2, 2, 5, 9)} />
      <g transform="translate(0 -25) rotate(-16)">
        <circle r={16} className="dv-t dv-sphere" />
        <path className="dv-shade" d="M0 -16A16 16 0 0 1 0 16A8 16 0 0 0 0 -16Z" />
        <g className="dv-a-wire">
          <ellipse rx={7.5} ry={16} />
          <path d="M0 -16V16" />
          <ellipse rx={16} ry={4.6} />
          <ellipse cy={-8.5} rx={13.5} ry={3.4} />
          <ellipse cy={8.5} rx={13.5} ry={3.4} />
        </g>
        <circle r={16} className="dv-outline" />
      </g>
    </>
  ),
  cloud: () => {
    const shape =
      'M-20 -12A7 7 0 0 1 -14 -25A10 10 0 0 1 4 -31A9 9 0 0 1 19 -21A6 6 0 0 1 18 -12Z'
    return (
      <>
        <Solid g={volume(18, 18, 0, 4)} />
        <path d={shape} transform="translate(0 4)" className="dv-r" />
        <path d={shape} className="dv-t" />
        <path className="dv-a-line" d="M-6 -16H8M-2 -21H10" />
      </>
    )
  },
  client: () => (
    <Laptop a={16} b={12} h={24} glass="dv-glass">
      <path className="dv-a-line" d="M-7 7H5M-7 11H8M-7 15H2" />
    </Laptop>
  ),
  mobile: () => {
    const g = volume(3, 9, 0, 26)
    return (
      <>
        <Solid g={g} />
        <g transform={onFace(g, 'right')}>
          <rect x={-7} y={3} width={14} height={19} className="dv-glass" />
          <path className="dv-a-line" d="M-4 8H4M-4 12H2M-4 16H4" />
          <circle cy={24} r={0.9} className="dv-ink" />
        </g>
      </>
    )
  },
  attacker: () => (
    <Laptop a={14} b={11} h={21} glass="dv-glass-threat">
      <circle cy={7.5} r={2.6} className="dv-glass" />
      <path className="dv-glass" d="M-5.5 14C-5 10.5 -2.5 9.5 0 9.5C2.5 9.5 5 10.5 5.5 14Z" />
    </Laptop>
  ),
  web: () => (
    <Server h={30}>
      <rect x={-14} y={4} width={28} height={21} className="dv-glass" />
      <path className="dv-chrome" d="M-14 8.5H14" />
      <circle cx={-11.5} cy={6.3} r={0.8} className="dv-a" />
      <circle cx={-9} cy={6.3} r={0.8} className="dv-a" />
      <rect x={-11} y={11.5} width={10} height={3} className="dv-a" />
      <path className="dv-a-line" d="M-11 18.5H9M-11 21.5H4" />
    </Server>
  ),
  api: () => (
    <Server h={30}>
      <path
        className="dv-a-line"
        d="M-4 5C-8 5 -7 9 -7 12C-7 14 -8 15 -10 15C-8 15 -7 16 -7 18C-7 21 -8 25 -4 25M4 5C8 5 7 9 7 12C7 14 8 15 10 15C8 15 7 16 7 18C7 21 8 25 4 25"
      />
      <circle cx={-2} cy={15} r={1} className="dv-a" />
      <circle cx={2} cy={15} r={1} className="dv-a" />
    </Server>
  ),
  app: () => {
    const g = volume(16, 16, 0, 34)
    return (
      <>
        <Solid g={g} />
        <g transform={onFace(g, 'right')}>
          {[4, 11, 18, 25].map(y => (
            <g key={y}>
              <rect x={-12} y={y} width={19} height={5} className="dv-unit" />
              <Led x={10} y={y + 2.5} r={1.1} />
            </g>
          ))}
        </g>
        <g transform={onFace(g, 'left')}>
          <Slits from={-12} to={12} y0={4} y1={30} step={4} />
        </g>
      </>
    )
  },
  container: () => {
    const crate = (g: Volume, accent = false) => (
      <>
        <Solid g={g} top={accent ? 'dv-a-face' : ''} />
        <g transform={onFace(g, 'right')}>
          <Slits from={-6} to={6} y0={2} y1={g.z1 - g.z0 - 2} step={3} />
        </g>
        <g transform={onFace(g, 'left')}>
          <Slits from={-15} to={15} y0={2} y1={g.z1 - g.z0 - 2} step={3.75} />
        </g>
      </>
    )
    return (
      <>
        {crate(volume(18, 8, 0, 12, 0, -9))}
        {crate(volume(18, 8, 0, 12, 0, 9))}
        {crate(volume(18, 8, 12, 24), true)}
      </>
    )
  },
  kubernetes: () => {
    const g = volume(18, 18, 0, 18)
    const wheel = Array.from({ length: 7 }, (_, i) => {
      const t = (i / 7) * Math.PI * 2 - Math.PI / 2
      return [round(Math.cos(t) * 10), round(Math.sin(t) * 10)]
    })
    return (
      <>
        <Solid g={g} />
        <g transform={onFace(g, 'left')}>
          <Slits from={-14} to={14} y0={4} y1={14} step={4} />
        </g>
        <g transform={onFace(g, 'right')}>
          <Led x={11} y={5} />
        </g>
        <g transform={onFace(g, 'top')}>
          <polygon className="dv-a-line" points={wheel.map(p => p.join(',')).join(' ')} />
          <path
            className="dv-a-line"
            d={wheel.map(([x, y]) => `M0 0L${round(x * 0.7)} ${round(y * 0.7)}`).join('')}
          />
          <circle r={2.6} className="dv-a" />
        </g>
      </>
    )
  },
  database: () => (
    <>
      <Cylinder r={16} z0={0} z1={30} bands={[10, 20]} />
      <ellipse cy={-30} rx={10} ry={5.8} className="dv-a-line" />
      <Led x={12} y={2} />
    </>
  ),
  cache: () => (
    <>
      <Cylinder r={16} z0={0} z1={18} bands={[9]} />
      <path className="dv-a" d="M1.5 -5L-3.5 2.5H0L-2 9.5L4.5 0.5H1L3.5 -5Z" />
      <ellipse cy={-18} rx={10} ry={5.8} className="dv-a-line" />
    </>
  ),
  queue: () => {
    const g = volume(24, 12, 0, 12)
    return (
      <>
        <Solid g={g} />
        <g transform={onFace(g, 'left')}>
          <Slits from={-20} to={20} y0={4} y1={8} step={5} />
        </g>
        {[-15, -5, 5, 15].map(ca => (
          <Solid key={ca} g={volume(3.5, 8, 12, 18, ca)} top="dv-a-face" />
        ))}
      </>
    )
  },
  storage: () => (
    <>
      <g transform="translate(0 0)">
        <Cylinder r={16} z0={0} z1={7} />
      </g>
      <g transform="translate(0 -9)">
        <Cylinder r={16} z0={0} z1={7} />
      </g>
      <g transform="translate(0 -18)">
        <Cylinder r={16} z0={0} z1={7} top="dv-a-face" />
      </g>
      <Led x={13} y={-1} r={1.1} />
      <Led x={13} y={-10} r={1.1} />
    </>
  ),
  evidence: () => {
    const g = volume(18, 18, 0, 16)
    return (
      <>
        <Solid g={g} />
        <g transform={onFace(g, 'right')}>
          <rect x={-14} y={5} width={18} height={3} className="dv-ink" />
          <Led x={10} y={6.5} />
        </g>
        <g transform={onFace(g, 'left')}>
          <Slits from={-13} to={13} y0={4} y1={12} step={4} />
        </g>
        <g transform={onFace(g, 'top')}>
          <path
            className="dv-a-line"
            d="M-12 0H-7L-5 -5L-2 6L1 -8L4 4L6 0H12"
          />
        </g>
      </>
    )
  },
  monitor: () => {
    const screen = volume(1.5, 16, 10, 32, -3.5)
    return (
      <>
        <Solid g={volume(9, 7, 0, 2)} />
        <Solid g={volume(1.5, 1.5, 2, 10, -2)} />
        <Solid g={screen} />
        <g transform={onFace(screen, 'right')}>
          <rect x={-13} y={2} width={26} height={17} className="dv-glass" />
          <path className="dv-a-line" d="M-10 15L-6 10L-2 13L3 6L7 9L10 4" />
        </g>
      </>
    )
  },
  waf: () => {
    const g = volume(20, 14, 0, 18)
    return (
      <>
        <Solid g={g} />
        <g transform={onFace(g, 'left')}>
          <Bricks w={20} rows={[6, 12]} />
        </g>
        <g transform={onFace(g, 'right')}>
          <Ports x={-10} y={12} n={3} />
          <Led x={9} y={5} />
        </g>
        <g transform={onFace(g, 'top')}>
          <path className="dv-a-soft" d={shieldPath(11)} />
          <path className="dv-a-line" d="M-4.5 0L-1 3.5L5 -4" />
        </g>
      </>
    )
  },
  ids: () => {
    const g = volume(20, 16, 0, 12)
    return (
      <>
        <Solid g={g} />
        <g transform={onFace(g, 'left')}>
          <Waveform x0={-17} x1={17} y={6} />
        </g>
        <g transform={onFace(g, 'right')}>
          <Led x={11} y={5} />
        </g>
        <g transform={onFace(g, 'top')}>
          <Eye r={11} />
        </g>
      </>
    )
  },
  honeypot: () => {
    const pot = volume(15, 15, 0, 16)
    return (
      <>
        <Cylinder r={15} z0={0} z1={16} />
        <Cylinder r={17.5} z0={16} z1={20} top="dv-a-face" />
        <g transform={onFace(pot, 'top')}>
          <polygon className="dv-a-line" points={hexPoints(-5, -3, 4)} />
          <polygon className="dv-a-line" points={hexPoints(5, -3, 4)} />
          <polygon className="dv-a-line" points={hexPoints(0, 5, 4)} />
        </g>
        <Led x={12} y={-6} />
      </>
    )
  },
  sandbox: () => (
    <>
      <Solid g={volume(18, 18, 0, 3)} />
      <Solid g={volume(18, 1.5, 3, 15, 0, -16.5)} />
      <Solid g={volume(1.5, 18, 3, 15, -16.5, 0)} />
      <Solid g={volume(8, 8, 3, 14, 2, 2)} top="dv-a-face" />
      <Solid g={volume(18, 1.5, 3, 7, 0, 16.5)} />
      <Solid g={volume(1.5, 18, 3, 7, 16.5, 0)} />
    </>
  ),
  bastion: () => {
    const g = volume(14, 14, 0, 30)
    return (
      <>
        <Solid g={g} />
        <g transform={onFace(g, 'right')}>
          <path className="dv-glass" d="M-6 28V17A6 6 0 0 1 6 17V28Z" />
          <Led x={0} y={12} />
        </g>
        <g transform={onFace(g, 'left')}>
          <Slits from={-10} to={10} y0={4} y1={26} step={5} />
        </g>
        <g transform={onFace(g, 'top')}>
          <circle cx={-3} cy={-2} r={4} className="dv-a-line" />
          <path className="dv-a-line" d="M0 1L7 8M4 5L6 3M6 7L8 5" />
        </g>
      </>
    )
  },
  scanner: () => {
    const top = volume(18, 18, 0, 8)
    return (
      <>
        <Cylinder r={18} z0={0} z1={8} />
        <g transform={onFace(top, 'top')}>
          <circle r={12} className="dv-inset" />
          <circle r={6} className="dv-inset" />
          <path className="dv-a-soft" d="M0 0L12 0A12 12 0 0 0 6 -10.4Z" />
          <path className="dv-a-line" d="M0 0L12 0" />
          <circle r={1.8} className="dv-a" />
        </g>
      </>
    )
  },
  edr: () => (
    <Laptop a={15} b={11} h={22} glass="dv-glass">
      <g transform="translate(0 10)">
        <path className="dv-a-soft" d={shieldPath(7)} />
        <path className="dv-a-line" d="M-3 0L-0.5 2.5L3.5 -2.5" />
      </g>
    </Laptop>
  ),
  iam: () => {
    const card = volume(1.5, 11, 6, 26, -3)
    return (
      <>
        <Solid g={volume(10, 8, 0, 3)} />
        <Solid g={volume(1.5, 1.5, 3, 6, -3)} />
        <Solid g={card} />
        <g transform={onFace(card, 'right')}>
          <rect x={-9} y={2} width={18} height={16} className="dv-glass" />
          <Person y={9} s={0.95} />
          <path className="dv-a-line" d="M-6 15H6" />
        </g>
      </>
    )
  },
  keyvault: () => {
    const g = volume(17, 17, 0, 20)
    return (
      <>
        <Solid g={g} />
        <g transform={onFace(g, 'right')}>
          <circle cx={-2} cy={10} r={6} className="dv-inset" />
          <path className="dv-a-line" d="M-2 4V6M-2 14V16M-8 10H-6M2 10H4" />
          <circle cx={-2} cy={10} r={1.6} className="dv-a" />
          <rect x={8} y={7} width={3} height={7} className="dv-ink" />
        </g>
        <g transform={onFace(g, 'left')}>
          <Rows x0={-13} x1={13} ys={[4, 16]} />
        </g>
        <g transform={onFace(g, 'top')}>
          <path className="dv-a-line" d="M-8 0H8M-8 -4V4M8 -4V4" />
        </g>
      </>
    )
  },
  pki: () => {
    const sheet = volume(1.5, 13, 4, 26, -2)
    return (
      <>
        <Solid g={volume(12, 10, 0, 4)} />
        <Solid g={sheet} />
        <g transform={onFace(sheet, 'right')}>
          <rect x={-11} y={2} width={22} height={18} className="dv-glass" />
          <path className="dv-a-line" d="M-7 6H7M-7 9.5H4M-7 13H2" />
          <circle cx={5} cy={14} r={3.4} className="dv-a" />
          <path className="dv-a" d="M3 16.5L2 21L5 19.2L8 21L7 16.5Z" />
        </g>
      </>
    )
  },
  apigateway: () => {
    const g = volume(18, 18, 0, 22)
    return (
      <>
        <Solid g={g} />
        <g transform={onFace(g, 'left')}>
          <Slits from={-13} to={13} y0={4} y1={18} step={4} />
        </g>
        <g transform={onFace(g, 'right')}>
          <path
            className="dv-a-line"
            d="M-4 4C-7 4 -6 7 -6 9C-6 10.5 -7 11 -8.5 11C-7 11 -6 11.5 -6 13C-6 15 -7 18 -4 18M4 4C7 4 6 7 6 9C6 10.5 7 11 8.5 11C7 11 6 11.5 6 13C6 15 7 18 4 18"
          />
          <Led x={0} y={11} r={1.1} />
        </g>
        <g transform={onFace(g, 'top')}>
          <path className="dv-a-line" d="M-12 0H10M6 -4L10 0L6 4" />
          <circle cx={-12} r={2} className="dv-a" />
        </g>
      </>
    )
  },
  cdn: () => {
    const shape =
      'M-16 -24A6 6 0 0 1 -10 -34A9 9 0 0 1 4 -38A8 8 0 0 1 16 -29A5.5 5.5 0 0 1 15 -24Z'
    const nodes: [number, number][] = [
      [-13, 13],
      [0, 0],
      [13, -13],
    ]
    return (
      <>
        <Solid g={volume(22, 22, 0, 3)} />
        <path d={shape} transform="translate(0 3)" className="dv-r" />
        <path d={shape} className="dv-t" />
        <path
          className="dv-a-line"
          d="M-22.5 -11L-10 -24M0 -11V-24M22.5 -11L10 -24"
        />
        {nodes.map(([ca, cb]) => (
          <Solid key={ca} g={volume(4.5, 4.5, 3, 11, ca, cb)} top="dv-a-face" />
        ))}
      </>
    )
  },
  vpn: () => {
    const g = volume(18, 16, 0, 14)
    return (
      <>
        <Solid g={g} />
        <g transform={onFace(g, 'left')}>
          <Ports x={-14} y={5} n={4} />
        </g>
        <g transform={onFace(g, 'right')}>
          <Led x={10} y={5} />
        </g>
        <g transform={onFace(g, 'top')}>
          <path className="dv-a-line" d="M-13 6A13 13 0 0 1 13 6M-8 6A8 8 0 0 1 8 6" />
          <rect x={-4} y={1} width={8} height={7} rx={1} className="dv-a" />
          <path className="dv-a-line" d="M-2.2 1V-1.5A2.2 2.2 0 0 1 2.2 -1.5V1" />
        </g>
      </>
    )
  },
  nat: () => {
    const g = volume(20, 14, 0, 12)
    return (
      <>
        <Solid g={g} />
        <g transform={onFace(g, 'left')}>
          <Rows x0={-16} x1={16} ys={[4, 8]} />
        </g>
        <g transform={onFace(g, 'right')}>
          <Led x={10} y={5} />
        </g>
        <g transform={onFace(g, 'top')}>
          <path className="dv-a-line" d="M-14 -4H12M8 -8L12 -4L8 0M14 5H-12M-8 1L-12 5L-8 9" />
        </g>
      </>
    )
  },
  ingress: () => {
    const g = volume(22, 18, 0, 6)
    return (
      <>
        <Solid g={g} />
        <g transform={onFace(g, 'left')}>
          <Ports x={-18} y={2} n={6} />
        </g>
        <g transform={onFace(g, 'top')}>
          <path className="dv-a-line" d="M-16 -10L-2 0M-16 0H-2M-16 10L-2 0M-2 0H14M10 -4L14 0L10 4" />
          <circle cx={-2} r={2.4} className="dv-a" />
        </g>
      </>
    )
  },
  wifi: () => (
    <>
      <Cylinder r={14} z0={0} z1={6} />
      <Solid g={volume(1.2, 1.2, 6, 13)} />
      <circle cy={-14} r={1.8} className="dv-a" />
      <Signal y={-16} n={3} r={5} gap={5} />
    </>
  ),
  vm: () => (
    <>
      <Solid g={volume(19, 19, 0, 24)} className="dv-ghost" />
      <Solid g={volume(12, 12, 3, 18)} top="dv-a-face" />
      <g transform={onFace(volume(12, 12, 3, 18), 'right')}>
        <Led x={7} y={4} r={1.1} />
        <Rows x0={-8} x1={4} ys={[8, 11]} />
      </g>
    </>
  ),
  baremetal: () => {
    const g = volume(22, 16, 0, 16)
    return (
      <>
        <Solid g={g} />
        <g transform={onFace(g, 'left')}>
          <rect x={-18} y={3} width={11} height={10} className="dv-ink" />
          <rect x={-5} y={3} width={11} height={10} className="dv-ink" />
          <Led x={13} y={5} />
          <Led x={17} y={5} />
        </g>
        <g transform={onFace(g, 'right')}>
          <Slits from={-12} to={12} y0={3} y1={13} step={3} />
        </g>
        <g transform={onFace(g, 'top')}>
          <Slits from={-16} to={16} y0={-10} y1={10} step={4} />
        </g>
      </>
    )
  },
  serverless: () => {
    const r = 17
    const h = 20
    const vertex = (i: number) => {
      const t = (i / 6) * Math.PI * 2
      return [Math.cos(t) * r, Math.sin(t) * r] as [number, number]
    }
    const from = iso(...vertex(1), h)
    const to = iso(...vertex(0), h)
    const length = Math.hypot(to[0] - from[0], to[1] - from[1])
    const face =
      `matrix(${round((to[0] - from[0]) / length)} ${round((to[1] - from[1]) / length)} 0 1 ` +
      `${from[0]} ${from[1]})`
    return (
      <>
        <Prism r={r} z0={0} z1={h} />
        <g transform={face}>
          <g transform={`translate(${round(length / 2)} 10)`}>
            <path className="dv-a-line" d="M-5.5 6.5L2.5 -6.5M-1.5 0L5 6.5" />
          </g>
          <path className="dv-seam" d={`M2 17H${round(length - 2)}`} />
        </g>
        <g transform={onFace(volume(r, r, 0, h), 'top')}>
          <polygon className="dv-inset" points={hexPoints(0, 0, 11)} />
          <circle r={2} className="dv-a" />
        </g>
      </>
    )
  },
  microservice: () => {
    const plate = volume(20, 20, 0, 3)
    const spots: [number, number][] = [
      [-10, -10],
      [10, -10],
      [-10, 10],
      [10, 10],
    ]
    return (
      <>
        <Solid g={plate} />
        <g transform={onFace(plate, 'top')}>
          <path className="dv-a-line" d="M-10 -10H10V10H-10ZM-10 -10L10 10" />
        </g>
        {spots.map(([ca, cb]) => (
          <Solid key={ca + ':' + cb} g={volume(5, 5, 3, 12, ca, cb)} top="dv-a-face" />
        ))}
      </>
    )
  },
  worker: () => {
    const g = volume(17, 17, 0, 20)
    return (
      <>
        <Solid g={g} />
        <g transform={onFace(g, 'left')}>
          <Slits from={-12} to={12} y0={4} y1={16} step={4} />
        </g>
        <g transform={onFace(g, 'right')}>
          <Led x={10} y={5} />
          <Ports x={-12} y={13} n={3} />
        </g>
        <g transform={onFace(g, 'top')}>
          <polygon className="dv-a-soft" points={gearPoints(11)} />
          <circle r={3.4} className="dv-t" />
        </g>
      </>
    )
  },
  static: () => {
    const top = volume(15, 19, 10, 14, 2, -2)
    return (
      <>
        <Solid g={volume(15, 19, 0, 4)} />
        <Solid g={volume(15, 19, 5, 9, 1, -1)} />
        <Solid g={top} top="dv-a-face" />
        <g transform={onFace(top, 'top')}>
          <path className="dv-a-line" d="M-5 -5L-10 0L-5 5M5 -5L10 0L5 5M1.5 -6L-1.5 6" />
        </g>
      </>
    )
  },
  mail: () => {
    const g = volume(18, 16, 0, 14)
    return (
      <>
        <Solid g={g} />
        <g transform={onFace(g, 'left')}>
          <Slits from={-14} to={14} y0={4} y1={10} step={4} />
        </g>
        <g transform={onFace(g, 'right')}>
          <Led x={11} y={5} />
        </g>
        <g transform={onFace(g, 'top')}>
          <rect x={-13} y={-9} width={26} height={18} className="dv-a-soft" />
          <path className="dv-a-line" d="M-13 -9L0 2L13 -9" />
        </g>
      </>
    )
  },
  git: () => {
    const g = volume(17, 17, 0, 20)
    return (
      <>
        <Solid g={g} />
        <g transform={onFace(g, 'left')}>
          <Rows x0={-13} x1={13} ys={[5, 9, 13]} />
        </g>
        <g transform={onFace(g, 'right')}>
          <Led x={10} y={5} />
        </g>
        <g transform={onFace(g, 'top')}>
          <path className="dv-a-line" d="M-11 6H11M-3 6C-3 -2 3 -2 3 -6H11" />
          {[-11, -3, 11].map(x => (
            <circle key={x} cx={x} cy={6} r={2.4} className="dv-a" />
          ))}
          <circle cx={11} cy={-6} r={2.4} className="dv-a" />
        </g>
      </>
    )
  },
  ci: () => {
    const g = volume(22, 12, 0, 8)
    return (
      <>
        <Solid g={g} />
        <g transform={onFace(g, 'left')}>
          <Slits from={-18} to={18} y0={3} y1={5} step={4} />
        </g>
        {[-14, 0, 14].map(ca => (
          <Solid key={ca} g={volume(4, 8, 8, 14, ca)} top="dv-a-face" />
        ))}
        <g transform={onFace(g, 'top')}>
          <path className="dv-a-line" d="M-14 0H14M10 -4L14 0L10 4" />
        </g>
      </>
    )
  },
  registry: () => {
    const top = volume(18, 14, 16, 23)
    return (
      <>
        <Solid g={volume(18, 14, 0, 7)} />
        <Solid g={volume(18, 14, 8, 15)} />
        <Solid g={top} top="dv-a-face" />
        <g transform={onFace(top, 'right')}>
          <path className="dv-a" d="M-9 2H2L7 5.5L2 9H-9Z" />
          <circle cx={-6} cy={5.5} r={1.2} className="dv-t" />
        </g>
        <Led x={15} y={-2} r={1.1} />
        <Led x={15} y={-10} r={1.1} />
      </>
    )
  },
  search: () => {
    const top = volume(15, 15, 0, 22)
    return (
      <>
        <Cylinder r={15} z0={0} z1={22} bands={[11]} />
        <g transform={onFace(top, 'top')}>
          <Magnifier r={6} x={-2} y={-2} />
        </g>
        <Led x={12} y={-3} />
      </>
    )
  },
  timeseries: () => {
    const top = volume(15, 15, 0, 22)
    return (
      <>
        <Cylinder r={15} z0={0} z1={22} bands={[11]} />
        <g transform={onFace(top, 'top')}>
          <circle r={10} className="dv-inset" />
          <path className="dv-a-line" d="M-8 4L-4 -1L0 2L4 -5L8 -2" />
          <path className="dv-a-line" d="M0 -10V-8M10 0H8M0 10V8M-10 0H-8" />
        </g>
        <Led x={12} y={-3} />
      </>
    )
  },
  warehouse: () => {
    const g = volume(24, 16, 0, 16)
    return (
      <>
        <Solid g={g} />
        <g transform={onFace(g, 'left')}>
          <path className="dv-seam" d="M-18 0V16M-9 0V16M0 0V16M9 0V16M18 0V16" />
          <Rows x0={-24} x1={24} ys={[4, 12]} />
        </g>
        <g transform={onFace(g, 'right')}>
          <rect x={-11} y={4} width={22} height={9} className="dv-glass" />
          <path className="dv-a-line" d="M-7 10L-3 6L1 9L5 5" />
        </g>
        <g transform={onFace(g, 'top')}>
          <path className="dv-a-line" d="M-18 -8H18M-18 0H18M-18 8H18" />
        </g>
      </>
    )
  },
  stream: () => {
    const g = volume(24, 9, 0, 10)
    return (
      <>
        <Solid g={g} />
        <g transform={onFace(g, 'left')}>
          <path className="dv-a-line" d="M-19 5L-15 2M-11 5L-7 2M-3 5L1 2M5 5L9 2M13 5L17 2" />
        </g>
        <g transform={onFace(g, 'right')}>
          <circle cy={5} r={3} className="dv-glass" />
        </g>
        <g transform={onFace(g, 'top')}>
          <path className="dv-a-line" d="M-18 0H16M12 -4L16 0L12 4" />
        </g>
      </>
    )
  },
  backup: () => {
    const g = volume(18, 16, 0, 14)
    return (
      <>
        <Solid g={g} />
        <g transform={onFace(g, 'left')}>
          <rect x={-14} y={4} width={28} height={7} className="dv-ink" />
        </g>
        <g transform={onFace(g, 'top')}>
          <circle cx={-7} cy={0} r={5} className="dv-inset" />
          <circle cx={7} cy={0} r={5} className="dv-inset" />
          <circle cx={-7} cy={0} r={1.6} className="dv-a" />
          <circle cx={7} cy={0} r={1.6} className="dv-a" />
          <path className="dv-a-line" d="M-7 -8A8 8 0 0 1 7 -8M4 -11L7 -8L4 -5" />
        </g>
      </>
    )
  },
  nas: () => {
    const g = volume(16, 18, 0, 24)
    return (
      <>
        <Solid g={g} />
        <g transform={onFace(g, 'right')}>
          {[3, 10, 17].map(y => (
            <g key={y}>
              <rect x={-13} y={y} width={26} height={5.5} className="dv-unit" />
              <rect x={-4} y={y + 2} width={8} height={1.6} className="dv-ink" />
              <Led x={11} y={y + 2.8} r={1} />
            </g>
          ))}
        </g>
        <g transform={onFace(g, 'left')}>
          <Slits from={-12} to={12} y0={4} y1={20} step={5} />
        </g>
      </>
    )
  },
  bot: () => {
    const head = volume(12, 10, 8, 22)
    return (
      <>
        <Solid g={volume(14, 12, 0, 4)} />
        <Solid g={volume(2, 2, 4, 8)} />
        <Solid g={head} />
        <g transform={onFace(head, 'right')}>
          <rect x={-8} y={3} width={16} height={8} className="dv-glass" />
          <circle cx={-3.5} cy={7} r={1.8} className="dv-a" />
          <circle cx={3.5} cy={7} r={1.8} className="dv-a" />
        </g>
        <g transform={onFace(head, 'top')}>
          <path className="dv-a-line" d="M0 0V-6" />
          <circle cy={-7} r={1.6} className="dv-a" />
        </g>
      </>
    )
  },
  iot: () => (
    <>
      <Solid g={volume(16, 12, 0, 5)} />
      <Solid g={volume(6, 6, 5, 9)} top="dv-a-face" />
      <Solid g={volume(1, 1, 5, 14, -12, -8)} />
      <circle cx={-17.3} cy={-24} r={1.6} className="dv-a" />
      <Signal y={-26} n={2} r={4} gap={4.5} />
      <g transform={onFace(volume(16, 12, 0, 5), 'left')}>
        <Ports x={-12} y={1.5} n={4} gap={4} />
      </g>
    </>
  ),
  partner: () => {
    const left = volume(9, 9, 0, 20, -10, -4)
    const right = volume(9, 9, 0, 15, 10, 4)
    return (
      <>
        <Solid g={volume(22, 16, 0, 2)} />
        <Solid g={left} />
        <g transform={onFace(left, 'right')}>
          <Rows x0={-6} x1={6} ys={[4, 8, 12, 16]} />
        </g>
        <Solid g={right} />
        <g transform={onFace(right, 'right')}>
          <Rows x0={-6} x1={6} ys={[4, 8, 11]} />
        </g>
        <path className="dv-a-line" d="M-12 -26L12 -14" />
        <circle cx={-12} cy={-26} r={2} className="dv-a" />
        <circle cx={12} cy={-14} r={2} className="dv-a" />
      </>
    )
  },
  configcenter: () => {
    const g = volume(18, 16, 0, 18)
    return (
      <>
        <Solid g={g} />
        <g transform={onFace(g, 'right')}>
          {[4, 9, 14].map((y, i) => (
            <g key={y}>
              <path className="dv-seam" d={`M-13 ${y}H13`} />
              <circle cx={[-6, 4, -2][i]} cy={y} r={2.2} className="dv-a" />
            </g>
          ))}
        </g>
        <g transform={onFace(g, 'left')}>
          <Slits from={-12} to={12} y0={4} y1={14} step={5} />
        </g>
        <g transform={onFace(g, 'top')}>
          <path className="dv-a-line" d="M-10 -5H10M-10 5H10" />
        </g>
      </>
    )
  },
  discovery: () => {
    const plate = volume(20, 20, 0, 3)
    const spots: [number, number][] = [
      [-13, 0],
      [13, 0],
      [0, -13],
      [0, 13],
    ]
    return (
      <>
        <Solid g={plate} />
        <g transform={onFace(plate, 'top')}>
          <path className="dv-a-line" d="M-13 0H13M0 -13V13" />
        </g>
        {spots.map(([ca, cb]) => (
          <Solid key={ca + ':' + cb} g={volume(4, 4, 3, 9, ca, cb)} />
        ))}
        <Cylinder r={7} z0={3} z1={13} top="dv-a-face" />
      </>
    )
  },
  logserver: () => {
    const g = volume(16, 16, 0, 22)
    return (
      <>
        <Solid g={g} />
        <g transform={onFace(g, 'right')}>
          {[4, 7, 10, 13, 16].map((y, i) => (
            <path
              key={y}
              className={i === 2 ? 'dv-a-line' : 'dv-seam'}
              d={`M-11 ${y}H${[8, 4, 10, 2, 7][i]}`}
            />
          ))}
          <Led x={11} y={19} r={1.1} />
        </g>
        <g transform={onFace(g, 'left')}>
          <Slits from={-11} to={11} y0={4} y1={18} step={5} />
        </g>
        <g transform={onFace(g, 'top')}>
          <path className="dv-a-line" d="M-9 -6H9M-9 0H5M-9 6H9" />
        </g>
      </>
    )
  },
  intel: () => {
    const g = volume(17, 17, 0, 13)
    return (
      <>
        <Solid g={g} />
        <g transform={onFace(g, 'left')}>
          <Slits from={-12} to={12} y0={4} y1={10} step={3} />
        </g>
        <g transform={onFace(g, 'right')}>
          <Rows x0={-12} x1={4} ys={[5, 9]} />
          <Led x={9} y={6.5} />
          <Led x={12.5} y={6.5} />
        </g>
        <g transform={onFace(g, 'top')}>
          <circle r={11.5} className="dv-a-soft" />
          <circle r={6.5} className="dv-a-wire" />
          <path className="dv-a-line" d="M-11.5 0H11.5M0 -11.5V11.5M0 0L8 -8" />
          <circle cx={6} cy={-6} r={1.9} className="dv-a" />
          <circle r={2} className="dv-a" />
        </g>
      </>
    )
  },
  syslog: () => {
    const g = volume(17, 15, 0, 20)
    return (
      <>
        <Solid g={g} />
        <g transform={onFace(g, 'left')}>
          <Ports x={-12} y={5} n={4} gap={4.2} />
          <Slits from={-12} to={12} y0={12} y1={16} step={4} />
        </g>
        <g transform={onFace(g, 'right')}>
          <rect x={-12} y={4} width={24} height={11} className="dv-glass" />
          <path className="dv-a-line" d="M-9 10H-5L-3 6.5L0 12.5L2.5 8.5L5 10H9" />
          <Led x={10} y={17.5} r={1} />
        </g>
        <g transform={onFace(g, 'top')}>
          <path className="dv-a-line" d="M-10 -5L-2 0L-10 5M-2 0H10M5 -4H10M5 4H10" />
        </g>
      </>
    )
  },
  node: () => <TechTile slug="nodedotjs" />,
  golang: () => <TechTile slug="go" />,
  python: () => <TechTile slug="python" />,
  java: () => <TechTile slug="openjdk" />,
  php: () => <TechTile slug="php" />,
  ruby: () => <TechTile slug="ruby" />,
  rust: () => <TechTile slug="rust" />,
  dotnet: () => <TechTile slug="dotnet" />,
  typescript: () => <TechTile slug="typescript" />,
  react: () => <TechTile slug="react" />,
  vue: () => <TechTile slug="vuedotjs" />,
  mysql: () => <TechTile slug="mysql" />,
  postgres: () => <TechTile slug="postgresql" />,
  mongodb: () => <TechTile slug="mongodb" />,
  redis: () => <TechTile slug="redis" />,
  kafka: () => <TechTile slug="apachekafka" />,
  rabbitmq: () => <TechTile slug="rabbitmq" />,
  elasticsearch: () => <TechTile slug="elasticsearch" />,
  prometheus: () => <TechTile slug="prometheus" />,
  grafana: () => <TechTile slug="grafana" />,
  generic: () => {
    const g = volume(18, 18, 0, 24)
    return (
      <>
        <Solid g={g} />
        <g transform={onFace(g, 'left')}>
          <Slits from={-13} to={13} y0={4} y1={20} step={4} />
        </g>
        <g transform={onFace(g, 'right')}>
          <Ports x={-13} y={16} n={3} />
          <Led x={8} y={5} />
          <Led x={12} y={5} />
        </g>
        <g transform={onFace(g, 'top')}>
          <polygon
            className="dv-a-line"
            points="0,-8 6.9,-4 6.9,4 0,8 -6.9,4 -6.9,-4"
          />
          <circle r={1.8} className="dv-a" />
        </g>
      </>
    )
  },
}

export function IsoDevice({
  kind,
  scale = 1,
  className = '',
  accent,
}: {
  kind: DeviceKind
  scale?: number
  className?: string
  accent?: string
}) {
  const safeKind: DeviceKind = Object.hasOwn(icons, kind) ? kind : 'generic'
  const safeScale = Number.isFinite(scale) ? scale : 1
  const uid = useId().replace(/:/g, '')
  const sheenId = 'dv-sheen-' + uid
  const shadowId = 'dv-shadow-' + uid
  const style = accent ? ({ '--iso-accent': accent } as CSSProperties) : undefined
  return (
    <g
      className={`dv dv-${safeKind} ${className}`.trim()}
      transform={safeScale === 1 ? undefined : `scale(${safeScale})`}
      style={style}
    >
      <defs>
        <linearGradient id={sheenId} x1="0" y1="0" x2="0.35" y2="1">
          <stop offset="0" className="dv-sheen-start" />
          <stop offset="1" className="dv-sheen-end" />
        </linearGradient>
        <radialGradient id={shadowId}>
          <stop offset="0.45" className="dv-shadow-start" />
          <stop offset="1" className="dv-shadow-end" />
        </radialGradient>
      </defs>
      <ellipse fill={`url(#${shadowId})`} cy={3} rx={30} ry={16} />
      <Sheen.Provider value={sheenId}>{(icons[safeKind] || icons.generic)()}</Sheen.Provider>
    </g>
  )
}

export function IsoDeviceBadge({
  kind,
  accent,
  size = 34,
  scale = 0.94,
  dashed = false,
  label,
}: {
  kind: DeviceKind
  accent?: string
  size?: number
  scale?: number
  dashed?: boolean
  label?: string
}) {
  const safeKind: DeviceKind = Object.hasOwn(deviceCatalog, kind) ? kind : 'generic'
  return (
    <span
      className={`iso-device-badge${dashed ? ' is-dashed' : ''}`}
      style={{ width: size, height: size, ...(accent ? { '--iso-accent': accent } : {}) } as CSSProperties}
      aria-hidden={label ? undefined : true}
      title={label}
    >
      <svg
        viewBox="-38 -48 76 68"
        width={size - 2}
        height={size - 2}
        role={label ? 'img' : undefined}
        aria-label={label}
        style={{ overflow: 'visible' }}
      >
        <IsoDevice kind={safeKind} scale={scale} accent={accent} />
      </svg>
    </span>
  )
}
