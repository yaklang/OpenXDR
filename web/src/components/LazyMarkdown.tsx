import { lazy, Suspense } from 'react'

// Copilot 常驻控制台外壳，首次展示回答时再加载 Markdown 和 GFM 解析器。
const Body = lazy(() => import('./Markdown').then(m => ({ default: m.Markdown })))

export function Markdown({ text }: { text: string }) {
  return (
    <Suspense fallback={<div style={{ whiteSpace: 'pre-wrap' }}>{text}</div>}>
      <Body text={text} />
    </Suspense>
  )
}
