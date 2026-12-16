import assert from 'node:assert/strict'
import test from 'node:test'
import { fetchSessionHistory } from '../src/api.ts'

test('长会话按 seq 跨页读取，刷新时仅取新增消息并保持窗口有界', async t => {
  const cursors = []
  let total = 2000
  t.mock.method(globalThis, 'fetch', async url => {
    const after = Number(new URL(url, 'https://console.test').searchParams.get('afterSeq'))
    cursors.push(after)
    const rows = Array.from({ length: Math.min(total - after, 1000) }, (_, i) => ({
      seq: after + i + 1, content: { role: 'user', content: 'test' },
    }))
    return Response.json(rows)
  })
  const { signal } = new AbortController()
  const history = await fetchSessionHistory('session', undefined, signal)
  assert.deepEqual(cursors, [0, 1000, 2000])
  assert.equal(history.total, 2000)
  assert.equal(history.items[0].seq, 1001)
  total++
  const next = await fetchSessionHistory('session', history, signal)
  assert.equal(cursors.at(-1), 2000)
  assert.equal(next.items.length, 1000)
  assert.equal(next.items.at(-1).seq, 2001)
  assert.equal(next.total, 2001)
  assert.equal(await fetchSessionHistory('session', next, signal), next)
})

test('切换会话后停止追取后续页', async t => {
  const controller = new AbortController()
  const fetchPage = t.mock.method(globalThis, 'fetch', async () => {
    controller.abort()
    return Response.json(Array(1000).fill({ seq: 1, content: { role: 'user' } }))
  })
  await assert.rejects(fetchSessionHistory('session', undefined, controller.signal), { name: 'AbortError' })
  assert.equal(fetchPage.mock.callCount(), 1)
})

test('服务端重复返回旧页时终止读取，避免无限翻页', async t => {
  const fetchPage = t.mock.method(globalThis, 'fetch', async () =>
    Response.json([{ seq: 1, content: { role: 'user' } }]))
  const { signal } = new AbortController()
  const history = await fetchSessionHistory('session', undefined, signal)
  await assert.rejects(fetchSessionHistory('session', history, signal), /序号未递增/)
  assert.equal(fetchPage.mock.callCount(), 2)
})
