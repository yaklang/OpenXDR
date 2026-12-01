import test from 'node:test';
// 验证切换发生在单次模型 HTTP 请求内，已执行的工具结果继续沿用。
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { spawn } from 'node:child_process';
import { createInterface } from 'node:readline';
import { run } from './runner.mjs';
import { contextBudget } from './context-budget.mjs';

const tool = { name: 'query', description: '查询测试数据', parameters: {
  type: 'object', properties: { sql: { type: 'string' } }, required: ['sql'], additionalProperties: false,
} };

test('额度耗尽后沿用备用模型与工具历史，工具只执行一次', async t => {
  const calls = [];
  let tools = 0;
  const apiBase = await mockModel(t, (body, res) => {
    calls.push(body.model);
    if (body.model === 'primary') { res.writeHead(429); res.end('{}'); return; }
    const hasResult = body.messages.some(m => m.role === 'tool');
    completion(res, hasResult ? { role: 'assistant', content: '完成' } : toolDelta, hasResult ? 'stop' : 'tool_calls');
  });
  const events = [];
  await run({ type:'run', api_base:apiBase, model:'primary', fallback_models:'backup', prompt:'测试', tools:[tool] },
    e => events.push(e), async () => { tools++; return { success:true, output:'已执行' }; });
  assert.deepEqual(calls, ['primary','backup','backup']);
  assert.equal(tools,1);
  const assistants = events.filter(e => e.event?.type === 'message_end' && e.event.message?.role === 'assistant');
  assert.ok(assistants.length >= 2);
  assert.ok(assistants.every(e => e.event.message.model === 'backup'));
  assert.equal(events.at(-1).response,'完成');
});

test('服务额度耗尽后切换 API 和密钥，沿用已执行的工具结果', async t => {
  const calls=[];let tools=0;
  const backup=await mockModel(t,(body,res)=>{
    calls.push('backup');assert.equal(res.req.headers.authorization,'Bearer backup-key');
    assert.equal(body.model,'backup-model');assert.ok(body.messages.some(m=>m.role==='tool'));
    completion(res,{role:'assistant',content:'备用完成'},'stop');
  });
  const primary=await mockModel(t,(body,res)=>{
    calls.push(body.model);assert.equal(res.req.headers.authorization,'Bearer primary-key');
    if (body.messages.some(m=>m.role==='tool')) {res.writeHead(402);res.end('{}');return;}
    completion(res,toolDelta,'tool_calls');
  });
  const events=[];
  await run({type:'run',api_base:primary,api_key:'primary-key',model:'primary-model',fallback_models:'primary-backup',
    fallback_endpoints:[{base_url:backup,api_key:'backup-key',model:'backup-model'}],prompt:'测试',tools:[tool]},
    e=>events.push(e),async()=>{tools++;return {success:true,output:'工具完成'};});
  assert.deepEqual(calls,['primary-model','primary-model','primary-backup','backup']);
  assert.equal(tools,1);assert.equal(events.at(-1).response,'备用完成');
  const last=events.findLast(e=>e.event?.type==='message_end' && e.event.message?.role==='assistant');
  assert.equal(last.event.message.model,'backup-model');
});

test('响应流中途被掐断：报错带上底层原因与已收字节', async t => {
  const apiBase = await mockModel(t, (body, res) => {
    res.writeHead(200, { 'Content-Type': 'text/event-stream' });
    res.write(`data: ${JSON.stringify({ id: 'test', object: 'chat.completion.chunk', model: 'test',
      choices: [{ index: 0, delta: { role: 'assistant', content: '半' }, finish_reason: null }] })}\n\n`);
    setTimeout(() => res.socket.destroy(), 50);
  });
  await assert.rejects(
    run({ type: 'run', api_base: apiBase, model: 'm', prompt: '测试' }, () => {}, async () => ({ success: true })),
    error => /响应读到一半中断/.test(error.message) && /UND_ERR_SOCKET|other side closed/.test(error.message) && /已收 \d+ 字节/.test(error.message),
  );
});

async function mockModel(t, responder) {
  const server = createServer(async (req, res) => {
    let body = '';
    for await (const part of req) body += part;
    responder(JSON.parse(body), res);
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  t.after(() => { server.closeAllConnections(); server.close(); });
  return `http://127.0.0.1:${server.address().port}/v1`;
}

function completion(res, delta, reason) {
  res.writeHead(200, { 'Content-Type': 'text/event-stream' });
  res.write(`data: ${JSON.stringify({ id: 'test', object: 'chat.completion.chunk',
    model: 'test', choices: [{ index: 0, delta, finish_reason: null }] })}\n\n`);
  res.end(`data: ${JSON.stringify({ choices: [{ index: 0, delta: {}, finish_reason: reason }],
    usage: { prompt_tokens: 10, completion_tokens: 3, total_tokens: 13 } })}\n\ndata: [DONE]\n\n`);
}

const toolDelta = { role: 'assistant', tool_calls: [{ index: 0, id: 'call_1', type: 'function',
  function: { name: 'query', arguments: '{"sql":"select 1"}' } }] };

test('真实 SDK + JSONL 子进程完成工具往返与最终回答', { timeout: 15000 }, async t => {
  let calls = 0;
  const apiBase = await mockModel(t, (body, res) => {
    calls++;
    assert.equal(body.model, 'test');
    assert.equal(body.chat_template_kwargs, undefined);
    assert.deepEqual(body.tools.map(item => item.function.name), ['query']);
    if (calls === 1) completion(res, toolDelta, 'tool_calls');
    else {
      assert.equal(body.messages.find(message => message.role === 'tool').content, '查询结果 1');
      completion(res, { role: 'assistant', content: '巡检完成' }, 'stop');
    }
  });
  const child = spawn(process.execPath, [new URL('./runner.mjs', import.meta.url).pathname], { stdio: ['pipe', 'pipe', 'pipe'] });
  t.after(() => child.kill());
  let stderr = '';
  child.stderr.on('data', data => { stderr += data; });
  const exited = new Promise(resolve => child.once('close', resolve));
  const lines = createInterface({ input: child.stdout });
  child.stdin.write(JSON.stringify({ type: 'run', api_base: apiBase, model: 'test', prompt: '测试', tools: [tool] }) + '\n');
  const events = [];
  for await (const line of lines) {
    const event = JSON.parse(line);
    events.push(event);
    if (event.type === 'tool_request') {
      assert.deepEqual(event.args, { sql: 'select 1' });
      child.stdin.write(JSON.stringify({ type: 'tool_result', call_id: event.call_id,
        success: true, output: '查询结果 1' }) + '\n');
    }
  }
  assert.equal(await exited, 0, stderr);
  assert.equal(calls, 2);
  assert.equal(events.at(-1).response, '巡检完成');
  assert.equal(events.at(-1).stop_reason, 'stop');
  assert.ok(events.some(event => event.event?.type === 'tool_execution_end'));
  assert.ok(events.some(event => event.event?.type === 'message_end' && event.event.message.role === 'toolResult'));
});

test('达到轮数限制时停止，不宣称自然完成', async t => {
  const apiBase = await mockModel(t, (_, res) => completion(res, toolDelta, 'tool_calls'));
  const events = [];
  await run({ type: 'run', api_base: apiBase, model: 'test', prompt: '测试', tools: [tool], max_turns: 1 },
    event => events.push(event), async () => ({ success: false, output: '未获审批' }));
  assert.equal(events.at(-1).stop_reason, 'max_turns');
  assert.ok(events.some(event => event.event?.type === 'tool_execution_end' && event.event.isError));
});

test('供应商失败不能生成成功结果', async t => {
  const apiBase = await mockModel(t, (_, res) => {
    res.writeHead(401, { 'Content-Type': 'application/json' });
    res.end('{"error":{"message":"无效密钥"}}');
  });
  const events = [];
  await assert.rejects(run({ type: 'run', api_base: apiBase, model: 'test', prompt: '测试' },
    event => events.push(event)), /无效密钥|401/);
  assert.ok(events.every(event => event.type !== 'result'));
});

test('拒绝重复工具名和无效输入', async () => {
  await assert.rejects(run({ type: 'run', api_base: 'http://localhost', model: 'test', prompt: '测试', tools: [tool, tool] }), /工具/);
  await assert.rejects(run({ type: 'run' }), /prompt/);
});

test('父进程关闭输入时终止待完成的模型请求', { timeout: 5000 }, async t => {
  let requested;
  const started = new Promise(resolve => { requested = resolve; });
  const apiBase = await mockModel(t, () => requested());
  const child = spawn(process.execPath, [new URL('./runner.mjs', import.meta.url).pathname]);
  t.after(() => child.kill());
  let output = '';
  child.stdout.on('data', data => { output += data; });
  child.stderr.resume();
  const exited = new Promise(resolve => child.once('close', resolve));
  child.stdin.write(JSON.stringify({ type: 'run', api_base: apiBase, model: 'test', prompt: '测试' }) + '\n');
  await started;
  child.stdin.end();
  assert.equal(await exited, 1);
  assert.ok(output.split('\n').filter(Boolean).map(line => JSON.parse(line)).some(event => event.type === 'error'));
});

test('GLM 本地端点显式关闭模板 thinking，保留工具调用', async t => {
  let calls = 0;
  const apiBase = await mockModel(t, (body, res) => {
    calls++;
    assert.deepEqual(body.chat_template_kwargs, { enable_thinking: false });
    assert.equal(body.max_completion_tokens ?? body.max_tokens, 32768);
    completion(res, calls === 1 ? toolDelta : { role: 'assistant', content: '已查询' }, calls === 1 ? 'tool_calls' : 'stop');
  });
  const events = [];
  await run({ type: 'run', api_base: apiBase, model: 'GLM-5.3-Flash', prompt: '测试', tools: [tool] },
    event => events.push(event), async () => ({ success: true, output: '1' }));
  assert.equal(calls, 2);
  assert.equal(events.at(-1).stop_reason, 'stop');
});

test('opencode.ai 仅对该精确域名附加会话与客户端归属头，跨轮保持一致', async t => {
  const originalFetch = globalThis.fetch;
  t.after(() => { globalThis.fetch = originalFetch; });
  const seenSessions = [];
  let calls = 0;
  globalThis.fetch = async (input, init) => {
    const url = new URL(typeof input === 'string' ? input : input.url);
    const headers = new Headers(init?.headers || (typeof input === 'object' ? input.headers : undefined));
    if (url.hostname === 'opencode.ai') {
      const sid = headers.get('x-opencode-session');
      assert.match(sid || '', /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i);
      assert.equal(headers.get('x-opencode-client'), 'pi');
      seenSessions.push(sid);
    } else {
      assert.equal(headers.get('x-opencode-session'), null);
      assert.equal(headers.get('x-opencode-client'), null);
    }
    calls++;
    const delta = calls === 1 ? toolDelta : { role: 'assistant', content: 'OK' };
    const reason = calls === 1 ? 'tool_calls' : 'stop';
    const sse = `data: ${JSON.stringify({ id: 'test', object: 'chat.completion.chunk', model: 'glm-5.3-flash', choices: [{ index: 0, delta, finish_reason: null }] })}\n\n` +
      `data: ${JSON.stringify({ choices: [{ index: 0, delta: {}, finish_reason: reason }], usage: { prompt_tokens: 5, completion_tokens: 2, total_tokens: 7 } })}\n\ndata: [DONE]\n\n`;
    return new Response(sse, { status: 200, headers: { 'Content-Type': 'text/event-stream' } });
  };
  await run({ type: 'run', api_base: 'https://opencode.ai/inference/go/v1', model: 'glm-5.3-flash', prompt: '测试', tools: [tool] },
    () => {}, async () => ({ success: true, output: '1' }));
  assert.equal(seenSessions.length, 2);
  assert.equal(seenSessions[0], seenSessions[1]);

  await run({ type: 'run', api_base: 'https://opencode.ai/inference/go/v1', model: 'glm-5.3-flash', prompt: '第二次会话' },
    () => {});
  assert.equal(seenSessions.length, 3);
  assert.notEqual(seenSessions[2], seenSessions[0]);

  await run({ type: 'run', api_base: 'https://opencode.ai.example.invalid/v1', model: 'glm-5.3-flash', prompt: '非目标域名' },
    () => {});
});

test('默认入口按模型关闭思考、采用指定的输出上限，并如实报告截断', async t => {
  const saved = process.env.AI_TEMPLATE_NO_THINKING;
  t.after(() => { if (saved === undefined) delete process.env.AI_TEMPLATE_NO_THINKING; else process.env.AI_TEMPLATE_NO_THINKING = saved; });
  const template = { chat_template_kwargs: { thinking: false, enable_thinking: false } };
  for (const [model, flag, want] of [['/model', 'true', template], ['/model', 'false', {}], ['deepseek-flash', 'false', { thinking: { type: 'disabled' } }]]) {
    process.env.AI_TEMPLATE_NO_THINKING = flag;
    let body;
    const apiBase = await mockModel(t, (request, res) => { body = request; completion(res, { role: 'assistant', content: '没写完' }, 'length'); });
    const events = [];
    await run({ type: 'run', api_base: apiBase, model, prompt: '测试', max_tokens: 4096 }, event => events.push(event), async () => ({}));
    assert.equal(body.max_completion_tokens ?? body.max_tokens, 4096);
    assert.deepEqual({ ...(body.chat_template_kwargs && { chat_template_kwargs: body.chat_template_kwargs }), ...(body.thinking && { thinking: body.thinking }) }, want);
    assert.equal(events.at(-1).stop_reason, 'length');
  }
});

const outputLimit = body => body.max_completion_tokens ?? body.max_tokens;
const usageOf = (input, output) => ({ input, output, cacheRead: 0, cacheWrite: 0, totalTokens: input + output,
  cost: { input: 0, output: 0, cacheRead: 0, cacheWrite: 0, total: 0 } });
// n 次工具调用的历史，每个结果 size 字节；usage 记在每条 assistant 上
const toolHistory = (n, size, usage) => Array.from({ length: n }, (_, i) => [
  { role: 'assistant', api: 'openai-completions', provider: 'openxdr', model: 'test', stopReason: 'toolUse', timestamp: i * 2 + 2, usage,
    content: [{ type: 'toolCall', id: `c${i}`, name: 'query', arguments: { sql: `select ${i}` } }] },
  { role: 'toolResult', toolCallId: `c${i}`, toolName: 'query', isError: false, timestamp: i * 2 + 3,
    content: [{ type: 'text', text: `结果${i} ` + 'x'.repeat(size) }] },
]).flat();

test('历史占满上下文时先折叠较早的工具结果，不把输出上限压到 1', async t => {
  let body;
  const apiBase = await mockModel(t, (request, res) => { body = request; completion(res, { role: 'assistant', content: '完成' }, 'stop'); });
  const messages = [{ role: 'user', content: '开始', timestamp: 1 }, ...toolHistory(40, 16000, usageOf(0, 0))];
  await run({ type: 'run', api_base: apiBase, model: 'test', prompt: '继续', messages, tools: [tool] }, () => {}, async () => ({}));
  assert.ok(outputLimit(body) >= 32000, `输出上限 ${outputLimit(body)}`);
  const results = body.messages.filter(message => message.role === 'tool').map(message => JSON.stringify(message.content));
  assert.equal(results.length, 40); // 只改内容，调用与结果仍然配对
  assert.match(results[0], /已折叠/);
  assert.doesNotMatch(results.at(-1), /已折叠/);
});

test('收尾时历史已经折叠短了，不按折叠前记录的旧用量压低输出上限', async t => {
  let body;
  const apiBase = await mockModel(t, (request, res) => { body = request; completion(res, { role: 'assistant', content: '总结' }, 'stop'); });
  const messages = [{ role: 'user', content: '开始', timestamp: 1 }, ...toolHistory(3, 400, usageOf(127000, 1))];
  await run({ type: 'run', api_base: apiBase, model: 'test', prompt: '收尾', messages, tools: [tool] }, () => {}, async () => ({}));
  assert.equal(outputLimit(body), 32768);
});

test('一轮里工具结果不断增长也始终给回复留够空间，已折叠的不再恢复', async t => {
  const limits = [];
  const foldedCounts = [];
  const apiBase = await mockModel(t, (body, res) => {
    limits.push(outputLimit(body));
    foldedCounts.push(body.messages.filter(message => message.role === 'tool' && /已折叠/.test(JSON.stringify(message.content))).length);
    const done = limits.length === 40;
    completion(res, done ? { role: 'assistant', content: '完成' } : toolDelta, done ? 'stop' : 'tool_calls');
  });
  const events = [];
  await run({ type: 'run', api_base: apiBase, model: 'test', prompt: '测试', tools: [tool], max_turns: 50, context_window: 65536, max_tokens: 8192 },
    event => events.push(event), async () => ({ success: true, output: '好'.repeat(5000) }));
  assert.equal(events.at(-1).stop_reason, 'stop');
  assert.equal(limits.length, 40);
  assert.ok(Math.min(...limits) >= 8192, `最低输出上限 ${Math.min(...limits)}`);
  assert.ok(foldedCounts.at(-1) > 0);
  assert.deepEqual(foldedCounts, [...foldedCounts].sort((a, b) => a - b));
});

test('折叠后仍放不下就说明原因，不发出注定被截断的请求', async t => {
  let calls = 0;
  const apiBase = await mockModel(t, (_, res) => { calls++; completion(res, { role: 'assistant', content: '4' }, 'length'); });
  await assert.rejects(run({ type: 'run', api_base: apiBase, model: 'test', prompt: 'x'.repeat(200000), context_window: 32768 },
    () => {}, async () => ({})), /上下文窗口 32768.*PI_CONTEXT_WINDOW/);
  assert.equal(calls, 0);
  await assert.rejects(run({ type: 'run', api_base: apiBase, model: 'test', prompt: '测试', context_window: 100 }, () => {}), /context_window/);
});

test('上下文预算：按实际用量修正估算，长思考与最近一批结果也能折叠', () => {
  const text = (role, size, extra = {}) => ({ role, content: [{ type: 'text', text: 'x'.repeat(size) }], ...extra });
  const budget = contextBudget({ contextWindow: 100000, maxTokens: 10000 });
  const result = text('toolResult', 120000);
  const history = [text('user', 10), text('assistant', 10), result, text('assistant', 10), text('user', 10)];
  assert.equal(budget.fit(history)[2], result);
  assert.equal(budget.maxTokens(), 10000);
  // 服务端报的用量是估算的 2.5 倍：同样的历史放不下了，折叠后照样留够回复空间
  budget.observe({ role: 'assistant', usage: { input: 100000, cacheRead: 0, cacheWrite: 0 } });
  assert.match(budget.fit(history)[2].content[0].text, /已折叠/);
  assert.equal(budget.maxTokens(), 10000);

  const latest = contextBudget({ contextWindow: 100000, maxTokens: 10000 });
  const thinking = { role: 'assistant', content: [{ type: 'thinking', thinking: 'x'.repeat(200000) }, { type: 'text', text: '结论' }] };
  const view = latest.fit([text('user', 10), thinking, text('assistant', 10), text('toolResult', 400000)]);
  assert.deepEqual(view[1].content, [{ type: 'text', text: '结论' }]);
  assert.match(view[3].content[0].text, /已折叠/);
  // 请求很短时模板开销占比大，不能拿来放大后面的估算
  const short = contextBudget({ contextWindow: 100000, maxTokens: 10000 });
  short.fit([text('user', 30)]);
  short.observe({ role: 'assistant', usage: { input: 5000 } });
  assert.equal(short.fit(history)[2], result);
});

// 每条工具结果前面都有它的调用，每个调用后面都有结果
const assertPaired = messages => {
  const calls = new Set();
  for (const message of messages) {
    if (message.role === 'tool') assert.ok(calls.delete(message.tool_call_id), '工具结果没有对应的调用');
    for (const call of message.tool_calls || []) calls.add(call.id);
  }
  assert.equal(calls.size, 0, '工具调用没有结果');
};

test('长任务只靠折叠放不下时省略最早的整轮，跑得完、保留任务要求、调用与结果成对', async t => {
  const limits = [];
  let last;
  const apiBase = await mockModel(t, (body, res) => {
    limits.push(outputLimit(body));
    last = body.messages;
    assertPaired(body.messages);
    assert.match(JSON.stringify(body.messages.find(message => message.role === 'user')), /巡检全部主机/);
    const done = limits.length === 300;
    const n = limits.length;
    completion(res, done ? { role: 'assistant', content: '完成' } : { role: 'assistant', content: '继续检查下一台主机。'.repeat(20),
      tool_calls: [{ index: 0, id: `c${n}`, type: 'function', function: { name: 'query', arguments: JSON.stringify({ sql: 'a'.repeat(300) }) } }] }, done ? 'stop' : 'tool_calls');
  });
  const events = [];
  await run({ type: 'run', api_base: apiBase, model: 'test', prompt: '巡检全部主机', tools: [tool], max_turns: 400, context_window: 65536, max_tokens: 8192 },
    event => events.push(event), async () => ({ success: true, output: '好'.repeat(2000) }));
  assert.equal(events.at(-1).stop_reason, 'stop');
  assert.equal(limits.length, 300);
  assert.ok(Math.min(...limits) >= 8192);
  assert.match(JSON.stringify(last[0]), /已省略/);
});

test('省略较早轮次时保留正在处理的要求：收尾和追问都不会丢', () => {
  const user = text => ({ role: 'user', content: text, timestamp: 1 });
  const turns = (n, tag) => Array.from({ length: n }, (_, i) => [
    { role: 'assistant', content: [{ type: 'toolCall', id: `${tag}${i}`, name: 'q', arguments: { sql: 'x'.repeat(900) } }] },
    { role: 'toolResult', toolCallId: `${tag}${i}`, content: [{ type: 'text', text: 'y'.repeat(900) }] },
  ]).flat();
  const budget = () => contextBudget({ contextWindow: 32768, maxTokens: 8192 });
  // 收尾要求在最后：开头留最初的任务
  let view = budget().fit([user('最初的任务'), ...turns(80, 'a'), user('现在收尾')]);
  assert.match(JSON.stringify(view[0]), /最初的任务.*已省略/);
  assert.equal(view[1].role, 'assistant');
  assert.equal(view.at(-1).content, '现在收尾');
  // 追问之后又跑了很多轮：省略到追问之后时，开头换成追问
  view = budget().fit([user('最初的任务'), ...turns(5, 'a'), { role: 'assistant', content: [{ type: 'text', text: '答完' }] }, user('追问'), ...turns(80, 'b')]);
  assert.match(JSON.stringify(view[0]), /追问.*已省略/);
  assert.equal(view[1].role, 'assistant');
});

test('平时不折叠刚拿到的工具结果：历史很长时模型仍看得到最新内容', () => {
  const budget = contextBudget({ contextWindow: 32768, maxTokens: 8192 });
  const messages = [{ role: 'user', content: '任务', timestamp: 1 }];
  for (let i = 0; i < 120; i++) {
    messages.push({ role: 'assistant', content: [{ type: 'toolCall', id: `c${i}`, name: 'q', arguments: { sql: 'x'.repeat(600) } }] },
      { role: 'toolResult', toolCallId: `c${i}`, content: [{ type: 'text', text: `第${i}次` + 'y'.repeat(6000) }] });
    const view = budget.fit(messages);
    assert.doesNotMatch(view.at(-1).content[0].text, /已折叠/, `第 ${i} 次的最新结果被折叠了`);
    assert.ok(budget.maxTokens() >= 8192);
  }
});
