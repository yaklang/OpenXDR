// 单次运行的上下文预算：每次调用前保证给回复留够空间。
// pi-ai 自己的算法在输入快占满时会把输出上限一路压到 1，还拿折叠前的旧用量估算折叠后的历史，
// 模型只吐一个 token 就以 length 结束，收尾也一样。所以这里自己算，并关掉它的算法（contextWindow: 0）。

// 输入最多用到「窗口 − 回复预留 − 余量」；一旦要折叠就多腾一些，免得每轮都改动历史、丢掉前缀缓存
const FOLD_TARGET = 0.7;
const FOLD_BYTES = 1024;
const KEEP_CHARS = 400;

// 每 3 个 UTF-8 字节算一个 token：中文约一字一个，对代码和 JSON 也偏保守
const tokensOf = value => Math.ceil(Buffer.byteLength(typeof value === 'string' ? value : JSON.stringify(value ?? '')) / 3);

// 缩小一条消息：长工具结果只留开头，assistant 去掉思考过程。没什么可缩的返回 undefined
function shrink(message) {
  if (!Array.isArray(message.content)) return undefined;
  if (message.role === 'assistant') {
    const content = message.content.filter(part => part.type !== 'thinking');
    return content.length < message.content.length ? { ...message, content } : undefined;
  }
  if (message.role !== 'toolResult') return undefined;
  const text = message.content.filter(part => part.type === 'text').map(part => part.text).join('');
  const bytes = Buffer.byteLength(text);
  if (bytes <= FOLD_BYTES) return undefined;
  const head = [...text.slice(0, KEEP_CHARS * 2)].slice(0, KEEP_CHARS).join('');
  return { ...message, content: [{ type: 'text',
    text: `[上下文空间不足，工具结果已折叠：原文 ${bytes} 字节；需要细节请缩小范围重新查询。开头如下]\n${head}` }] };
}

export function contextBudget({ contextWindow, maxTokens, systemPrompt = '', tools = [] }) {
  const safety = Math.min(4096, Math.floor(contextWindow / 16));
  const reserve = Math.min(maxTokens, Math.floor(contextWindow / 4));
  const limit = contextWindow - reserve - safety;
  const prefix = tokensOf(systemPrompt) + (tools.length ? tokensOf(tools) : 0);
  const shrunk = new WeakMap(); // 原消息 → 缩小后的；Agent 一直持有原消息，缩过的后面每轮都用同一份
  let scale = 1; // 服务端实际用量比估算多多少倍
  let raw = 0; // 最近一次请求的估算量（未乘 scale）

  return {
    // 放得下就原样返回；放不下先缩较早的，再缩最近一批工具结果，还放不下就报错
    fit(messages) {
      const view = messages.map(message => shrunk.get(message) ?? message);
      raw = prefix + view.reduce((sum, message) => sum + tokensOf(message.content), 0);
      if (raw * scale > limit) {
        const latest = messages.findLastIndex(message => message.role === 'assistant');
        for (let i = 0; i < messages.length && raw * scale > (i < latest ? limit * FOLD_TARGET : limit); i++) {
          const small = shrunk.has(messages[i]) ? undefined : shrink(messages[i]);
          if (!small) continue;
          raw -= tokensOf(view[i].content) - tokensOf(small.content);
          shrunk.set(messages[i], small);
          view[i] = small;
        }
      }
      if (raw * scale > limit) {
        throw new Error(`会话内容约 ${Math.ceil(raw * scale)} token，折叠后仍超过可用的 ${limit}（上下文窗口 ${contextWindow}，` +
          `为回复预留 ${reserve}）。请新建会话；模型的上下文更大时，请管理员调大 PI_CONTEXT_WINDOW`);
      }
      return view;
    },
    // 本次调用的输出上限，不低于预留的回复空间
    maxTokens: () => Math.min(maxTokens, Math.floor(contextWindow - raw * scale - safety)),
    // 按服务端报的实际用量往上修正。请求太短时模板开销占比大，比例不可信，不采用
    observe(message) {
      const usage = message?.usage;
      const actual = (usage?.input ?? 0) + (usage?.cacheRead ?? 0) + (usage?.cacheWrite ?? 0);
      if (message?.role === 'assistant' && actual > 0 && raw > limit / 8) scale = Math.min(4, Math.max(1, actual / raw));
    },
  };
}
