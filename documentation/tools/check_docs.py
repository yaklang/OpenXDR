#!/usr/bin/env python3
"""OpenXDR 文档校验：源码行号引用、相对链接与锚点、仓库内指向 documentation/ 的链接。

用法（仓库根或任意目录）：
    python3 documentation/tools/check_docs.py            # 检查全部
    python3 documentation/tools/check_docs.py --cites    # 只查 `路径:行号` 引用
    python3 documentation/tools/check_docs.py --links    # 只查链接与锚点

检查内容：
1. documentation/ 下每篇 .md（images/、openapi/、09-history/ 除外）中的 `仓库相对路径:行号`
   引用：文件必须存在，行号必须在文件行数范围内；省略目录的顶层文件引用给提示。
2. documentation/ 下 .md（images/、openapi/ 除外）的相对链接与锚点：目标存在、锚点匹配标题；
   链回已删除的旧 docs/ 目录算错误（防止旧路径回流；历史稿在 documentation/09-history/）。
3. 仓库顶层与 pages/、validation/、deploy/、integrations/、temporal-rules/、rules/、tasks/、proto/、
   schema/ 下 .md 的相对链接（含指向 documentation/ 的链接与锚点）。
退出码：有错误为 1，仅有提示或全通过为 0。
"""
import os
import re
import sys
import unicodedata

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
NEW = os.path.join(REPO, 'documentation')

CITE_RE = re.compile(r'`([A-Za-z0-9_./-]+\.(?:go|rs|tsx?|sql|proto|yml|yaml|sh|py|conf|json|md|txt)):(\d+)(?:-(\d+))?`')
LINK_RE = re.compile(r'\]\(([^)\s]+)\)')
TOP_LEVEL_FILES = ('CHANGELOG.md', 'README.md', 'README.en.md', 'AGENTS.md', 'ARCH.md',
                    'CONTRIBUTING.md', 'SECURITY.md')
SKIP_LINK_DIRS = ('images', 'openapi')
SKIP_CITE_DIRS = ('images', 'openapi', '09-history')


def github_slug(text):
    """按 GitHub 标题锚点规则生成 slug（保留中文、字母、数字）。"""
    t = re.sub(r'`([^`]*)`', r'\1', text)
    t = re.sub(r'\[([^\]]*)\]\([^)]*\)', r'\1', t)
    t = t.strip().lower()
    out = []
    for ch in t:
        cat = unicodedata.category(ch)
        if ch in ' -_':
            out.append('-' if ch == ' ' else ch)
        elif cat[0] in ('L', 'N', 'M'):
            out.append(ch)
    s = ''.join(out)
    return re.sub(r'-+', '-', s).strip('-')


def headings(path):
    hs = []
    for line in open(path, encoding='utf-8', errors='ignore'):
        m = re.match(r'^(#{1,6})\s+(.*?)\s*#*\s*$', line)
        if m:
            hs.append(m.group(2))
    return hs


def resolve_cite(ref, doc_path):
    for c in (os.path.join(REPO, ref), os.path.normpath(os.path.join(os.path.dirname(doc_path), ref))):
        if os.path.exists(c):
            return c
    return None


def check_cites(path):
    rel = os.path.relpath(path, REPO)
    problems, warns = [], []
    txt = open(path, encoding='utf-8', errors='ignore').read()
    for m in CITE_RE.finditer(txt):
        ref, l1, l2 = m.group(1), int(m.group(2)), m.group(3)
        full = resolve_cite(ref, path)
        if not full:
            problems.append(f'{rel}: 引用文件不存在: {m.group(0)}')
            continue
        if '/' not in ref and ref not in TOP_LEVEL_FILES:
            warns.append(f'{rel}: 省略目录的引用（建议写全路径）: {m.group(0)}')
        n = sum(1 for _ in open(full, encoding='utf-8', errors='ignore'))
        if l1 < 1 or l1 > n or (l2 and (int(l2) < l1 or int(l2) > n)):
            problems.append(f'{rel}: 行号越界: {m.group(0)}（文件共 {n} 行）')
    return problems, warns


def check_links(path):
    rel = os.path.relpath(path, REPO)
    problems, warns = [], []
    txt = open(path, encoding='utf-8', errors='ignore').read()
    for m in LINK_RE.finditer(txt):
        target = m.group(1)
        if target.startswith(('http://', 'https://', 'mailto:', '#')):
            continue
        tpath, _, anchor = target.partition('#')
        if not tpath:
            if anchor and anchor.lower() not in {github_slug(h) for h in headings(path)}:
                warns.append(f'{rel}: 同文档锚点未找到: {target}')
            continue
        resolved = os.path.normpath(os.path.join(os.path.dirname(path), tpath))
        if not os.path.exists(resolved):
            problems.append(f'{rel}: 链接目标不存在: {target}')
            continue
        repo_rel = os.path.relpath(resolved, REPO)
        if repo_rel.startswith('docs/'):
            if rel.startswith('documentation/'):
                problems.append(f'{rel}: 链接指向已删除的旧版 docs/ 目录（应改到 documentation/ 新路径）: {target}')
            else:
                warns.append(f'{rel}: 链接指向已删除的旧版 docs/ 目录（应链 documentation/ 新路径）: {target}')
        if anchor and resolved.endswith('.md'):
            if anchor.lower() not in {github_slug(h) for h in headings(resolved)}:
                warns.append(f'{rel}: 锚点未找到: {target}')
    return problems, warns


def collect_files():
    doc_files = []
    for root, _, files in os.walk(NEW):
        relroot = os.path.relpath(root, NEW)
        if relroot.startswith(SKIP_LINK_DIRS):
            continue
        for f in files:
            if f.endswith('.md'):
                doc_files.append(os.path.join(root, f))
    other_files = []
    for d in ('', 'pages', 'validation', 'deploy', 'integrations', 'temporal-rules', 'rules', 'tasks', 'proto', 'schema'):
        base = os.path.join(REPO, d) if d else REPO
        for root, dirs, files in os.walk(base):
            if d == '' and root != REPO:
                continue
            dirs[:] = [x for x in dirs if x not in ('node_modules', '.git', 'dist', 'docs', 'documentation', 'target')]
            if '/runs/' in root or 'validation/triage/runs' in root or 'validation/ssh-decoy/evidence' in root:
                continue
            for f in files:
                if f.endswith('.md'):
                    other_files.append(os.path.join(root, f))
    return sorted(set(doc_files)), sorted(set(other_files))


def main():
    args = set(sys.argv[1:])
    do_cites = '--links' not in args
    do_links = '--cites' not in args
    doc_files, other_files = collect_files()
    total_p = total_w = total_c = 0
    for p in doc_files:
        probs, warns = [], []
        rel = os.path.relpath(p, NEW)
        if do_cites and not rel.startswith(SKIP_CITE_DIRS):
            cp, cw = check_cites(p)
            probs += cp
            warns += cw
            total_c += len(CITE_RE.findall(open(p, encoding='utf-8', errors='ignore').read()))
        if do_links:
            lp, lw = check_links(p)
            probs += lp
            warns += lw
        for x in probs:
            print('ERROR:', x)
        for x in warns:
            print('WARN :', x)
        total_p += len(probs)
        total_w += len(warns)
    if do_links:
        for p in other_files:
            probs, warns = check_links(p)
            for x in probs:
                print('ERROR:', x)
            for x in warns:
                print('WARN :', x)
            total_p += len(probs)
            total_w += len(warns)
    print(f'\n检查 {len(doc_files)} 篇 documentation/ 文档'
          + (f'（{total_c} 处行号引用）' if do_cites else '')
          + f' 与 {len(other_files)} 篇仓库其他 .md：{total_p} 错误, {total_w} 提示')
    return 1 if total_p else 0


if __name__ == '__main__':
    sys.exit(main())
