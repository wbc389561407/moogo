#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
moogo — bookmark_import.py
浏览器书签文件解析（Netscape Bookmark File Format），仅依赖 Python 标准库。

Chrome / Edge / Firefox / Safari 导出的书签都是同一种 HTML 格式：

    <!DOCTYPE NETSCAPE-Bookmark-file-1>
    <META CHARSET="UTF-8">
    <TITLE>Bookmarks</TITLE>
    <H1>Bookmarks</H1>
    <DL><p>
        <DT><H3 ADD_DATE="..." PERSONAL_TOOLBAR_FOLDER="true">书签栏</H3>
        <DL><p>
            <DT><A HREF="https://example.com/" ADD_DATE="..." ICON="data:image/png;base64,...">名称</A>
        </DL><p>
    </DL><p>

文件夹用「<H3>文件夹名</H3> + 紧随其后的 <DL>」表达，可以多层嵌套。
解析结果保持书签文件里的先后顺序（书签栏在最前，其余文件夹按导出顺序）。

只保留 http / https 网址；javascript: 书签小程序、feed: 等无法作为导航卡片打开的条目会被跳过。
"""

import base64
import binascii
import re
from html.parser import HTMLParser
from urllib.parse import urlsplit

# 单个书签文件最多解析的条目数（防止超大文件占用过多内存）
MAX_ENTRIES = 5000
# 书签文件里内嵌图标（ICON="data:..."）的大小上限，与卡片图标上传上限一致
MAX_EMBEDDED_ICON = 512 * 1024

_CHARSET_RE = re.compile(rb'charset\s*=\s*["\']?\s*([A-Za-z0-9_\-]+)', re.I)
_DATA_URI_RE = re.compile(r'^data:image/[a-zA-Z0-9.+-]+;base64,(.*)$', re.S)


def decode_bookmark_bytes(raw):
    """把书签文件字节解码为文本。

    依次尝试：UTF-8（带或不带 BOM）→ 文件头 META 里声明的 charset → GB18030。
    """
    if isinstance(raw, str):
        return raw
    try:
        return raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        pass
    m = _CHARSET_RE.search(raw[:2048])
    if m:
        try:
            return raw.decode(m.group(1).decode("ascii"), errors="strict")
        except (LookupError, UnicodeDecodeError):
            pass
    return raw.decode("gb18030", errors="replace")


def _clean(text):
    """压缩空白：标签内的换行和连续空格合并为一个空格"""
    return re.sub(r"\s+", " ", text or "").strip()


def _decode_data_uri(value):
    """解析 data:image/...;base64,... 图标，返回字节；格式不对或过大返回 None"""
    if not value:
        return None
    m = _DATA_URI_RE.match(value.strip())
    if not m:
        return None
    encoded = re.sub(r"\s+", "", m.group(1))
    try:
        data = base64.b64decode(encoded, validate=False)
    except (binascii.Error, ValueError):
        return None
    if not data or len(data) > MAX_EMBEDDED_ICON:
        return None
    return data


def url_host_port(url):
    """取网址的主机名和端口（未写端口时按协议默认值 80 / 443）。

    返回 (host, port)；不是 http/https 网址时返回 (None, None)。
    """
    try:
        parts = urlsplit((url or "").strip())
    except ValueError:
        return None, None
    if parts.scheme not in ("http", "https"):
        return None, None
    host = (parts.hostname or "").strip().lower()
    if not host:
        return None, None
    try:
        port = parts.port
    except ValueError:
        port = None
    if port is None:
        port = 443 if parts.scheme == "https" else 80
    return host, port


class _BookmarkParser(HTMLParser):
    """把书签 HTML 解析为条目列表"""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.entries = []          # [{"name", "url", "folder", "icon"}]
        self.skipped = 0            # 无法作为导航卡片打开的条目数
        self.truncated = False
        self._folders = []          # 当前打开的文件夹路径（栈）
        self._pending_folder = None  # 刚读完的 <H3>，等下一个 <DL> 出现时入栈
        self._capture = None        # 正在读取文本的标签：'h3' 或 'a'
        self._text = []
        self._link = None           # 正在读取的 <A> 的属性

    # ---- 标签处理 ----

    def handle_starttag(self, tag, attrs):
        tag = tag.lower()
        if tag == "dl":
            # 最外层 <DL> 之前没有 <H3>，对应根目录（folder 为空字符串）
            self._folders.append(self._pending_folder or "")
            self._pending_folder = None
        elif tag == "h3":
            self._capture = "h3"
            self._text = []
        elif tag == "a":
            attr = dict(attrs)
            self._link = {"href": attr.get("href") or "", "icon": attr.get("icon") or ""}
            self._capture = "a"
            self._text = []

    def handle_endtag(self, tag):
        tag = tag.lower()
        if tag == "dl":
            if self._folders:
                self._folders.pop()
        elif tag == "h3" and self._capture == "h3":
            self._pending_folder = _clean("".join(self._text))
            self._capture = None
        elif tag == "a" and self._capture == "a":
            self._add_entry()
            self._capture = None
            self._link = None

    def handle_data(self, data):
        if self._capture:
            self._text.append(data)

    # ---- 条目处理 ----

    def _add_entry(self):
        link = self._link or {}
        url = (link.get("href") or "").strip()
        host, port = url_host_port(url)
        if not host:
            self.skipped += 1
            return
        if len(self.entries) >= MAX_ENTRIES:
            self.truncated = True
            return
        name = _clean("".join(self._text)) or host
        self.entries.append({
            "name": name,
            "url": url,
            "folder": "/".join(f for f in self._folders if f),
            "icon": _decode_data_uri(link.get("icon")),
        })


def parse_bookmarks(raw):
    """解析书签文件。

    参数 raw 为文件内容（bytes 或已解码的 str）。
    返回 (entries, info)：
      entries: [{"name", "url", "folder", "icon"}]，icon 为内嵌图标的字节或 None
      info:    {"total", "skipped", "truncated"}，total 为书签文件里的条目总数
    """
    parser = _BookmarkParser()
    parser.feed(decode_bookmark_bytes(raw))
    parser.close()
    info = {
        "total": len(parser.entries) + parser.skipped,
        "skipped": parser.skipped,
        "truncated": parser.truncated,
    }
    return parser.entries, info
