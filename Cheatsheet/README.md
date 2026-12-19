---
tags:
  - CTF
  - Python
  - BeautifulSoup
  - Cheatsheet
---

# BeautifulSoup (`bs4`) データ抽出チートシート

CTF（Web問題やForensicのSVG/HTML解析）ですぐに使い回せるデータ抽出パターン集。

## 0. 基本のセットアップ（決まり文句）

まずはファイルを読み込んで `soup` という操作用のオブジェクトを作成する。

```python
from bs4 import BeautifulSoup

# ローカルのHTML / SVGファイルを読み込む場合
with open("target.html", "r", encoding="utf-8") as f:
    # HTMLの場合は "html.parser"、SVGやXMLの場合は "xml" を指定
    soup = BeautifulSoup(f.read(), "html.parser")
```

> [!NOTE] `requests` と組み合わせる場合
> Webページから直接取得したレスポンスを使う場合は `soup = BeautifulSoup(res.text, "html.parser")` にする。

---

## 1. タグの「中身（テキスト）」を抜き出す

`<tspan>a</tspan>` や `<p>flag</p>` などの文字を取り出すパターン。

### 特定のタグを「全部」集めて文字をつなげる（最頻出）
```python
# 例：<tspan> の中身をすべて連結して1行にする
text = "".join([t.text for t in soup.find_all("tspan")])
print(text)
```

### 特定のタグを「1つだけ（最初に見つかったもの）」取り出す
```python
# 例：最初の <h1> タグの文字を取得
print(soup.find("h1").text)
```

### ファイル全体の「見えるテキスト」だけを丸ごと抜き出す
```python
# タグをすべて無視してテキストだけ取得（改行区切り）
print(soup.get_text())
```

---

## 2. タグの「属性値（href, src, data-* など）」を抜き出す

リンク先URLや、タグの中に隠された隠し属性（`data-secret="..."` など）を取り出すパターン。

### リンク（`<a>` タグの `href`）をすべて抜き出す
```python
for a in soup.find_all("a"):
    print(a.get("href"))  # 属性がない場合でもエラーにならない安全な書き方
```

### 特定の属性を持つタグだけを探して値を抜く
```python
# 例：data-flag 属性を持っている <div data-flag="p"> を全部探す
chars = [t["data-flag"] for t in soup.find_all(attrs={"data-flag": True})]
print("".join(chars))
```

---

## 3. 「id」や「class」で絞り込んで抜き出す

特定の場所にあるデータだけを狙い撃ちするパターン。

### `id` で指定する（例：`<div id="flag">...</div>`）
```python
print(soup.find(id="flag").text)
```

### `class` で指定する（例：`<span class="secret">...</span>`）
```python
# classはPythonの予約語なので、後ろにアンダースコア「_」を付ける
secrets = [t.text for t in soup.find_all(class_="secret")]
print("".join(secrets))
```

### CSSセレクタで直感的に指定する（開発者ツールと相性が良い）
```python
# # は id、. は class を表す（例：<div id="main"> の中の <p class="text">）
for p in soup.select("#main p.text"):
    print(p.text)
```

---

## 4. 「HTML/XMLコメント（`<!-- ... -->`）」を抜き出す

開発者ツールでは目立ちにくい「コメントアウトされたメモやフラグ」を一括で探す定番のテクニック。

```python
from bs4 import Comment

# ファイル内のすべての <!-- コメント --> を表示する
comments = soup.find_all(string=lambda text: isinstance(text, Comment))
for c in comments:
    print(c)
```

---

## 💡 シェルから直接実行するワンライナー版

ファイルを作らずにターミナルから一瞬で抜きたいときは、以下のように1行で書ける（`"tspan"` の部分を書き換えて使う）。

```bash
python3 -c 'from bs4 import BeautifulSoup; soup = BeautifulSoup(open("target.svg"), "xml"); print("".join([t.text for t in soup.find_all("tspan")]))'
```

