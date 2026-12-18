# CommonPasswords.txt の出典（#567）

`CommonPasswords.txt` は、利用者が決めるパスワードを、よく使われるパスワードと照らすための一覧である（OWASP ASVS 5.0.0 6.2.4。`PasswordDenyList`）。

| 項目 | 値 |
|---|---|
| 出典 | 英国 National Cyber Security Centre（NCSC）が 2019/04/21 に公開した `PwnedPasswordTop100k.txt`（Troy Hunt の Pwned Passwords のうち、出現の多い上位 10 万件） |
| 元の URL | `https://www.ncsc.gov.uk/static-assets/documents/PwnedPasswordTop100k.txt`（今は 404） |
| 取得元 | Internet Archive の 2019/04/22 08:08:36（UTC）の写し（`https://web.archive.org/web/20190422080836id_/https://www.ncsc.gov.uk/static-assets/documents/PwnedPasswordTop100k.txt`） |
| 中身 | **原本のバイト列のまま**（10 万行・CRLF・942,782 バイト）。SHA-1 は Internet Archive の索引の値（Base32 `2ESA44IBJD2XDNR3DMIRSYG5YBAEW3Z3`）と一致する。`.gitattributes` で改行の変換を止めている |
| ライセンス | Contains public sector information licensed under the Open Government Licence v3.0（`https://www.nationalarchives.gov.uk/doc/open-government-licence/version/3/`） |

- 原本には、文字化けした行（非 ASCII の 241 行）と、大文字・小文字だけが違う行が含まれる。照合は大文字・小文字を区別しないので、そのまま使う
- 配備が一覧を足すなら、設定 `PasswordDenyListFilePath`（`13_CONFIGURATION.md`）
