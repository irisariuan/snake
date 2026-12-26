# Languages of the web page

The page is in English, 简体中文 (`zh-Hans`), 繁體中文 (`zh-Hant`), 日本語 (`ja`) and 한국어 (`ko`). It follows the browser's language; a language it does not have shows English.

```
app.js:  tx`Delete ${name}?`  ──key──►  internal/webui/lang/ja.json  ──GET /lang.js──►  window.SNAKE_LANG
                                        { "app": { "Delete {0}?": "…" },
daemon:  "no such policy"     ──key──►    "daemon": { "no such policy": "…" } }
```

## Add or change a text

1. Write it in English in the code, marked:
   - ``tx`Delete ${name}?` `` gives a string.
   - ``txn`Open ${link} first.` `` gives a list for `el()`, for a sentence with elements in it.
   - Mark whole sentences. Do not join pieces: the word order differs between languages. Write one text for one thing and one for several (`1 rule`, `${n} rules`).
   - One English text with two meanings: put a note behind `##`, which the page does not show: ``tx`never##expires` ``.
   - Leave names, protocol names, rule syntax and commands unmarked.
2. A new message of the daemon that the page shows (an error, an event, a check): add it to `daemon.txt`, with `{0}`, `{1}` for its values. The page finds it with `said()`; `api()` does this for the usual fields of an answer.
3. `node i18n/phrases.mjs --missing` (in `web/`) prints what has no translation. Add it to the four files in `internal/webui/lang/`.
4. `node i18n/phrases.mjs` sorts the files and drops texts that are gone.

`npm test` fails when a text is not marked, has no translation, or loses a value.

## Words

The same as in the apps (`i18n/README.md` in snake-app):

| English | 简体中文 | 繁體中文 | 日本語 | 한국어 |
|---|---|---|---|---|
| tunnel | 隧道 | 通道 | トンネル | 터널 |
| policy | 策略 | 策略 | ポリシー | 정책 |
| kill switch | 断网保护 | 斷網保護 | キルスイッチ | 킬 스위치 |
| leak protection | 防泄漏 | 防洩漏 | 漏洩防止 | 유출 방지 |
| helper (the device) | 辅助设备 | 輔助裝置 | ヘルパー | 도우미 |
| interception | 截取 | 擷取 | 傍受 | 가로채기 |
| pass | 通行证 | 通行證 | パス | 패스 |
| invite | 邀请 | 邀請 | 招待 | 초대 |
| Exits (the place) | 出口 | 出口 | 出口 | 출구 |
| Library (the place) | 资料库 | 資料庫 | ライブラリ | 보관함 |

The names of the pairing icons stay English: two devices may show different languages.
