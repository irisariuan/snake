# Build, test, release

## Build

You need Go 1.26 or newer, and Node.js 22 for the web page.

```sh
make arm64         # dist/snake-arm64
make armv7         # dist/snake-armv7
make web           # only the web page
make helper-images # the Docker images for a helper device; needs Docker
```

`go build ./cmd/snake` works too. If `make web` never ran, the page only says that it was not
built.

## Where things are

| Folder | What it is |
|---|---|
| `cmd/snake` | the commands |
| `internal/` | the daemon: rules, tunnels, health checks, DNS, the web server |
| `web/` | the page: [Astro](https://astro.build), [React](https://react.dev) and [Tailwind CSS](https://tailwindcss.com) |
| `web/i18n/` | [its translations](../web/i18n/README.md) |
| `testdata/` | a sample of the settings file |

What the router and the Snake Apps both need is in the module
[`shared`](https://github.com/irisariuan/snake-core/tree/main/shared) of snake-core:
decisions, WireGuard files, reading server names, interception. Reading and matching rules is in
[snake-hiss](https://github.com/irisariuan/snake-hiss). `go.mod` names one commit of each. The
first brings the second along. After a change there:

```sh
go get github.com/irisariuan/snake-core/shared@<commit>
go get github.com/irisariuan/snake-hiss@<commit>      # only for one that is newer
```

### The web page

- `web/src/pages/index.astro` is the frame, `web/src/scripts/app.js` draws the pages from the
  API, and `web/src/components/` has React parts that it puts in place (`react-bridge.js`).
- React is compiled by Vite's own plugin. Astro's React integration would add a second script,
  and the router's page can have only one.
- Tailwind's classes have the prefix `tw:`, and its reset is off, because the same styles run
  inside the router's own page.
- The result is one file with everything in it, in `internal/webui/build/site`. The program
  carries it inside.

## Test

```sh
make test          # builds the page, then all Go tests
make integration   # real iptables, ipset, dnsmasq and OpenVPN, in a network of their own; as root
make ui-test       # the page's tests, and a visit to every screen in a browser
make ui-dev        # the page with made-up data, at http://127.0.0.1:18444 (token "testtoken")
```

`make ui-test` needs Chromium: `cd web && npx playwright install chromium`, or set `PW_CHROMIUM`
to one you have. CI does not run it, so run it by hand after a change to the page. CI runs
`make test` and `make integration` for each push, and fails when an integration test skipped
itself.

## Release

**Every push to `main` goes to the routers.** Those that update by themselves install it.

| Push to | Makes |
|---|---|
| `main` | a release: the next patch version, or the one in `.release-version` while that is ahead |
| `experiment` | a test build, `v<version in .experiment-version>-exp.<n>`, as a pre-release |
| a tag such as `v1.3.0` | that version |

- `[skip release]` in the message of the newest commit: no release.
- The workflow **Release** can also be run by hand, with a tag.
- A release is announced on an [ntfy](https://ntfy.sh) topic, so that routers look at once. The
  repository's variable `NTFY_TOPIC_URL` changes the topic. Its default must be the same as
  `DefaultNoticeURL` in `internal/update/notice.go`.

**When 2.3.0 becomes a release,** take the marks "test builds of 2.3.0 only" out of the
documents, and the table of page names out of the README.

## Change these documents

A change that alters what Snake does changes its document in the same pull request. The workflow
`docs` checks the links, and copies the documents of `main` to the
[wiki](https://github.com/irisariuan/snake/wiki). Edits in the wiki are lost.
