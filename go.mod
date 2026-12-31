module github.com/irisariuan/snake

go 1.26.12

require (
	github.com/andybalholm/brotli v1.3.0
	github.com/florianl/go-nfqueue/v2 v2.1.0
	github.com/irisariuan/snake-core/shared v0.0.0-20261231162015-0f05d31e14f9
	github.com/irisariuan/snake-hiss v0.0.0-20261231170208-fe494522ac51
	github.com/irisariuan/snakey-protocol v0.8.1-0.20261229094140-76719add0007
	github.com/klauspost/compress v1.21.0
	github.com/mdlayher/netlink v1.11.2
	golang.org/x/crypto v0.62.0
	golang.org/x/net v0.65.0
	golang.org/x/sys v0.51.0
	golang.org/x/text v0.45.0
	rsc.io/qr v0.2.0
)

require (
	filippo.io/nistec v0.0.4 // indirect
	github.com/coder/websocket v1.8.17 // indirect
	github.com/dunglas/httpsfv v1.1.2 // indirect
	github.com/dustin/go-humanize v1.1.0 // indirect
	github.com/flynn/noise v1.1.0 // indirect
	github.com/google/go-cmp v0.7.0 // indirect
	github.com/google/uuid v1.6.0 // indirect
	github.com/mattn/go-isatty v0.0.24 // indirect
	github.com/mdlayher/socket v0.8.0 // indirect
	github.com/ncruces/go-strftime v1.1.0 // indirect
	github.com/quic-go/qpack v0.6.0 // indirect
	github.com/quic-go/quic-go v0.67.0 // indirect
	github.com/remyoudompheng/bigfft v0.0.0-20230129092748-24d4a6f8daec // indirect
	github.com/yosida95/uritemplate/v3 v3.0.2 // indirect
	golang.org/x/sync v0.25.0 // indirect
	golang.zx2c4.com/wintun v0.0.0-20230126152724-0fa3db229ce2 // indirect
	golang.zx2c4.com/wireguard v0.0.0-20261024220952-b3bc704ef0ee // indirect
	modernc.org/libc v1.83.0 // indirect
	modernc.org/libquickjs v0.16.0 // indirect
	modernc.org/mathutil v1.7.1 // indirect
	modernc.org/memory v1.13.1 // indirect
	modernc.org/quickjs v0.28.0 // indirect
)

replace github.com/quic-go/quic-go => github.com/irisariuan/snakey-protocol/third_party/quic-go v0.0.0-20261223201312-482b75d4c1f7

// The JavaScript engine of extensions, as snake-core changed it: bump it with shared.
replace modernc.org/libquickjs => github.com/irisariuan/snake-core/third_party/libquickjs v0.0.0-20261231093230-34bd2ef99d49
