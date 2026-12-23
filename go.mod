module github.com/irisariuan/snake

go 1.26.12

require (
	github.com/andybalholm/brotli v1.3.0
	github.com/florianl/go-nfqueue/v2 v2.1.0
	github.com/irisariuan/snake-core/shared v0.0.0-20261223080313-49b96285a572
	github.com/irisariuan/snakey-protocol v0.5.1-0.20261222184422-f975026b6fee
	github.com/klauspost/compress v1.20.5
	github.com/mdlayher/netlink v1.11.2
	golang.org/x/crypto v0.58.0
	golang.org/x/net v0.62.0
	golang.org/x/sys v0.49.0
	golang.org/x/text v0.43.0
	rsc.io/qr v0.2.0
)

require (
	filippo.io/nistec v0.0.4 // indirect
	github.com/coder/websocket v1.8.16 // indirect
	github.com/dunglas/httpsfv v1.1.1 // indirect
	github.com/flynn/noise v1.1.0 // indirect
	github.com/google/go-cmp v0.7.0 // indirect
	github.com/mdlayher/socket v0.8.0 // indirect
	github.com/quic-go/qpack v0.6.0 // indirect
	github.com/quic-go/quic-go v0.66.0 // indirect
	github.com/yosida95/uritemplate/v3 v3.0.2 // indirect
	golang.org/x/sync v0.24.0 // indirect
	golang.zx2c4.com/wintun v0.0.0-20230126152724-0fa3db229ce2 // indirect
	golang.zx2c4.com/wireguard v0.0.0-20261024220952-b3bc704ef0ee // indirect
)

replace github.com/quic-go/quic-go => github.com/irisariuan/snakey-protocol/third_party/quic-go v0.0.0-20261222184422-f975026b6fee
