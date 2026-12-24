package inspect

import (
	"io"

	"github.com/andybalholm/brotli"
	"github.com/klauspost/compress/zstd"

	"github.com/irisariuan/snake-core/shared/content"
)

// Decoder decompresses the encodings a router can match in besides those
// package content knows by itself.
func Decoder(encoding string, r io.Reader) io.ReadCloser {
	switch encoding {
	case "br":
		return io.NopCloser(brotli.NewReader(r))
	case "zstd":
		return content.Lazy(func() (io.ReadCloser, error) {
			d, err := zstd.NewReader(r, zstd.WithDecoderConcurrency(1), zstd.WithDecoderMaxMemory(64<<20))
			if err != nil {
				return nil, err
			}
			return d.IOReadCloser(), nil
		})
	}
	return nil
}
