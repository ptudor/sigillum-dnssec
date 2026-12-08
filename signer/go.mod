module github.com/ptudor/sigillum-dnssec/signer

go 1.27.0

// Use the release toolchain from .go-version when Go selects a toolchain.
// The go directive above is the minimum the source needs: crypto/mldsa, which
// implements DNSSEC algorithm 18 (ML-DSA-44), first shipped in Go 1.27.
toolchain go1.27.4

// Imported zones may still depend on legacy RSA keys below Go's modern
// 1024-bit floor. The signer never generates them, but takeover must be able
// to use them when they are the working half of a parent-trusted chain.
godebug rsa1024min=0

require (
	github.com/miekg/dns v1.1.73
	github.com/pelletier/go-toml/v2 v2.4.3
	github.com/prometheus/client_golang v1.25.0
	github.com/prometheus/client_model v0.6.3
	github.com/spf13/cobra v1.10.2
)

require (
	github.com/beorn7/perks v1.0.1 // indirect
	github.com/cespare/xxhash/v2 v2.3.0 // indirect
	github.com/inconshreveable/mousetrap v1.1.0 // indirect
	github.com/munnerz/goautoneg v0.0.0-20191010083416-a7dc8b61c822 // indirect
	github.com/pandatix/go-abnf v0.5.5 // indirect
	github.com/prometheus/common v0.73.1 // indirect
	github.com/prometheus/procfs v0.23.0 // indirect
	github.com/spf13/pflag v1.1.0 // indirect
	golang.org/x/net v0.62.0 // indirect
	golang.org/x/sys v0.50.0 // indirect
	google.golang.org/protobuf v1.36.12 // indirect
)
