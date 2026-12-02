package xxhash

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"math"
	"strings"
	"testing"
)

func TestAll(t *testing.T) {
	// Exactly 63 characters, which exercises all code paths.
	const s63 = "Call me Ishmael. Some years ago--never mind how long precisely-"
	for _, tt := range []struct {
		input string
		seed  uint64
		want  uint64
	}{
		{"", 0, 0xef46db3751d8e999},
		{"a", 0, 0xd24ec4f1a98c6e5b},
		{"as", 0, 0x1c330fb2d66be179},
		{"asd", 0, 0x631c37ce72a97393},
		{"asdf", 0, 0x415872f599cea71e},
		{s63, 0, 0x02a2e85470d6fd96},

		{"", 123, 0xe0db84de91f3e198},
		{"asdf", math.MaxUint64, 0x9a2fd8473be539b6},
		{s63, 54321, 0x1736d186daf5d1cd},
	} {
		lastChunkSize := len(tt.input)
		if lastChunkSize == 0 {
			lastChunkSize = 1
		}
		var name string
		if tt.input == "" {
			name = "input=empty"
		} else if len(tt.input) > 10 {
			name = fmt.Sprintf("input=len-%d", len(tt.input))
		} else {
			name = fmt.Sprintf("input=%q", tt.input)
		}
		if tt.seed != 0 {
			name += fmt.Sprintf(",seed=%d", tt.seed)
		}
		for chunkSize := 1; chunkSize <= lastChunkSize; chunkSize++ {
			name := fmt.Sprintf("%s,chunkSize=%d", name, chunkSize)
			t.Run(name, func(t *testing.T) {
				testDigest(t, tt.input, tt.seed, chunkSize, tt.want)
			})
		}
		if tt.seed == 0 {
			t.Run(name, func(t *testing.T) { testSum(t, tt.input, tt.want) })
		}
	}
}

func testDigest(t *testing.T, input string, seed uint64, chunkSize int, want uint64) {
	d := NewWithSeed(seed)
	ds := NewWithSeed(seed) // uses WriteString
	for i := 0; i < len(input); i += chunkSize {
		chunk := input[i:]
		if len(chunk) > chunkSize {
			chunk = chunk[:chunkSize]
		}
		n, err := d.Write([]byte(chunk))
		if err != nil || n != len(chunk) {
			t.Fatalf("Digest.Write: got (%d, %v); want (%d, nil)", n, err, len(chunk))
		}
		n, err = ds.WriteString(chunk)
		if err != nil || n != len(chunk) {
			t.Fatalf("Digest.WriteString: got (%d, %v); want (%d, nil)", n, err, len(chunk))
		}
	}
	if got := d.Sum64(); got != want {
		t.Fatalf("Digest.Sum64: got 0x%x; want 0x%x", got, want)
	}
	if got := ds.Sum64(); got != want {
		t.Fatalf("Digest.Sum64 (WriteString): got 0x%x; want 0x%x", got, want)
	}
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], want)
	if got := d.Sum(nil); !bytes.Equal(got, b[:]) {
		t.Fatalf("Sum: got %v; want %v", got, b[:])
	}
}

func testSum(t *testing.T, input string, want uint64) {
	if got := Sum64([]byte(input)); got != want {
		t.Fatalf("Sum64: got 0x%x; want 0x%x", got, want)
	}
	if got := Sum64String(input); got != want {
		t.Fatalf("Sum64String: got 0x%x; want 0x%x", got, want)
	}
}

// testPattern returns the deterministic input used by the reference vectors.
// It matches the pattern from the upstream xxHash sanity test (byte i equals
// (i * 2654435761) mod 256), and the want values below were produced with the
// xxHash C library (v0.8.4) so the table is an external source of truth rather
// than a snapshot of this package's own output.
func testPattern(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(uint32(i) * 2654435761)
	}
	return b
}

// goldenXXH64 spans every tail width (0..31 bytes) plus the block boundaries,
// which is what the one-shot and streaming paths have to agree on after a
// checkpoint is restored on a different architecture.
var goldenXXH64 = []struct {
	n    int
	want uint64
}{
	{n: 0, want: 0xef46db3751d8e999},
	{n: 1, want: 0xe934a84adb052768},
	{n: 2, want: 0x66aac634c955ef88},
	{n: 3, want: 0xaa015b3a603365b7},
	{n: 4, want: 0x54c88999e38f35dd},
	{n: 5, want: 0xdf599e55b68d105a},
	{n: 6, want: 0x9b18de88da62a046},
	{n: 7, want: 0x79e572653952ed0d},
	{n: 8, want: 0xb4a75dfb0fff4f4a},
	{n: 9, want: 0xac60a46b8d677331},
	{n: 10, want: 0xd0a7d984f5cc2a59},
	{n: 11, want: 0x70bf7e72707a73af},
	{n: 12, want: 0xd87444cd05ac3148},
	{n: 13, want: 0x22ff1bde244e0f64},
	{n: 14, want: 0x70f546d820350bbe},
	{n: 15, want: 0x863f68925cf49a39},
	{n: 16, want: 0xafe726602ca3eefc},
	{n: 17, want: 0x4205db708705bcce},
	{n: 18, want: 0xe9b402bf1465b810},
	{n: 19, want: 0x2b90f8389bea45d4},
	{n: 20, want: 0xef1da047c3c83128},
	{n: 21, want: 0xf8164b70bc569751},
	{n: 22, want: 0x7b619080b79f866f},
	{n: 23, want: 0x887e1b9ce1460f82},
	{n: 24, want: 0xc4a0311de21ead20},
	{n: 25, want: 0x8a7daf20ef9d51f7},
	{n: 26, want: 0x2ecc6d53c288fb90},
	{n: 27, want: 0xf5c9ce806e4db6e5},
	{n: 28, want: 0xe1cd8a98c6adce4e},
	{n: 29, want: 0xe2666fa71b18494d},
	{n: 30, want: 0xe93951c54898ee2f},
	{n: 31, want: 0xdd4ad1d39bea8aec},
	{n: 32, want: 0x647cd9f025ef3381},
	{n: 33, want: 0x7034fa22a2da9132},
	{n: 34, want: 0x686d34943d5e31d4},
	{n: 35, want: 0x92d03bf2a1d9388f},
	{n: 36, want: 0xf0203a175ecc4192},
	{n: 39, want: 0xed741e573f0001e2},
	{n: 40, want: 0xd8e900781d0aac78},
	{n: 47, want: 0x970342b857ccb73f},
	{n: 48, want: 0x1f173ccdcbc98f96},
	{n: 63, want: 0xc29f7fa310c47908},
	{n: 64, want: 0x4f4e1af3ce5692b5},
	{n: 65, want: 0xaa6977e39c5898b4},
	{n: 95, want: 0x000dd559b2f66c17},
	{n: 96, want: 0x673b4336d685398c},
	{n: 97, want: 0x0a6ba80c6d326084},
	{n: 100, want: 0x32eb11a1bbcce185},
	{n: 127, want: 0x3ad1691a5db6f130},
	{n: 128, want: 0x44990bd00fe13abc},
	{n: 129, want: 0xc2b168af9bab9afb},
	{n: 160, want: 0xece27693c8f41354},
	{n: 255, want: 0x3d58c258a1f86d80},
	{n: 256, want: 0x30f9114b66f223bf},
	{n: 257, want: 0x798924549e7083cb},
}

// TestVectors pins every tail width against reference xxH64 values. On
// architectures with assembly this exercises Sum64 (the asm path); under
// -tags purego it exercises the shared finalize helper instead, so the two
// implementations are checked against the same external answers.
func TestVectors(t *testing.T) {
	for _, tt := range goldenXXH64 {
		in := testPattern(tt.n)
		t.Run(fmt.Sprintf("Sum64/n=%d", tt.n), func(t *testing.T) {
			if got := Sum64(in); got != tt.want {
				t.Fatalf("Sum64: got 0x%x; want 0x%x", got, tt.want)
			}
			if got := Sum64String(string(in)); got != tt.want {
				t.Fatalf("Sum64String: got 0x%x; want 0x%x", got, tt.want)
			}
		})
	}
}

// TestStreamingMatchesOneShot verifies that a Digest fed in arbitrary chunk
// sizes, including the chunk size that leaves a full 32-byte block buffered,
// always agrees with the one-shot Sum64. A divergence here means a checkpoint
// taken mid-stream would validate a good file as corrupt (or pass a bad one).
func TestStreamingMatchesOneShot(t *testing.T) {
	for _, tt := range goldenXXH64 {
		in := testPattern(tt.n)
		want := Sum64(in)
		for chunkSize := 1; chunkSize <= 33; chunkSize++ {
			name := fmt.Sprintf("n=%d,chunkSize=%d", tt.n, chunkSize)
			t.Run(name, func(t *testing.T) {
				d := New()
				for i := 0; i < len(in); i += chunkSize {
					end := i + chunkSize
					if end > len(in) {
						end = len(in)
					}
					if _, err := d.Write(in[i:end]); err != nil {
						t.Fatal(err)
					}
				}
				if got := d.Sum64(); got != want {
					t.Fatalf("Digest.Sum64: got 0x%x; want 0x%x", got, want)
				}
			})
		}
	}
}

// TestCheckpointRoundTrip restores a serialized Digest mid-stream on a fresh
// value and confirms the resumed hash equals the uninterrupted one-shot hash.
// This is the cache-checkpoint/architecture-switch scenario: MarshalBinary is
// architecture-independent, so a state written under asm must resume correctly
// under the pure-Go build and vice versa.
func TestCheckpointRoundTrip(t *testing.T) {
	for _, tt := range goldenXXH64 {
		if tt.n < 2 {
			continue
		}
		in := testPattern(tt.n)
		cut := tt.n / 2
		t.Run(fmt.Sprintf("n=%d", tt.n), func(t *testing.T) {
			d := New()
			if _, err := d.Write(in[:cut]); err != nil {
				t.Fatal(err)
			}
			state, err := d.MarshalBinary()
			if err != nil {
				t.Fatal(err)
			}
			resumed := New()
			if err := resumed.UnmarshalBinary(state); err != nil {
				t.Fatal(err)
			}
			if _, err := resumed.Write(in[cut:]); err != nil {
				t.Fatal(err)
			}
			if got, want := resumed.Sum64(), Sum64(in); got != want {
				t.Fatalf("resumed Digest: got 0x%x; want 0x%x", got, want)
			}
		})
	}
}

// TestSumAppend checks the hash.Hash contract that Sum appends to the supplied
// slice without mutating its existing contents and without clobbering the
// backing array beyond the appended bytes. Sum(nil) alone cannot catch a
// broken append or a width that disagrees with Size().
func TestSumAppend(t *testing.T) {
	prefix := []byte("prefix-")
	in := testPattern(40)
	d := New()
	if _, err := d.Write(in); err != nil {
		t.Fatal(err)
	}

	buf := make([]byte, len(prefix), len(prefix)+d.Size())
	copy(buf, prefix)
	out := d.Sum(buf)

	if got, want := len(out), len(prefix)+d.Size(); got != want {
		t.Fatalf("len(Sum): got %d; want %d", got, want)
	}
	if string(out[:len(prefix)]) != string(prefix) {
		t.Fatalf("Sum overwrote existing bytes: got %q; want %q", out[:len(prefix)], prefix)
	}
	var hash [8]byte
	binary.BigEndian.PutUint64(hash[:], d.Sum64())
	if !bytes.Equal(out[len(prefix):], hash[:]) {
		t.Fatalf("appended hash: got %x; want %x", out[len(prefix):], hash[:])
	}

	// A second Sum on a different destination must not alias the first result.
	again := d.Sum(nil)
	if !bytes.Equal(again, hash[:]) {
		t.Fatalf("Sum(nil): got %x; want %x", again, hash[:])
	}
}

func TestReset(t *testing.T) {
	parts := []string{"The quic", "k br", "o", "wn fox jumps", " ov", "er the lazy ", "dog."}
	d := New()
	for _, part := range parts {
		d.Write([]byte(part))
	}
	h0 := d.Sum64()

	d.Reset()
	d.Write([]byte(strings.Join(parts, "")))
	h1 := d.Sum64()

	if h0 != h1 {
		t.Errorf("0x%x != 0x%x", h0, h1)
	}
}

func TestResetWithSeed(t *testing.T) {
	parts := []string{"The quic", "k br", "o", "wn fox jumps", " ov", "er the lazy ", "dog."}
	d := NewWithSeed(123)
	for _, part := range parts {
		d.Write([]byte(part))
	}
	h0 := d.Sum64()

	d.ResetWithSeed(123)
	d.Write([]byte(strings.Join(parts, "")))
	h1 := d.Sum64()

	if h0 != h1 {
		t.Errorf("0x%x != 0x%x", h0, h1)
	}
}

func TestBinaryMarshaling(t *testing.T) {
	d := New()
	d.WriteString("abc")
	b, err := d.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	d = New()
	d.WriteString("junk")
	if err := d.UnmarshalBinary(b); err != nil {
		t.Fatal(err)
	}
	d.WriteString("def")
	if got, want := d.Sum64(), Sum64String("abcdef"); got != want {
		t.Fatalf("after MarshalBinary+UnmarshalBinary, got 0x%x; want 0x%x", got, want)
	}

	d0 := New()
	d1 := New()
	for i := 0; i < 64; i++ {
		b, err := d0.MarshalBinary()
		if err != nil {
			t.Fatal(err)
		}
		d0 = new(Digest)
		if err := d0.UnmarshalBinary(b); err != nil {
			t.Fatal(err)
		}
		if got, want := d0.Sum64(), d1.Sum64(); got != want {
			t.Fatalf("after %d Writes, unmarshaled Digest gave sum 0x%x; want 0x%x", i, got, want)
		}

		d0.Write([]byte{'a'})
		d1.Write([]byte{'a'})
	}
}

var sink uint64

func TestAllocs(t *testing.T) {
	const shortStr = "abcdefghijklmnop"
	// Sum64([]byte(shortString)) shouldn't allocate because the
	// intermediate []byte ought not to escape.
	// (See https://github.com/cespare/xxhash/pull/2.)
	t.Run("Sum64", func(t *testing.T) {
		testAllocs(t, func() {
			sink = Sum64([]byte(shortStr))
		})
	})
	// Creating and using a Digest shouldn't allocate because its methods
	// shouldn't make it escape. (A previous version of New returned a
	// hash.Hash64 which forces an allocation.)
	t.Run("Digest", func(t *testing.T) {
		b := []byte("asdf")
		testAllocs(t, func() {
			d := New()
			d.Write(b)
			sink = d.Sum64()
		})
	})
}

func testAllocs(t *testing.T, fn func()) {
	t.Helper()
	if allocs := int(testing.AllocsPerRun(10, fn)); allocs > 0 {
		t.Fatalf("got %d allocation(s) (want zero)", allocs)
	}
}
