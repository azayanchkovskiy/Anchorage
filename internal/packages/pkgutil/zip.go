package pkgutil

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

// Zip limits of uploaded and proxied archives (Composer dists, Go module
// zips). archive/zip allocates one *zip.File (a few hundred bytes) per
// 46-byte central-directory record before the caller sees any entry, and
// the record count in the end-of-central-directory record is only checked
// modulo 65536, so a small upload with millions of empty entries would
// exhaust memory (R15: zip central-directory bomb). OpenZip bounds the
// bytes between the start of the central directory and the end of the file
// before parsing it, then the number of entries.
var (
	// MaxZipDirectoryBytes bounds the central directory (about 350k minimal
	// entries). Real Composer and Go archives need well under 2 MiB.
	MaxZipDirectoryBytes int64 = 16 << 20
	// MaxZipEntries bounds the number of entries of an archive.
	MaxZipEntries = 100000
)

// ErrZipTooManyEntries: the archive's central directory exceeds the limits.
var ErrZipTooManyEntries = errors.New("archive has too many entries")

const (
	eocdLen       = 22
	eocdSig       = 0x06054b50
	eocd64LocSig  = 0x07064b50
	eocd64LocLen  = 20
	eocd64Sig     = 0x06064b50
	eocd64Len     = 56
	maxCommentLen = 65535
)

// OpenZip is zip.NewReader with the central-directory limits above. Errors
// other than ErrZipTooManyEntries come from archive/zip (or are
// zip.ErrFormat for a missing end record).
func OpenZip(ra io.ReaderAt, size int64) (*zip.Reader, error) {
	span, err := zipDirectorySpan(ra, size)
	if err != nil {
		return nil, err
	}
	if span > MaxZipDirectoryBytes {
		return nil, fmt.Errorf("%w: central directory of %d bytes (limit %d)", ErrZipTooManyEntries, span, MaxZipDirectoryBytes)
	}
	zr, err := zip.NewReader(ra, size)
	if err != nil {
		return nil, err
	}
	if len(zr.File) > MaxZipEntries {
		return nil, fmt.Errorf("%w: %d entries (limit %d)", ErrZipTooManyEntries, len(zr.File), MaxZipEntries)
	}
	return zr, nil
}

// zipDirectorySpan returns how many bytes archive/zip may parse as central
// directory records: from the directory offset recorded in the end record
// (zip64 when present) to the end of the file. It assumes no prefix before
// the archive, which gives the largest (most conservative) span.
func zipDirectorySpan(ra io.ReaderAt, size int64) (int64, error) {
	if size < eocdLen {
		return 0, zip.ErrFormat
	}
	n := int64(eocdLen + maxCommentLen)
	if n > size {
		n = size
	}
	buf := make([]byte, n)
	if _, err := ra.ReadAt(buf, size-n); err != nil && !errors.Is(err, io.EOF) {
		return 0, err
	}
	// The last end-of-central-directory signature wins, like archive/zip.
	sig := []byte{0x50, 0x4b, 0x05, 0x06}
	i := bytes.LastIndex(buf[:len(buf)-eocdLen+4], sig)
	if i < 0 {
		return 0, zip.ErrFormat
	}
	eocdOff := size - n + int64(i)
	rec := buf[i : i+eocdLen]
	dirOff := int64(binary.LittleEndian.Uint32(rec[16:20]))
	if dirOff == 0xffffffff || binary.LittleEndian.Uint16(rec[10:12]) == 0xffff {
		// zip64: the locator sits right before the end record.
		if loc := eocdOff - eocd64LocLen; loc >= 0 {
			lb := make([]byte, eocd64LocLen)
			if _, err := ra.ReadAt(lb, loc); err == nil && binary.LittleEndian.Uint32(lb[0:4]) == eocd64LocSig {
				off := binary.LittleEndian.Uint64(lb[8:16])
				if off > uint64(size-eocd64Len) {
					return 0, zip.ErrFormat
				}
				eb := make([]byte, eocd64Len)
				if _, err := ra.ReadAt(eb, int64(off)); err != nil {
					return 0, err
				}
				if binary.LittleEndian.Uint32(eb[0:4]) != eocd64Sig {
					return 0, zip.ErrFormat
				}
				d := binary.LittleEndian.Uint64(eb[48:56])
				if d > uint64(size) {
					return 0, zip.ErrFormat
				}
				dirOff = int64(d)
			}
		}
	}
	if dirOff < 0 || dirOff > size {
		return 0, zip.ErrFormat
	}
	return size - dirOff, nil
}
