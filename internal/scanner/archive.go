package scanner

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

const (
	MaxArchiveCompressedBytes   int64 = 50 * 1024 * 1024
	MaxArchiveUncompressedBytes int64 = 250 * 1024 * 1024
	MaxArchiveEntries                 = 10_000
	MaxArchiveDepth                   = 32
)

var (
	ErrZipSlip           = errors.New("archive entry attempts path traversal")
	ErrSymlinkEntry      = errors.New("archive contains forbidden symlink, hardlink, or special file")
	ErrArchiveTooLarge   = errors.New("archive exceeds uncompressed size or entry limit")
	ErrUnsupportedFormat = errors.New("unsupported archive format (expected .zip or .tar.gz)")
)

func sanitizeArchiveRelPath(rawName string) (string, error) {
	if rawName == "" || strings.ContainsRune(rawName, '\x00') {
		return "", ErrZipSlip
	}
	slash := filepath.ToSlash(rawName)
	if strings.HasPrefix(slash, "/") || strings.HasPrefix(slash, `\`) {
		return "", ErrZipSlip
	}
	// Reject Windows drive prefixes like C:
	if len(slash) >= 2 && slash[1] == ':' {
		return "", ErrZipSlip
	}
	cleaned := filepath.Clean(filepath.FromSlash(slash))
	if cleaned == "." {
		return ".", nil
	}
	if strings.HasPrefix(cleaned, "..") || filepath.IsAbs(cleaned) {
		return "", ErrZipSlip
	}
	parts := strings.Split(filepath.ToSlash(cleaned), "/")
	for _, p := range parts {
		if p == ".." {
			return "", ErrZipSlip
		}
	}
	if len(parts) > MaxArchiveDepth {
		return "", fmt.Errorf("%w: directory depth > %d", ErrArchiveTooLarge, MaxArchiveDepth)
	}
	return cleaned, nil
}

// ExtractArchive safely unpacks .zip or .tar.gz archives into destDir while enforcing
// zip-bomb, Zip-Slip, depth, entry-count, and symlink/special-file restrictions.
func ExtractArchive(archivePath, destDir string) error {
	absDest, err := filepath.Abs(destDir)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(absDest, 0o700); err != nil {
		return err
	}

	lower := strings.ToLower(archivePath)
	switch {
	case strings.HasSuffix(lower, ".zip"):
		return extractZip(archivePath, absDest)
	case strings.HasSuffix(lower, ".tar.gz"), strings.HasSuffix(lower, ".tgz"):
		return extractTarGz(archivePath, absDest)
	default:
		// Sniff zip magic bytes ("PK\x03\x04") vs gzip ("\x1f\x8b")
		f, err := os.Open(archivePath)
		if err != nil {
			return err
		}
		var hdr [4]byte
		_, _ = io.ReadFull(f, hdr[:])
		_ = f.Close()
		if hdr[0] == 'P' && hdr[1] == 'K' {
			return extractZip(archivePath, absDest)
		}
		if hdr[0] == 0x1f && hdr[1] == 0x8b {
			return extractTarGz(archivePath, absDest)
		}
		return ErrUnsupportedFormat
	}
}

func extractZip(archivePath, absDest string) error {
	zr, err := zip.OpenReader(archivePath)
	if err != nil {
		return err
	}
	defer zr.Close()

	if len(zr.File) > MaxArchiveEntries {
		return ErrArchiveTooLarge
	}

	var totalBytes int64
	for _, entry := range zr.File {
		mode := entry.Mode()
		if mode&os.ModeSymlink != 0 || mode&(os.ModeDevice|os.ModeNamedPipe|os.ModeSocket|os.ModeCharDevice) != 0 {
			return ErrSymlinkEntry
		}

		rel, err := sanitizeArchiveRelPath(entry.Name)
		if err != nil {
			return err
		}
		if rel == "." {
			continue
		}
		targetPath := filepath.Join(absDest, rel)
		if !strings.HasPrefix(targetPath, absDest+string(filepath.Separator)) {
			return ErrZipSlip
		}

		if entry.FileInfo().IsDir() {
			if err := os.MkdirAll(targetPath, 0o700); err != nil {
				return err
			}
			continue
		}
		if err := os.MkdirAll(filepath.Dir(targetPath), 0o700); err != nil {
			return err
		}

		rc, err := entry.Open()
		if err != nil {
			return err
		}
		written, werr := copyBoundedFile(rc, targetPath, MaxArchiveUncompressedBytes-totalBytes)
		_ = rc.Close()
		if werr != nil {
			return werr
		}
		totalBytes += written
	}
	return nil
}

func extractTarGz(archivePath, absDest string) error {
	f, err := os.Open(archivePath)
	if err != nil {
		return err
	}
	defer f.Close()

	gz, err := gzip.NewReader(io.LimitReader(f, MaxArchiveCompressedBytes+1))
	if err != nil {
		return err
	}
	defer gz.Close()

	tr := tar.NewReader(gz)
	var entries int
	var totalBytes int64

	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
		entries++
		if entries > MaxArchiveEntries {
			return ErrArchiveTooLarge
		}

		switch hdr.Typeflag {
		case tar.TypeDir, tar.TypeReg:
		case tar.TypeXHeader, tar.TypeXGlobalHeader, tar.TypeGNULongName, tar.TypeGNULongLink:
			continue
		default:
			// Reject TypeSymlink, TypeLink (hardlink), TypeFifo, TypeChar, TypeBlock
			return ErrSymlinkEntry
		}

		rel, err := sanitizeArchiveRelPath(hdr.Name)
		if err != nil {
			return err
		}
		if rel == "." {
			continue
		}
		targetPath := filepath.Join(absDest, rel)
		if !strings.HasPrefix(targetPath, absDest+string(filepath.Separator)) {
			return ErrZipSlip
		}

		if hdr.Typeflag == tar.TypeDir {
			if err := os.MkdirAll(targetPath, 0o700); err != nil {
				return err
			}
			continue
		}
		if err := os.MkdirAll(filepath.Dir(targetPath), 0o700); err != nil {
			return err
		}
		written, werr := copyBoundedFile(tr, targetPath, MaxArchiveUncompressedBytes-totalBytes)
		if werr != nil {
			return werr
		}
		totalBytes += written
	}
	return nil
}

func copyBoundedFile(r io.Reader, dest string, remaining int64) (int64, error) {
	if remaining < 0 {
		return 0, ErrArchiveTooLarge
	}
	out, err := os.OpenFile(dest, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return 0, err
	}
	defer out.Close()

	n, err := io.Copy(out, io.LimitReader(r, remaining+1))
	if err != nil {
		return 0, err
	}
	if n > remaining {
		return 0, ErrArchiveTooLarge
	}
	return n, nil
}
