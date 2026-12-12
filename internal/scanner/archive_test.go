package scanner

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestExtractArchiveHostileFixtures(t *testing.T) {
	t.Run("rejects zip-slip traversal", func(t *testing.T) {
		tmp := t.TempDir()
		zp := filepath.Join(tmp, "evil.zip")
		f, _ := os.Create(zp)
		zw := zip.NewWriter(f)
		w, _ := zw.Create("../../etc/cron.d/evil")
		_, _ = w.Write([]byte("pwn"))
		_ = zw.Close()
		_ = f.Close()

		err := ExtractArchive(zp, filepath.Join(tmp, "out"))
		if !errors.Is(err, ErrZipSlip) {
			t.Fatalf("expected ErrZipSlip, got %v", err)
		}
	})

	t.Run("rejects zip symlink entry", func(t *testing.T) {
		tmp := t.TempDir()
		zp := filepath.Join(tmp, "sym.zip")
		f, _ := os.Create(zp)
		zw := zip.NewWriter(f)
		hdr := &zip.FileHeader{Name: "link"}
		hdr.SetMode(os.ModeSymlink | 0o777)
		w, _ := zw.CreateHeader(hdr)
		_, _ = w.Write([]byte("/etc/passwd"))
		_ = zw.Close()
		_ = f.Close()

		err := ExtractArchive(zp, filepath.Join(tmp, "out"))
		if !errors.Is(err, ErrSymlinkEntry) {
			t.Fatalf("expected ErrSymlinkEntry, got %v", err)
		}
	})

	t.Run("rejects tar.gz hardlink/symlink", func(t *testing.T) {
		tmp := t.TempDir()
		tp := filepath.Join(tmp, "sym.tar.gz")
		f, _ := os.Create(tp)
		gw := gzip.NewWriter(f)
		tw := tar.NewWriter(gw)
		_ = tw.WriteHeader(&tar.Header{
			Name:     "escape",
			Typeflag: tar.TypeSymlink,
			Linkname: "/etc/shadow",
			Mode:     0o777,
		})
		_ = tw.Close()
		_ = gw.Close()
		_ = f.Close()

		err := ExtractArchive(tp, filepath.Join(tmp, "out"))
		if !errors.Is(err, ErrSymlinkEntry) {
			t.Fatalf("expected ErrSymlinkEntry, got %v", err)
		}
	})

	t.Run("extracts clean zip safely", func(t *testing.T) {
		tmp := t.TempDir()
		zp := filepath.Join(tmp, "clean.zip")
		f, _ := os.Create(zp)
		zw := zip.NewWriter(f)
		w, _ := zw.Create("app/go.mod")
		_, _ = w.Write([]byte("module example.com/app\n\ngo 1.22\n"))
		_ = zw.Close()
		_ = f.Close()

		outDir := filepath.Join(tmp, "out")
		if err := ExtractArchive(zp, outDir); err != nil {
			t.Fatalf("unexpected err: %v", err)
		}
		got, err := os.ReadFile(filepath.Join(outDir, "app", "go.mod"))
		if err != nil || !bytes.Contains(got, []byte("module example.com/app")) {
			t.Fatalf("expected extracted go.mod, got err=%v", err)
		}
	})
}
