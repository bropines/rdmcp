package server

import (
	"bytes"
	"image"
	"image/color"
	"image/jpeg"
	"image/png"
	"testing"
)

func TestFitScreenshot(t *testing.T) {
	enc := func(w, h int) []byte {
		img := image.NewRGBA(image.Rect(0, 0, w, h))
		for y := range h {
			for x := range w {
				img.Set(x, y, color.RGBA{uint8(x), uint8(y), uint8(x ^ y), 255})
			}
		}
		var b bytes.Buffer
		png.Encode(&b, img)
		return b.Bytes()
	}
	small := enc(800, 600)
	if out, mime, err := fitScreenshot(small); err != nil || mime != "image/png" || !bytes.Equal(out, small) {
		t.Fatalf("small: %s %v", mime, err)
	}
	// A Retina-sized screen is scaled to fit 1920 and sent as JPEG.
	out, mime, err := fitScreenshot(enc(2940, 1912))
	if err != nil || mime != "image/jpeg" {
		t.Fatalf("big: %s %v", mime, err)
	}
	cfg, err := jpeg.DecodeConfig(bytes.NewReader(out))
	if err != nil || cfg.Width != 1920 || cfg.Height != 1248 {
		t.Fatalf("scaled to %dx%d (%v)", cfg.Width, cfg.Height, err)
	}
	if _, _, err := fitScreenshot([]byte("not a png")); err == nil {
		t.Fatal("garbage accepted")
	}
}
