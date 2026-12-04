package server

import (
	"bytes"
	"image"
	"image/draw"
	"image/jpeg"
	"image/png"
)

// Screenshots larger than these are scaled down and sent as JPEG: a Retina
// display gives a 10+ MB PNG, more than a reply may carry and far more
// detail than a model reads.
const (
	screenMaxEdge  = 1920
	screenMaxBytes = 2 << 20
)

// fitScreenshot returns the image to put in a reply and its MIME type: the
// PNG itself when it is small enough, otherwise a JPEG scaled to fit
// screenMaxEdge.
func fitScreenshot(pngData []byte) ([]byte, string, error) {
	cfg, err := png.DecodeConfig(bytes.NewReader(pngData))
	if err != nil {
		return nil, "", err
	}
	if len(pngData) <= screenMaxBytes && max(cfg.Width, cfg.Height) <= screenMaxEdge {
		return pngData, "image/png", nil
	}
	src, err := png.Decode(bytes.NewReader(pngData))
	if err != nil {
		return nil, "", err
	}
	img := shrink(src, screenMaxEdge)
	var b bytes.Buffer
	if err := jpeg.Encode(&b, img, &jpeg.Options{Quality: 85}); err != nil {
		return nil, "", err
	}
	return b.Bytes(), "image/jpeg", nil
}

// shrink scales img down so its longer edge is at most edge, averaging the
// source pixels each target pixel covers.
func shrink(img image.Image, edge int) image.Image {
	sb := img.Bounds()
	sw, sh := sb.Dx(), sb.Dy()
	if max(sw, sh) <= edge {
		return img
	}
	src := image.NewRGBA(image.Rect(0, 0, sw, sh))
	draw.Draw(src, src.Bounds(), img, sb.Min, draw.Src)
	dw, dh := sw*edge/max(sw, sh), sh*edge/max(sw, sh)
	dst := image.NewRGBA(image.Rect(0, 0, dw, dh))
	for y := range dh {
		y0, y1 := y*sh/dh, max((y+1)*sh/dh, y*sh/dh+1)
		for x := range dw {
			x0, x1 := x*sw/dw, max((x+1)*sw/dw, x*sw/dw+1)
			var r, g, b, a, n int
			for sy := y0; sy < y1; sy++ {
				row := src.Pix[sy*src.Stride:]
				for sx := x0; sx < x1; sx++ {
					p := row[sx*4 : sx*4+4]
					r, g, b, a, n = r+int(p[0]), g+int(p[1]), b+int(p[2]), a+int(p[3]), n+1
				}
			}
			o := dst.Pix[y*dst.Stride+x*4:]
			o[0], o[1], o[2], o[3] = uint8(r/n), uint8(g/n), uint8(b/n), uint8(a/n)
		}
	}
	return dst
}
