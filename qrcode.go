package main

import (
	"bytes"
	"errors"
	"fmt"
	"image"
	"image/png"
	"io"
	"os"
	"strings"
)

func printLoginQRCode(stdout io.Writer, imageData []byte) (string, error) {
	config, err := png.DecodeConfig(bytes.NewReader(imageData))
	if err != nil {
		return "", fmt.Errorf("read login QR code dimensions: %w", err)
	}
	if config.Width > 2048 || config.Height > 2048 {
		return "", errors.New("login QR code image is too large")
	}
	img, err := png.Decode(bytes.NewReader(imageData))
	if err != nil {
		return "", fmt.Errorf("decode login QR code: %w", err)
	}
	modules := qrCodeModules(img)
	if modules == nil {
		return "", errors.New("could not read login QR code from image")
	}

	file, err := os.CreateTemp("", "hitsz-srun-qrcode-*.png")
	if err != nil {
		return "", fmt.Errorf("create temporary login QR code file: %w", err)
	}
	_, err = file.Write(imageData)
	closeErr := file.Close()
	if err == nil {
		err = closeErr
	}
	if err != nil {
		os.Remove(file.Name())
		return "", fmt.Errorf("save login QR code: %w", err)
	}
	if _, err := io.WriteString(stdout, terminalQRCode(modules)); err != nil {
		return file.Name(), fmt.Errorf("print login QR code: %w", err)
	}
	return file.Name(), nil
}

func qrCodeModules(img image.Image) [][]bool {
	dark := func(x, y int) bool {
		r, g, b, a := img.At(x, y).RGBA()
		// Composite transparent pixels over white. Keep antialiased gray edges
		// out of the dark modules when sampling a resized QR code.
		return (299*r+587*g+114*b)/1000+(65535-a) < 16384
	}
	bounds := img.Bounds()
	var code image.Rectangle
	for y := bounds.Min.Y; y < bounds.Max.Y; y++ {
		for x := bounds.Min.X; x < bounds.Max.X; x++ {
			if dark(x, y) {
				code = code.Union(image.Rect(x, y, x+1, y+1))
			}
		}
	}

	// The three corner patterns mark the outer edges of the QR symbol. Sample
	// the center of each module so resized images need no integer pixel pitch.
	for size := 21; size <= 177 && size <= code.Dx() && size <= code.Dy(); size += 4 {
		sample := func(x, y int) bool {
			return dark(code.Min.X+(2*x+1)*code.Dx()/(2*size), code.Min.Y+(2*y+1)*code.Dy()/(2*size))
		}
		if !hasQRCodePatterns(size, sample) {
			continue
		}
		modules := make([][]bool, size)
		for y := range modules {
			modules[y] = make([]bool, size)
			for x := range modules[y] {
				modules[y][x] = sample(x, y)
			}
		}
		return modules
	}
	return nil
}

func hasQRCodePatterns(size int, sample func(x, y int) bool) bool {
	for _, corner := range []image.Point{{X: 0, Y: 0}, {X: size - 7, Y: 0}, {X: 0, Y: size - 7}} {
		for y := 0; y < 7; y++ {
			for x := 0; x < 7; x++ {
				wantDark := x == 0 || x == 6 || y == 0 || y == 6 || (x >= 2 && x <= 4 && y >= 2 && y <= 4)
				if sample(corner.X+x, corner.Y+y) != wantDark {
					return false
				}
			}
		}
	}
	for i := 8; i < size-8; i++ {
		wantDark := i%2 == 0
		if sample(i, 6) != wantDark || sample(6, i) != wantDark {
			return false
		}
	}
	return true
}

func terminalQRCode(modules [][]bool) string {
	const quietZone = 4
	size := len(modules)
	dark := func(x, y int) bool {
		return x >= 0 && x < size && y >= 0 && y < size && modules[y][x]
	}
	var output strings.Builder
	for y := -quietZone; y < size+quietZone; y += 2 {
		output.WriteString("\x1b[30;47m")
		for x := -quietZone; x < size+quietZone; x++ {
			top, bottom := dark(x, y), dark(x, y+1)
			switch {
			case top && bottom:
				output.WriteRune('█')
			case top:
				output.WriteRune('▀')
			case bottom:
				output.WriteRune('▄')
			default:
				output.WriteByte(' ')
			}
		}
		output.WriteString("\x1b[0m\n")
	}
	return output.String()
}
