package attachment

import (
	"bytes"
	"image"
	"image/color"
	"image/draw"
	_ "image/gif"
	"image/jpeg"
	"image/png"
)

const (
	maximumSide   = 4096
	maximumPixels = 16_000_000
	maximumPNG    = 3 << 20
)

func isImage(data []byte) bool {
	return bytes.HasPrefix(data, []byte("\x89PNG\r\n\x1a\n")) || bytes.HasPrefix(data, []byte{0xff, 0xd8, 0xff}) || bytes.HasPrefix(data, []byte("GIF8"))
}

// readImage 重新编码图片，去掉拍摄位置等附带信息，也避免把伪装成图片的其他内容转发出去。
func readImage(data []byte) (File, error) {
	config, format, err := image.DecodeConfig(bytes.NewReader(data))
	if err != nil {
		return File{}, ErrBroken
	}
	if config.Width < 1 || config.Height < 1 || config.Width > maximumSide || config.Height > maximumSide || config.Width*config.Height > maximumPixels {
		return File{}, ErrImageSize
	}
	picture, _, err := image.Decode(bytes.NewReader(data))
	if err != nil {
		return File{}, ErrBroken
	}
	var out bytes.Buffer
	if format != "jpeg" {
		if err := png.Encode(&out, picture); err != nil {
			return File{}, ErrBroken
		}
		if out.Len() <= maximumPNG {
			return File{Kind: "image", MediaType: "image/png", Image: out.Bytes()}, nil
		}
		out.Reset()
		// JPEG 没有透明通道，先铺白底，避免透明区域变黑。
		canvas := image.NewRGBA(picture.Bounds())
		draw.Draw(canvas, canvas.Bounds(), image.NewUniform(color.White), image.Point{}, draw.Src)
		draw.Draw(canvas, canvas.Bounds(), picture, picture.Bounds().Min, draw.Over)
		picture = canvas
	}
	if err := jpeg.Encode(&out, picture, &jpeg.Options{Quality: 88}); err != nil {
		return File{}, ErrBroken
	}
	return File{Kind: "image", MediaType: "image/jpeg", Image: out.Bytes()}, nil
}
