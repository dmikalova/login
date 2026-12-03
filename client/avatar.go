package client

import (
	"fmt"
	"strings"
)

// ImageBase is the public URL of the card images. Avatar.Image is relative
// to it.
const ImageBase = "https://storage.googleapis.com/mklv-keyforge-cards-public/images/cards/"

// The size of a card image in the bucket. The crop box is in these units.
const (
	TileWidth  = 300
	TileHeight = 420
)

// Avatar is the card art avatar of a user: a circle cut from a card image.
type Avatar struct {
	// CardID is the card ID of the keyforge-data dataset.
	CardID string `json:"card"`
	// Image is the image path under ImageBase, for example "cota/001.webp".
	Image string `json:"img"`
	// Crop is the square of the circle in the 300×420 image: the left
	// edge, the top edge and the size.
	Crop [3]int `json:"crop"`
}

// ImageURL returns the absolute URL of the card image.
func (a *Avatar) ImageURL() string {
	if a == nil || a.Image == "" || strings.Contains(a.Image, "..") {
		return ""
	}

	return ImageBase + a.Image
}

// ImageStyle returns the inline style of an <img> of the card image inside
// a square, round box with overflow hidden, so the box shows the crop:
//
//	<span class="avatar"><img src={ a.ImageURL() } style={ a.ImageStyle() } alt=""/></span>
//	.avatar { display: inline-block; width: 2rem; aspect-ratio: 1; border-radius: 50%; overflow: hidden; }
//	.avatar img { display: block; max-width: none; height: auto; }
//
// Percent margins are relative to the width of the box, so the style
// works at any box size.
func (a *Avatar) ImageStyle() string {
	if a == nil || a.Crop[2] <= 0 {
		return ""
	}

	s := float64(a.Crop[2])

	return fmt.Sprintf(
		"width:%.3f%%;margin-left:%.3f%%;margin-top:%.3f%%",
		TileWidth/s*100,
		-float64(a.Crop[0])/s*100,
		-float64(a.Crop[1])/s*100,
	)
}
