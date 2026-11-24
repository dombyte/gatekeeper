package main

import (
	"fmt"
	"html"
	"math"
	"strings"
)

// The charts are static SVG files (rendered by GitHub as images): light and dark colours
// come from a prefers-color-scheme media query inside the file. Series colours follow a
// fixed categorical order, validated for colour-vision deficiencies on adjacent pairs.
// palette is one colour scheme of the charts: surface, inks, grid, axis and the series.
type palette struct {
	surface, ink, ink2, muted, grid, axis string
	series                                [8]string
}

var (
	lightPalette = palette{
		"#fcfcfb", "#0b0b0b", "#52514e", "#898781", "#e1e0d9", "#c3c2b7",
		[8]string{
			"#2a78d6", "#eb6834", "#1baf7a", "#eda100", "#e87ba4", "#008300", "#6250d6",
			"#e34948",
		},
	}
	darkPalette = palette{
		"#1a1a19", "#f0efec", "#c3c2b7", "#898781", "#2c2c2a", "#383835",
		[8]string{
			"#3987e5", "#d95926", "#199e70", "#c98500", "#d55181", "#008300", "#9085e9",
			"#e66767",
		},
	}
)

// rules returns the colour rules of a palette as plain CSS classes (no custom
// properties: not every SVG renderer supports them).
func (p palette) rules() string {
	var b strings.Builder
	fmt.Fprintf(&b, ".bg{fill:%s}text{fill:%s}.t,.v{fill:%s}.ax{fill:%s}", p.surface,
		p.ink2, p.ink, p.muted)
	fmt.Fprintf(&b, ".g{stroke:%s}.b{stroke:%s}.mk{stroke:%s}.ring{stroke:%s}", p.grid,
		p.axis, p.muted, p.surface)
	for i, c := range p.series {
		fmt.Fprintf(&b, ".l%d{stroke:%s}.f%d{fill:%s}", i+1, c, i+1, c)
	}
	return b.String()
}

func svgStyle() string {
	return "<style>" + lightPalette.rules() +
		"@media (prefers-color-scheme:dark){" + darkPalette.rules() + "}" +
		`text{font-family:system-ui,-apple-system,"Segoe UI",sans-serif;font-size:12px}` +
		".t{font-size:15px;font-weight:600}" +
		".ax,.v{font-size:11px;font-variant-numeric:tabular-nums}" +
		".g,.b,.mk{stroke-width:1}.mk{opacity:.7}</style>"
}

const (
	chartW   = 760
	padL     = 64
	padR     = 24
	padTop   = 96
	padBot   = 48
	lineH    = 300
	barThick = 14
)

// Series is one named sequence of values.
type Series struct {
	Name string
	X, Y []float64
}

// Tick is an axis tick.
type Tick struct {
	V     float64
	Label string
}

// Marker is a vertical line at x with a short label.
type Marker struct {
	X     float64
	Label string
}

// LineChart is a chart of one or more lines over a numeric x axis.
type LineChart struct {
	Title, Subtitle, XLabel, YLabel string
	XLog, YLog                      bool
	XTicks                          []Tick
	YFmt                            func(float64) string
	Series                          []Series
	Markers                         []Marker
	LabelMax                        bool // label the highest point of a single series
}

type scale struct {
	lo, hi, a, b float64
	log          bool
}

func (s scale) at(v float64) float64 {
	if s.log {
		v = math.Log10(math.Max(v, 1e-9))
	}
	return s.a + (v-s.lo)/(s.hi-s.lo)*(s.b-s.a)
}

func header(sb *strings.Builder, h int, title, subtitle string) {
	fmt.Fprintf(sb, `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 %d %d" `+
		`width="%d" height="%d" role="img" aria-label="%s">`, chartW, h, chartW, h,
		html.EscapeString(title))
	sb.WriteString(svgStyle())
	fmt.Fprintf(sb, `<rect width="%d" height="%d" rx="8" class="bg"/>`, chartW, h)
	fmt.Fprintf(sb, `<text class="t" x="%d" y="26">%s</text>`, 16, html.EscapeString(title))
	if subtitle != "" {
		fmt.Fprintf(sb, `<text class="st" x="16" y="45">%s</text>`, html.EscapeString(subtitle))
	}
}

// legend draws the series keys in one row under the subtitle.
func legend(sb *strings.Builder, names []string, line bool) {
	if len(names) < 2 {
		return
	}
	x := 16.0
	for i, n := range names {
		if line {
			fmt.Fprintf(sb, `<line x1="%.0f" y1="61" x2="%.0f" y2="61" class="l%d" `+
				`stroke-width="2" stroke-linecap="round"/>`, x, x+14, i+1)
		} else {
			fmt.Fprintf(sb, `<rect x="%.0f" y="56" width="10" height="10" rx="2" `+
				`class="f%d"/>`, x, i+1)
		}
		fmt.Fprintf(sb, `<text x="%.0f" y="65">%s</text>`, x+20, html.EscapeString(n))
		x += 20 + float64(len(n))*6.6 + 22
	}
}

func bounds(series []Series, x bool, isLog bool) (float64, float64) {
	lo, hi := math.Inf(1), math.Inf(-1)
	for _, s := range series {
		vals := s.Y
		if x {
			vals = s.X
		}
		for _, v := range vals {
			if isLog {
				v = math.Log10(math.Max(v, 1e-9))
			}
			lo, hi = math.Min(lo, v), math.Max(hi, v)
		}
	}
	return lo, hi
}

// niceTicks returns round tick values covering [0, hi].
func niceTicks(hi float64) []float64 {
	if hi <= 0 {
		return []float64{0, 1}
	}
	raw := hi / 5
	mag := math.Pow(10, math.Floor(math.Log10(raw)))
	step := mag
	for _, m := range []float64{1, 2, 2.5, 5, 10} {
		if m*mag >= raw {
			step = m * mag
			break
		}
	}
	var out []float64
	for v := 0.0; v < hi+step*0.999; v += step {
		out = append(out, v)
	}
	return out
}

// logTicks returns 1-2-5 ticks per decade inside [lo, hi] (log10 values).
func logTicks(lo, hi float64) []float64 {
	var out []float64
	for d := math.Floor(lo); d <= math.Ceil(hi); d++ {
		for _, m := range []float64{1, 2, 5} {
			v := math.Log10(m) + d
			if v >= lo-1e-9 && v <= hi+1e-9 {
				out = append(out, math.Pow(10, v))
			}
		}
	}
	return out
}

// SVG renders the chart.
func (c LineChart) SVG() string {
	var sb strings.Builder
	h := padTop + lineH + padBot
	header(&sb, h, c.Title, c.Subtitle)
	names := make([]string, len(c.Series))
	for i, s := range c.Series {
		names[i] = s.Name
	}
	legend(&sb, names, true)
	xlo, xhi := bounds(c.Series, true, c.XLog)
	ylo, yhi := bounds(c.Series, false, c.YLog)
	var yTicks []float64
	if c.YLog {
		ylo, yhi = math.Floor(ylo*2)/2, math.Ceil(yhi*2)/2
		if yhi-ylo < 1 {
			yhi = ylo + 1
		}
		yTicks = logTicks(ylo, yhi)
	} else {
		yTicks = niceTicks(yhi * 1.08)
		ylo, yhi = 0, yTicks[len(yTicks)-1]
	}
	for _, t := range c.XTicks { // the axis covers its ticks
		v := t.V
		if c.XLog {
			v = math.Log10(math.Max(v, 1e-9))
		}
		xlo, xhi = math.Min(xlo, v), math.Max(xhi, v)
	}
	if xhi == xlo {
		xhi = xlo + 1
	}
	plotR := float64(chartW - padR)
	xs := scale{lo: xlo, hi: xhi, a: padL + 8, b: plotR - 8, log: c.XLog}
	ys := scale{lo: ylo, hi: yhi, a: float64(padTop + lineH), b: padTop, log: c.YLog}
	for _, t := range yTicks {
		y := ys.at(t)
		fmt.Fprintf(&sb, `<line class="g" x1="%d" x2="%.0f" y1="%.1f" y2="%.1f"/>`, padL, plotR, y, y)
		fmt.Fprintf(&sb, `<text class="ax" x="%d" y="%.1f" text-anchor="end">%s</text>`,
			padL-8, y+4, c.YFmt(t))
	}
	fmt.Fprintf(&sb, `<line class="b" x1="%d" x2="%.0f" y1="%d" y2="%d"/>`, padL, plotR,
		padTop+lineH, padTop+lineH)
	for _, t := range c.XTicks {
		x := xs.at(t.V)
		fmt.Fprintf(&sb, `<text class="ax" x="%.1f" y="%d" text-anchor="middle">%s</text>`,
			x, padTop+lineH+18, html.EscapeString(t.Label))
	}
	fmt.Fprintf(&sb, `<text class="ax" x="%d" y="%d" text-anchor="middle">%s</text>`,
		(padL+chartW-padR)/2, h-10, html.EscapeString(c.XLabel))
	fmt.Fprintf(&sb, `<text class="ax" x="16" y="%d">%s</text>`, padTop-14,
		html.EscapeString(c.YLabel))
	for _, m := range c.Markers {
		x := xs.at(m.X)
		fmt.Fprintf(&sb, `<line class="mk" x1="%.1f" x2="%.1f" y1="%d" y2="%d"/>`, x, x,
			padTop, padTop+lineH)
		if m.Label != "" {
			fmt.Fprintf(&sb, `<text class="ax" x="%.1f" y="%d" text-anchor="middle">%s</text>`,
				x, padTop-2, html.EscapeString(m.Label))
		}
	}
	for i, s := range c.Series {
		var pts []string
		for j := range s.X {
			pts = append(pts, fmt.Sprintf("%.1f,%.1f", xs.at(s.X[j]), ys.at(s.Y[j])))
		}
		fmt.Fprintf(&sb, `<polyline fill="none" class="l%d" stroke-width="2" `+
			`stroke-linejoin="round" stroke-linecap="round" points="%s"/>`, i+1,
			strings.Join(pts, " "))
		for j := range s.X {
			if len(s.X) <= 24 {
				fmt.Fprintf(&sb, `<circle cx="%.1f" cy="%.1f" r="4" class="f%d ring" `+
					`stroke-width="2"><title>%s: %s</title></circle>`,
					xs.at(s.X[j]), ys.at(s.Y[j]), i+1, html.EscapeString(s.Name), c.YFmt(s.Y[j]))
			}
		}
	}
	if c.LabelMax && len(c.Series) == 1 {
		s := c.Series[0]
		best := 0
		for j := range s.Y {
			if s.Y[j] > s.Y[best] {
				best = j
			}
		}
		fmt.Fprintf(&sb, `<text class="v" x="%.1f" y="%.1f" text-anchor="middle">%s</text>`,
			xs.at(s.X[best]), ys.at(s.Y[best])-12, c.YFmt(s.Y[best]))
	}
	sb.WriteString("</svg>\n")
	return sb.String()
}

// BarChart is a horizontal bar chart: one row per category, one bar per series.
type BarChart struct {
	Title, Subtitle string
	Categories      []string
	Series          []Series // Y has one value per category
	Fmt             func(float64) string
	LabelW          int
}

// SVG renders the chart.
func (c BarChart) SVG() string {
	var sb strings.Builder
	n := len(c.Series)
	group := n*barThick + (n-1)*2
	rowH := group + 14
	top := padTop
	if n < 2 {
		top = 60
	}
	h := top + len(c.Categories)*rowH + 36
	header(&sb, h, c.Title, c.Subtitle)
	names := make([]string, n)
	for i, s := range c.Series {
		names[i] = s.Name
	}
	legend(&sb, names, false)
	hi := 0.0
	for _, s := range c.Series {
		for _, v := range s.Y {
			hi = math.Max(hi, v)
		}
	}
	ticks := niceTicks(hi * 1.15)
	x0, x1 := float64(c.LabelW), float64(chartW-padR-56)
	xs := scale{lo: 0, hi: ticks[len(ticks)-1], a: x0, b: x1}
	bottom := top + len(c.Categories)*rowH
	for _, t := range ticks {
		x := xs.at(t)
		fmt.Fprintf(&sb, `<line class="g" x1="%.1f" x2="%.1f" y1="%d" y2="%d"/>`, x, x, top, bottom)
		fmt.Fprintf(&sb, `<text class="ax" x="%.1f" y="%d" text-anchor="middle">%s</text>`,
			x, bottom+16, c.Fmt(t))
	}
	for ci, cat := range c.Categories {
		y := float64(top + ci*rowH + 7)
		fmt.Fprintf(&sb, `<text x="%.0f" y="%.1f" text-anchor="end">%s</text>`, x0-10,
			y+float64(group)/2+4, html.EscapeString(cat))
		for si, s := range c.Series {
			v := s.Y[ci]
			by := y + float64(si*(barThick+2))
			w := math.Max(xs.at(v)-x0, 1)
			fmt.Fprintf(&sb, `<path d="M%.1f,%.1f h%.1f a4,4 0 0 1 4,4 v%d a4,4 0 0 1 -4,4 `+
				`h-%.1f z" class="f%d"><title>%s %s: %s</title></path>`,
				x0, by, math.Max(w-4, 0), barThick-8, math.Max(w-4, 0), si+1,
				html.EscapeString(cat), html.EscapeString(s.Name), c.Fmt(v))
			fmt.Fprintf(&sb, `<text class="v" x="%.1f" y="%.1f">%s</text>`, x0+w+6,
				by+float64(barThick)/2+4, c.Fmt(v))
		}
	}
	fmt.Fprintf(&sb, `<line class="b" x1="%.1f" x2="%.1f" y1="%d" y2="%d"/>`, x0, x0, top, bottom)
	sb.WriteString("</svg>\n")
	return sb.String()
}

// fmtMicros formats microseconds as µs or ms.
func fmtMicros(v float64) string {
	switch {
	case v >= 1000:
		return trimZero(fmt.Sprintf("%.1f", v/1000)) + " ms"
	case v >= 10:
		return fmt.Sprintf("%.0f µs", v)
	default:
		return trimZero(fmt.Sprintf("%.1f", v)) + " µs"
	}
}

// fmtCount formats a count compactly (12K, 1.2M).
func fmtCount(v float64) string {
	switch {
	case v >= 1e6:
		return trimZero(fmt.Sprintf("%.2f", v/1e6)) + "M"
	case v >= 1e3:
		return trimZero(fmt.Sprintf("%.0f", v/1e3)) + "K"
	default:
		return fmt.Sprintf("%.0f", v)
	}
}

func trimZero(s string) string {
	if strings.Contains(s, ".") {
		s = strings.TrimRight(strings.TrimRight(s, "0"), ".")
	}
	return s
}
