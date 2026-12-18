package report

import (
	"bytes"
	"fmt"
	"math"
	"sort"
	"strings"
	"time"
	"unicode"

	"github.com/souqlimited/souq-posture/internal/model"
)

const (
	pdfPageW         = 595.0
	pdfPageH         = 842.0
	pdfLeft          = 48.0
	pdfRight         = 547.0
	pdfContentW      = pdfRight - pdfLeft
	pdfContentTop    = 64.0
	pdfContentBottom = 784.0
	pdfBandH         = 128.0
)

type pdfColor struct{ r, g, b float64 }

func pdfHex(v int) pdfColor {
	return pdfColor{
		float64(v>>16&0xff) / 255,
		float64(v>>8&0xff) / 255,
		float64(v&0xff) / 255,
	}
}

var (
	colInk       = pdfHex(0x15171a)
	colMuted     = pdfHex(0x5d6470)
	colLine      = pdfHex(0xe3e6ea)
	colHairline  = pdfHex(0xedf0f3)
	colDark      = pdfHex(0x11151c)
	colLightText = pdfHex(0xc6cedb)
	colBrandText = pdfHex(0xaab3c2)
	colAccent    = pdfHex(0x0f766e)
	colSurface   = pdfHex(0xfafbfc)
	colCodeBg    = pdfHex(0xf2f4f7)
	colWhite     = pdfHex(0xffffff)
)

// Helvetica widths for ASCII 32..126, in 1/1000 units.
var pdfHelveticaW = [95]uint16{
	278, 278, 355, 556, 556, 889, 667, 191, 333, 333, 389, 584, 278, 333, 278, 278,
	556, 556, 556, 556, 556, 556, 556, 556, 556, 556,
	278, 278, 584, 584, 584, 556, 1015,
	667, 667, 722, 722, 667, 611, 778, 722, 278, 500, 667, 556, 833, 722, 778, 667, 778, 722, 667, 611, 722, 667, 944, 667, 667, 611,
	278, 278, 278, 469, 556, 333,
	556, 556, 500, 556, 556, 278, 556, 556, 222, 222, 500, 222, 833, 556, 556, 556, 556, 333, 500, 278, 556, 500, 722, 500, 500, 500,
	334, 260, 334, 584,
}

// Helvetica-Bold widths for ASCII 32..126, in 1/1000 units.
var pdfHelveticaBoldW = [95]uint16{
	278, 333, 474, 556, 556, 889, 722, 238, 333, 333, 389, 584, 278, 333, 278, 278,
	556, 556, 556, 556, 556, 556, 556, 556, 556, 556,
	333, 333, 584, 584, 584, 611, 975,
	722, 722, 722, 722, 667, 611, 778, 722, 278, 556, 722, 611, 833, 722, 778, 667, 778, 722, 667, 611, 722, 667, 944, 667, 667, 611,
	333, 278, 333, 584, 556, 333,
	556, 611, 556, 611, 556, 333, 611, 611, 278, 278, 556, 278, 889, 611, 611, 611, 611, 389, 556, 333, 611, 556, 778, 556, 556, 500,
	389, 280, 389, 584,
}

func pdfTextWidth(s, font string, size float64) float64 {
	s = asciiText(s)
	total := 0.0
	for i := 0; i < len(s); i++ {
		c := s[i]
		w := uint16(556)
		switch font {
		case "F3":
			w = 600
		case "F2":
			if c >= 32 && c <= 126 {
				w = pdfHelveticaBoldW[c-32]
			}
		default:
			if c >= 32 && c <= 126 {
				w = pdfHelveticaW[c-32]
			}
		}
		total += float64(w)
	}
	return total * size / 1000
}

func wrapWidth(s, font string, size, maxW float64) []string {
	s = asciiText(s)
	if s == "" {
		return []string{""}
	}
	words := strings.Fields(s)
	if len(words) == 0 {
		return []string{""}
	}
	lines := []string{}
	cur := ""
	flush := func() {
		if cur != "" {
			lines = append(lines, cur)
			cur = ""
		}
	}
	for _, word := range words {
		for pdfTextWidth(word, font, size) > maxW {
			cut := len(word)
			for cut > 0 && pdfTextWidth(word[:cut], font, size) > maxW {
				cut--
			}
			if cut == 0 {
				cut = 1
			}
			flush()
			lines = append(lines, word[:cut])
			word = word[cut:]
		}
		if cur == "" {
			cur = word
		} else if pdfTextWidth(cur+" "+word, font, size) <= maxW {
			cur += " " + word
		} else {
			flush()
			cur = word
		}
	}
	flush()
	if len(lines) == 0 {
		lines = []string{""}
	}
	return lines
}

func pdfFitLine(s, font string, size, maxW float64) string {
	s = asciiText(s)
	if pdfTextWidth(s, font, size) <= maxW {
		return s
	}
	runes := []rune(s)
	for len(runes) > 1 && pdfTextWidth(string(runes)+"...", font, size) > maxW {
		runes = runes[:len(runes)-1]
	}
	return strings.TrimSpace(string(runes)) + "..."
}

func asciiText(s string) string {
	repl := strings.NewReplacer(
		"—", "-", "–", "-", "’", "'", "‘", "'", "“", "\"", "”", "\"",
		"•", "*", "…", "...", "→", "->", "·", "-", "\t", "  ",
	)
	s = repl.Replace(s)
	var b strings.Builder
	for _, r := range s {
		switch {
		case r == '\n' || r == '\r':
			b.WriteByte(' ')
		case r >= 32 && r <= 126:
			b.WriteRune(r)
		case unicode.IsSpace(r):
			b.WriteByte(' ')
		default:
			b.WriteByte(' ')
		}
	}
	return strings.TrimSpace(b.String())
}

func pdfPathRect(x, y, w, h, r float64) string {
	if r <= 0 {
		return fmt.Sprintf("%.2f %.2f %.2f %.2f re", x, y, w, h)
	}
	r = math.Min(r, math.Min(w, h)/2)
	k := 0.5522847498 * r
	var b strings.Builder
	fmt.Fprintf(&b, "%.2f %.2f m ", x+r, y)
	fmt.Fprintf(&b, "%.2f %.2f l ", x+w-r, y)
	fmt.Fprintf(&b, "%.2f %.2f %.2f %.2f %.2f %.2f c ", x+w-r+k, y, x+w, y+r-k, x+w, y+r)
	fmt.Fprintf(&b, "%.2f %.2f l ", x+w, y+h-r)
	fmt.Fprintf(&b, "%.2f %.2f %.2f %.2f %.2f %.2f c ", x+w, y+h-r+k, x+w-r+k, y+h, x+w-r, y+h)
	fmt.Fprintf(&b, "%.2f %.2f l ", x+r, y+h)
	fmt.Fprintf(&b, "%.2f %.2f %.2f %.2f %.2f %.2f c ", x+r-k, y+h, x, y+h-r+k, x, y+h-r)
	fmt.Fprintf(&b, "%.2f %.2f l ", x, y+r)
	fmt.Fprintf(&b, "%.2f %.2f %.2f %.2f %.2f %.2f c ", x, y+r-k, x+r-k, y, x+r, y)
	b.WriteString("h")
	return b.String()
}

func pdfPathCircle(cx, cy, r float64) string {
	k := 0.5522847498 * r
	var b strings.Builder
	fmt.Fprintf(&b, "%.2f %.2f m ", cx+r, cy)
	fmt.Fprintf(&b, "%.2f %.2f %.2f %.2f %.2f %.2f c ", cx+r, cy+k, cx+k, cy+r, cx, cy+r)
	fmt.Fprintf(&b, "%.2f %.2f %.2f %.2f %.2f %.2f c ", cx-k, cy+r, cx-r, cy+k, cx-r, cy)
	fmt.Fprintf(&b, "%.2f %.2f %.2f %.2f %.2f %.2f c ", cx-r, cy-k, cx-k, cy-r, cx, cy-r)
	fmt.Fprintf(&b, "%.2f %.2f %.2f %.2f %.2f %.2f c ", cx+k, cy-r, cx+r, cy-k, cx+r, cy)
	b.WriteString("h")
	return b.String()
}

func pdfFillOp(c pdfColor) string   { return fmt.Sprintf("%.3f %.3f %.3f rg", c.r, c.g, c.b) }
func pdfStrokeOp(c pdfColor) string { return fmt.Sprintf("%.3f %.3f %.3f RG", c.r, c.g, c.b) }

func pdfEscape(s string) string {
	s = strings.ReplaceAll(s, "\\", "\\\\")
	s = strings.ReplaceAll(s, "(", "\\(")
	s = strings.ReplaceAll(s, ")", "\\)")
	return s
}

type pdfLinkAnnot struct {
	rect [4]float64
	uri  string
}

type pdfPage struct {
	buf   strings.Builder
	links []pdfLinkAnnot
}

type pdfOutline struct {
	title string
	level int
	page  int
	top   float64
}

type pdfDoc struct {
	v          View
	pages      []*pdfPage
	page       int
	cursorTop  float64
	hasContent bool
	outlines   []pdfOutline
}

func (d *pdfDoc) cur() *pdfPage { return d.pages[d.page] }

func (d *pdfDoc) raw(format string, args ...any) {
	fmt.Fprintf(&d.cur().buf, format+"\n", args...)
}

func (d *pdfDoc) newPage() {
	d.pages = append(d.pages, &pdfPage{})
	d.page = len(d.pages) - 1
	d.cursorTop = pdfContentTop
	d.hasContent = false
}

func (d *pdfDoc) ensure(h float64) {
	if d.cursorTop+h > pdfContentBottom {
		d.newPage()
	}
}

func (d *pdfDoc) gap(h float64) {
	if d.hasContent {
		d.cursorTop += h
	}
}

func (d *pdfDoc) fillBox(x, top, w, h, radius float64, c pdfColor) {
	d.raw("q %s %s f Q", pdfFillOp(c), pdfPathRect(x, pdfPageH-top-h, w, h, radius))
}

func (d *pdfDoc) strokeBox(x, top, w, h, radius, lw float64, c pdfColor) {
	d.raw("q %s %.2f w %s S Q", pdfStrokeOp(c), lw, pdfPathRect(x, pdfPageH-top-h, w, h, radius))
}

func (d *pdfDoc) fillCircle(cx, cyTop, r float64, c pdfColor) {
	d.raw("q %s %s f Q", pdfFillOp(c), pdfPathCircle(cx, pdfPageH-cyTop, r))
}

func (d *pdfDoc) strokeCircle(cx, cyTop, r, lw float64, c pdfColor) {
	d.raw("q %s %.2f w %s S Q", pdfStrokeOp(c), lw, pdfPathCircle(cx, pdfPageH-cyTop, r))
}

func (d *pdfDoc) line(x1, top1, x2, top2, lw float64, c pdfColor) {
	d.raw("q %s %.2f w %.2f %.2f m %.2f %.2f l S Q", pdfStrokeOp(c), lw, x1, pdfPageH-top1, x2, pdfPageH-top2)
}

func (d *pdfDoc) text(x, baselineTop float64, s, font string, size float64, c pdfColor) {
	s = asciiText(s)
	if s == "" {
		return
	}
	d.raw("BT /%s %.2f Tf %s 1 0 0 1 %.2f %.2f Tm (%s) Tj ET", font, size, pdfFillOp(c), x, pdfPageH-baselineTop, pdfEscape(s))
}

func (d *pdfDoc) textRight(xRight, baselineTop float64, s, font string, size float64, c pdfColor) {
	d.text(xRight-pdfTextWidth(s, font, size), baselineTop, s, font, size, c)
}

func (d *pdfDoc) textCenter(cx, baselineTop float64, s, font string, size float64, c pdfColor) {
	d.text(cx-pdfTextWidth(s, font, size)/2, baselineTop, s, font, size, c)
}

// para draws wrapped text starting at top and returns the height consumed.
func (d *pdfDoc) para(x, top, width float64, text, font string, size, lh float64, c pdfColor) float64 {
	lines := wrapWidth(text, font, size, width)
	for i, ln := range lines {
		d.text(x, top+size*0.8+float64(i)*lh, ln, font, size, c)
	}
	d.hasContent = true
	return float64(len(lines)) * lh
}

func (d *pdfDoc) flowPara(x, width float64, text, font string, size, lh float64, c pdfColor) {
	lines := wrapWidth(text, font, size, width)
	for _, ln := range lines {
		d.ensure(lh)
		d.text(x, d.cursorTop+size*0.8, ln, font, size, c)
		d.cursorTop += lh
		d.hasContent = true
	}
}

func gradeColours(grade string) (bg, fg pdfColor) {
	switch grade {
	case "A":
		return pdfHex(0xe8f7f1), pdfHex(0x087443)
	case "B":
		return pdfHex(0xeef6ff), pdfHex(0x175cd3)
	case "C":
		return pdfHex(0xfff6e5), pdfHex(0xb54708)
	default:
		return pdfHex(0xfef0ef), pdfHex(0xb42318)
	}
}

func severityColours(s model.Severity) (fg, bg, border pdfColor) {
	switch s {
	case model.SeverityCritical, model.SeverityHigh:
		return pdfHex(0xb42318), pdfHex(0xfef0ef), pdfHex(0xfecdca)
	case model.SeverityMedium:
		return pdfHex(0xb54708), pdfHex(0xfff6e5), pdfHex(0xedc37a)
	case model.SeverityLow:
		return pdfHex(0x175cd3), pdfHex(0xeef6ff), pdfHex(0xc7d7fe)
	default:
		return pdfHex(0x475467), pdfHex(0xf2f4f7), pdfHex(0xe4e7ec)
	}
}

func badgeWidth(label string) float64 {
	return pdfTextWidth(strings.ToUpper(label), "F2", 6.4) + 12
}

func (d *pdfDoc) badge(x, top float64, label string, sev model.Severity) {
	fg, bg, border := severityColours(sev)
	text := strings.ToUpper(label)
	w := badgeWidth(label)
	d.fillBox(x, top, w, 13, 6.5, bg)
	d.strokeBox(x, top, w, 13, 6.5, 0.6, border)
	d.textCenter(x+w/2, top+9.3, text, "F2", 6.4, fg)
}

func (d *pdfDoc) section(title string) {
	d.sectionWithKeep(title, 0)
}

func (d *pdfDoc) sectionWithKeep(title string, keep float64) {
	d.gap(20)
	h := 120 + keep
	if max := pdfContentBottom - pdfContentTop; h > max {
		h = max
	}
	d.ensure(h)
	top := d.cursorTop
	d.fillBox(pdfLeft, top, 4, 15, 2, colAccent)
	d.text(pdfLeft+12, top+12.4, title, "F2", 15, colInk)
	d.line(pdfLeft, top+21, pdfRight, top+21, 0.7, colLine)
	d.outlines = append(d.outlines, pdfOutline{title: asciiText(title), level: 0, page: d.page, top: top})
	d.cursorTop = top + 30
	d.hasContent = true
}

func (d *pdfDoc) subheading(title string) {
	d.gap(14)
	d.ensure(96)
	top := d.cursorTop
	d.text(pdfLeft, top+9.2, title, "F2", 11.2, colInk)
	d.outlines = append(d.outlines, pdfOutline{title: asciiText(title), level: 1, page: d.page, top: top})
	d.cursorTop = top + 19
	d.hasContent = true
}

func (d *pdfDoc) kvRow(label, value, font string, size, lh float64, c pdfColor) {
	const labelX = 60.0
	const valueX = 132.0
	lines := wrapWidth(value, font, size, pdfRight-valueX)
	rowH := float64(len(lines)) * lh
	if rowH < 11 {
		rowH = 11
	}
	d.ensure(rowH + 5)
	top := d.cursorTop
	d.text(labelX, top+6.4, strings.ToUpper(label), "F2", 6.6, colMuted)
	for i, ln := range lines {
		d.text(valueX, top+size*0.8+float64(i)*lh, ln, font, size, c)
	}
	d.cursorTop = top + rowH + 5
	d.hasContent = true
}

func (d *pdfDoc) codeRow(label, code string) {
	const labelX = 60.0
	const valueX = 132.0
	const padX = 6.0
	const size = 7.7
	const lh = 10.6
	valueW := pdfRight - valueX
	lines := wrapWidth(code, "F3", size, valueW-2*padX)
	boxH := float64(len(lines))*lh + 8
	if boxH > pdfContentBottom-pdfContentTop {
		d.ensure(lh + 16)
		d.text(labelX, d.cursorTop+6.4, strings.ToUpper(label), "F2", 6.6, colMuted)
		for _, ln := range lines {
			d.ensure(lh)
			d.text(valueX+padX, d.cursorTop+size*0.8, ln, "F3", size, colInk)
			d.cursorTop += lh
		}
		d.cursorTop += 5
		return
	}
	d.ensure(boxH + 5)
	top := d.cursorTop
	d.text(labelX, top+6.4, strings.ToUpper(label), "F2", 6.6, colMuted)
	d.fillBox(valueX, top, valueW, boxH, 4, colCodeBg)
	for i, ln := range lines {
		d.text(valueX+padX, top+4+size*0.8+float64(i)*lh, ln, "F3", size, colInk)
	}
	d.cursorTop = top + boxH + 5
	d.hasContent = true
}

func (d *pdfDoc) bulletItem(title, asset, body string) {
	const textX = 60.0
	textW := pdfRight - textX
	var titleLines []string
	hasTitle := strings.TrimSpace(title) != ""
	if hasTitle {
		titleLines = wrapWidth(title, "F2", 9.1, textW)
	}
	bodyText := body
	if asset != "" {
		bodyText = fmt.Sprintf("(%s) %s", asset, body)
	}
	bodyLines := wrapWidth(bodyText, "F1", 8.7, textW)
	titleH := float64(len(titleLines)) * 12.0
	bodyH := float64(len(bodyLines)) * 11.4
	d.ensure(titleH + bodyH + 8)
	top := d.cursorTop
	dotY := top + 5
	if !hasTitle {
		dotY = top + 4.5
	}
	d.fillCircle(pdfLeft+4, dotY, 1.5, colMuted)
	for i, ln := range titleLines {
		d.text(textX, top+7.4+float64(i)*12.0, ln, "F2", 9.1, colInk)
	}
	for i, ln := range bodyLines {
		d.text(textX, top+titleH+7.0+float64(i)*11.4, ln, "F1", 8.7, colInk)
	}
	d.cursorTop = top + titleH + bodyH + 7
	d.hasContent = true
}

func (d *pdfDoc) table(headers []string, widths []float64, aligns []int, rows [][]string) {
	const padX = 7.0
	const padY = 5.0
	const size = 8.4
	const lh = 11.0
	drawHeader := func() {
		d.ensure(22)
		top := d.cursorTop
		d.fillBox(pdfLeft, top, pdfContentW, 20, 0, colSurface)
		x := pdfLeft
		for i, h := range headers {
			d.text(x+padX, top+13, strings.ToUpper(h), "F2", 6.6, colMuted)
			x += widths[i]
		}
		d.line(pdfLeft, top+20, pdfRight, top+20, 0.7, colLine)
		d.cursorTop = top + 20
		d.hasContent = true
	}
	drawHeader()
	for _, row := range rows {
		linesPerCell := make([][]string, len(row))
		rowH := 20.0
		for i := range row {
			if i >= len(widths) {
				continue
			}
			lines := wrapWidth(row[i], "F1", size, widths[i]-2*padX)
			linesPerCell[i] = lines
			if h := float64(len(lines))*lh + 2*padY; h > rowH {
				rowH = h
			}
		}
		if d.cursorTop+rowH > pdfContentBottom {
			d.newPage()
			drawHeader()
		}
		top := d.cursorTop
		x := pdfLeft
		for i := range row {
			if i >= len(widths) {
				continue
			}
			for j, ln := range linesPerCell[i] {
				baseline := top + padY + size*0.8 + float64(j)*lh
				if aligns[i] == 1 {
					d.textRight(x+widths[i]-padX, baseline, ln, "F1", size, colInk)
				} else {
					d.text(x+padX, baseline, ln, "F1", size, colInk)
				}
			}
			x += widths[i]
		}
		d.line(pdfLeft, top+rowH, pdfRight, top+rowH, 0.5, colLine)
		d.cursorTop = top + rowH
		d.hasContent = true
	}
	d.cursorTop += 6
}

func (d *pdfDoc) coverHeader() {
	r := d.v.Report
	d.fillBox(0, 0, pdfPageW, pdfBandH, 0, colDark)
	brand := strings.ToUpper(strings.TrimSpace(d.v.Brand))
	d.text(pdfLeft, 30, brand, "F2", 8.2, colBrandText)
	d.text(pdfLeft, 68, "Security posture report", "F2", 24, colWhite)
	sub := strings.TrimSpace(r.Meta.Organisation)
	if sub == "" {
		sub = "Scope: " + r.Meta.ScopeDescription
	} else if r.Meta.ScopeDescription != "" {
		sub += "  |  " + r.Meta.ScopeDescription
	}
	sub = pdfFitLine(sub, "F1", 9, pdfContentW-150)
	d.text(pdfLeft, 92, sub, "F1", 9, colLightText)
	d.textRight(pdfRight, 30, "Scan "+r.Meta.ScanID, "F1", 8, colLightText)
	d.textRight(pdfRight, 46, d.v.GeneratedAt.Format("2 January 2006, 15:04 UTC"), "F1", 8, colLightText)
	d.textRight(pdfRight, 62, modeLabel(r.Meta.Offline)+" mode", "F1", 8, colLightText)
	d.cursorTop = pdfBandH + 20
}

func (d *pdfDoc) executiveSummary() {
	r := d.v.Report
	top := d.cursorTop
	d.outlines = append(d.outlines, pdfOutline{title: "Executive summary", level: 0, page: d.page, top: top})

	bg, fg := gradeColours(r.Summary.Grade)
	cx := pdfLeft + 42
	cy := top + 42
	d.fillCircle(cx, cy, 42, bg)
	d.strokeCircle(cx, cy, 42, 0.8, colLine)
	d.textCenter(cx, cy+15, r.Summary.Grade, "F2", 42, fg)

	x := pdfLeft + 104
	w := pdfRight - x
	rr := top
	rr += d.para(x, rr, w, "Executive summary", "F2", 16, 20, colInk) + 2
	rr += d.para(x, rr, w, d.v.GradeDescription, "F1", 10.5, 14, colInk) + 4
	meta := strings.TrimSpace(r.Meta.Organisation)
	if meta != "" {
		meta += "  |  "
	}
	meta += "Scope: " + r.Meta.ScopeDescription
	rr += d.para(x, rr, w, meta, "F1", 8.5, 12, colMuted)

	heroBottom := top + 84
	if rr > heroBottom {
		heroBottom = rr
	}
	d.cursorTop = heroBottom + 18
	d.hasContent = true

	labels := []string{"Critical", "High", "Medium", "Low", "Total"}
	values := []int{r.Summary.Critical, r.Summary.High, r.Summary.Medium, r.Summary.Low, r.Summary.Total}
	critFg, _, _ := severityColours(model.SeverityCritical)
	highFg, _, _ := severityColours(model.SeverityHigh)
	medFg, _, _ := severityColours(model.SeverityMedium)
	lowFg, _, _ := severityColours(model.SeverityLow)
	cols := []pdfColor{critFg, highFg, medFg, lowFg, colInk}
	const gap = 8.0
	tileW := (pdfContentW - gap*4) / 5
	const tileH = 54.0
	for i := range labels {
		tx := pdfLeft + float64(i)*(tileW+gap)
		d.fillBox(tx, d.cursorTop, tileW, tileH, 8, colSurface)
		d.strokeBox(tx, d.cursorTop, tileW, tileH, 8, 0.7, colLine)
		d.text(tx+11, d.cursorTop+16, strings.ToUpper(labels[i]), "F2", 6.6, colMuted)
		d.text(tx+11, d.cursorTop+42, fmt.Sprintf("%d", values[i]), "F2", 20, cols[i])
	}
	d.cursorTop += tileH
}

func (d *pdfDoc) topFindings() {
	if len(d.v.Top) == 0 {
		return
	}
	d.subheading("Top findings")
	for i, f := range d.v.Top {
		const numW = 18.0
		badgeX := pdfLeft + numW
		titleX := badgeX + badgeWidth(f.Severity.Label()) + 7
		titleW := pdfRight - titleX
		titleLines := wrapWidth(f.Title, "F2", 9.6, titleW)
		remedyX := pdfLeft + numW
		remedyW := pdfRight - remedyX
		remedyLines := wrapWidth(f.Remediation, "F1", 8.8, remedyW)
		titleH := float64(len(titleLines)) * 12.4
		remedyH := float64(len(remedyLines)) * 11.6
		d.ensure(titleH + remedyH + 12)
		top := d.cursorTop
		d.text(pdfLeft, top+8.0, fmt.Sprintf("%d.", i+1), "F2", 9.6, colMuted)
		d.badge(badgeX, top-2.5, f.Severity.Label(), f.Severity)
		for j, ln := range titleLines {
			d.text(titleX, top+8.0+float64(j)*12.4, ln, "F2", 9.6, colInk)
		}
		for j, ln := range remedyLines {
			d.text(remedyX, top+titleH+6.0+float64(j)*11.6, ln, "F1", 8.8, colInk)
		}
		d.cursorTop = top + titleH + remedyH + 9
		d.hasContent = true
	}
}

func (d *pdfDoc) fixThisWeek() {
	d.subheading("What to fix this week")
	any := false
	for _, f := range d.v.Report.Findings {
		if f.Severity.Rank() >= model.SeverityHigh.Rank() {
			d.bulletItem(f.Title, f.Asset, f.Remediation)
			any = true
		}
	}
	if !any {
		d.flowPara(pdfLeft+16, pdfContentW-16, "No critical or high findings were identified in this scan.", "F1", 8.9, 12, colInk)
		d.cursorTop += 6
	}
}

func (d *pdfDoc) scopeAndMethod() {
	r := d.v.Report
	d.section("Scope and method")
	rows := [][2]string{
		{"Organisation", fallback(r.Meta.Organisation, "Not recorded")},
		{"Targets", r.Meta.ScopeDescription},
		{"Scan type", "Passive, read-only checks"},
		{"Authorised by", fallback(r.Meta.AuthorisedBy, "Not recorded")},
		{"Reference", fallback(r.Meta.AuthorisationRef, "Not recorded")},
		{"Tool", fmt.Sprintf("%s %s  |  rules %s", r.Meta.Tool, r.Meta.Version, r.Meta.RulesetVersion)},
		{"Started / finished", fmt.Sprintf("%s / %s", r.Meta.StartedAt.Format("2006-01-02 15:04:05 UTC"), r.Meta.FinishedAt.Format("15:04:05 UTC"))},
		{"Mode", modeLabel(r.Meta.Offline)},
	}
	for _, row := range rows {
		d.kvRow(row[0], row[1], "F1", 8.8, 11.8, colInk)
	}

	d.subheading("Limitations")
	if len(r.Meta.Limitations) == 0 {
		d.flowPara(pdfLeft+16, pdfContentW-16, "No scan limitations recorded.", "F1", 8.8, 11.8, colMuted)
		d.cursorTop += 4
	} else {
		for _, l := range r.Meta.Limitations {
			d.bulletItem("", "", l)
		}
	}

	if len(r.Meta.ToolVersions) > 0 {
		d.subheading("External tools detected")
		keys := make([]string, 0, len(r.Meta.ToolVersions))
		for k := range r.Meta.ToolVersions {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			d.bulletItem("", "", fmt.Sprintf("%s %s", k, r.Meta.ToolVersions[k]))
		}
	}

	if len(d.v.Categories) > 0 {
		d.subheading("Findings by category")
		rows := make([][]string, 0, len(d.v.Categories))
		for _, c := range d.v.Categories {
			rows = append(rows, []string{c.Category, fmt.Sprintf("%d", c.Count)})
		}
		d.table([]string{"Category", "Findings"}, []float64{399, 100}, []int{0, 1}, rows)
	}
}

func (d *pdfDoc) findings() {
	r := d.v.Report
	if len(r.Findings) == 0 {
		d.section("Findings")
		d.flowPara(pdfLeft, pdfContentW, "No findings were recorded for the checks in this scan.", "F1", 8.9, 12, colMuted)
		d.cursorTop += 4
		return
	}
	d.sectionWithKeep("Findings", d.findingHeight(r.Findings[0])+12)
	for _, f := range r.Findings {
		d.finding(f)
	}
}

func kvRowHeight(value, font string, size, lh float64) float64 {
	lines := wrapWidth(value, font, size, pdfRight-132)
	h := float64(len(lines)) * lh
	if h < 11 {
		h = 11
	}
	return h + 5
}

func codeRowHeight(code string) float64 {
	lines := wrapWidth(code, "F3", 7.7, pdfRight-132-12)
	return float64(len(lines))*10.6 + 8 + 5
}

func (d *pdfDoc) findingHeight(f model.Finding) float64 {
	const titleX = 60.0
	badgeW := badgeWidth(f.Severity.Label())
	titleW := pdfRight - titleX - badgeW - 8
	titleH := float64(len(wrapWidth(f.Title, "F2", 10.4, titleW))) * 13.2
	meta := fmt.Sprintf("%s  |  %s  |  Confidence: %s  |  Asset: %s", f.ID, f.Category, fallback(f.Confidence, "unknown"), f.Asset)
	metaH := float64(len(wrapWidth(meta, "F1", 7.9, pdfRight-titleX))) * 11
	totalH := titleH + 2 + metaH + 11 + codeRowHeight(f.Evidence) + kvRowHeight(f.Remediation, "F1", 8.7, 11.6)
	if f.WhyItMatters != "" {
		totalH += kvRowHeight(f.WhyItMatters, "F1", 8.7, 11.6)
	}
	owner := strings.TrimSpace(f.Owner)
	effort := strings.TrimSpace(f.Effort)
	if owner != "" || effort != "" {
		totalH += kvRowHeight(owner+" "+effort, "F1", 8.7, 11.6)
	}
	if len(f.References) > 0 {
		totalH += kvRowHeight(strings.Join(f.References, "; "), "F1", 8.2, 11)
	}
	if len(f.ControlMappings) > 0 {
		totalH += kvRowHeight(strings.Join(f.ControlMappings, "; "), "F1", 8.2, 11)
	}
	return totalH + 12
}

func (d *pdfDoc) finding(f model.Finding) {
	d.gap(12)
	fg, _, _ := severityColours(f.Severity)
	const titleX = 60.0
	badgeW := badgeWidth(f.Severity.Label())
	titleW := pdfRight - titleX - badgeW - 8
	titleLines := wrapWidth(f.Title, "F2", 10.4, titleW)
	titleH := float64(len(titleLines)) * 13.2
	meta := fmt.Sprintf("%s  |  %s  |  Confidence: %s  |  Asset: %s", f.ID, f.Category, fallback(f.Confidence, "unknown"), f.Asset)
	owner := strings.TrimSpace(f.Owner)
	effort := strings.TrimSpace(f.Effort)
	totalH := d.findingHeight(f)
	if totalH <= pdfContentBottom-pdfContentTop && d.cursorTop+totalH > pdfContentBottom {
		d.newPage()
	}
	d.ensure(titleH + 64)
	top := d.cursorTop
	d.fillBox(pdfLeft, top-1, 3, titleH+2, 1.5, fg)
	for i, ln := range titleLines {
		d.text(titleX, top+8.4+float64(i)*13.2, ln, "F2", 10.4, colInk)
	}
	d.badge(pdfRight-badgeW, top-2, f.Severity.Label(), f.Severity)
	d.outlines = append(d.outlines, pdfOutline{
		title: fmt.Sprintf("[%s] %s", f.Severity.Label(), asciiText(f.Title)),
		level: 1,
		page:  d.page,
		top:   top,
	})
	d.cursorTop = top + titleH + 2
	d.hasContent = true

	d.flowPara(titleX, pdfRight-titleX, meta, "F1", 7.9, 11, colMuted)
	d.cursorTop += 4
	d.line(titleX, d.cursorTop, pdfRight, d.cursorTop, 0.5, colHairline)
	d.cursorTop += 7

	d.codeRow("Evidence", f.Evidence)
	if f.WhyItMatters != "" {
		d.kvRow("Why it matters", f.WhyItMatters, "F1", 8.7, 11.6, colInk)
	}
	d.kvRow("Remediation", f.Remediation, "F1", 8.7, 11.6, colInk)
	if owner != "" || effort != "" {
		parts := []string{}
		if owner != "" {
			parts = append(parts, owner)
		}
		if effort != "" {
			parts = append(parts, effort)
		}
		d.kvRow("Owner / effort", strings.Join(parts, "  |  "), "F1", 8.7, 11.6, colInk)
	}
	if len(f.References) > 0 {
		d.kvRow("References", strings.Join(f.References, "; "), "F1", 8.2, 11, colMuted)
	}
	if len(f.ControlMappings) > 0 {
		d.kvRow("Controls", strings.Join(f.ControlMappings, "; "), "F1", 8.2, 11, colMuted)
	}
	d.cursorTop += 2
	d.line(pdfLeft, d.cursorTop, pdfRight, d.cursorTop, 0.5, colLine)
	d.cursorTop += 10
}

func (d *pdfDoc) remediationPlan() {
	r := d.v.Report
	d.section("Remediation plan")
	bands := []struct {
		title string
		rank  int
	}{
		{"Now: critical and high", model.SeverityHigh.Rank()},
		{"Next 30 days: medium", model.SeverityMedium.Rank()},
		{"Next 90 days: low and hygiene", model.SeverityLow.Rank()},
	}
	for _, band := range bands {
		d.subheading(band.title)
		found := false
		seen := map[string]bool{}
		for _, f := range r.Findings {
			if band.rank == model.SeverityHigh.Rank() && f.Severity.Rank() < model.SeverityHigh.Rank() {
				continue
			}
			if band.rank != model.SeverityHigh.Rank() && f.Severity.Rank() != band.rank {
				continue
			}
			key := f.ID + "|" + f.Remediation
			if seen[key] {
				continue
			}
			seen[key] = true
			d.bulletItem(f.Title, f.Asset, f.Remediation)
			found = true
		}
		if !found {
			d.flowPara(pdfLeft+16, pdfContentW-16, "Nothing in this band.", "F1", 8.8, 11.8, colMuted)
			d.cursorTop += 4
		}
	}
}

func (d *pdfDoc) complianceMapping() {
	d.section("Compliance mapping")
	if len(d.v.Controls) == 0 {
		d.flowPara(pdfLeft, pdfContentW, "No controls were mapped.", "F1", 8.9, 12, colMuted)
		d.cursorTop += 4
	} else {
		rows := make([][]string, 0, len(d.v.Controls))
		for _, c := range d.v.Controls {
			rows = append(rows, []string{c.Control, fmt.Sprintf("%d", c.Count)})
		}
		d.table([]string{"Control", "Findings mapped"}, []float64{399, 100}, []int{0, 1}, rows)
	}
	d.gap(8)
	d.flowPara(pdfLeft, pdfContentW, "This is a mapping to recognised control language, not an audit, certification or legal opinion.", "F4", 8.2, 11, colMuted)
	d.cursorTop += 4
}

func (d *pdfDoc) quickReference() {
	d.section("Incident reporting quick reference")
	rows := make([][]string, 0, len(d.v.QuickReference))
	for _, q := range d.v.QuickReference {
		rows = append(rows, []string{q.Authority, q.Window, q.Note})
	}
	d.table([]string{"Authority", "Window", "Note"}, []float64{120, 80, 299}, []int{0, 0, 0}, rows)
}

func (d *pdfDoc) dependencies() {
	r := d.v.Report
	if len(r.Dependencies) == 0 {
		return
	}
	d.section("Dependencies")
	rows := make([][]string, 0, len(r.Dependencies))
	for _, dep := range r.Dependencies {
		rows = append(rows, []string{dep.Ecosystem, dep.Name, dep.Version, dep.File})
	}
	d.table([]string{"Ecosystem", "Package", "Version", "File"}, []float64{80, 200, 80, 139}, []int{0, 0, 0, 0}, rows)
}

func (d *pdfDoc) evidenceAppendix() {
	r := d.v.Report
	d.section("Evidence appendix")
	rows := [][2]string{
		{"Scan ID", r.Meta.ScanID},
		{"Tool", fmt.Sprintf("%s %s", r.Meta.Tool, r.Meta.Version)},
		{"Ruleset", r.Meta.RulesetVersion},
		{"Started", r.Meta.StartedAt.Format(time.RFC3339)},
		{"Finished", r.Meta.FinishedAt.Format(time.RFC3339)},
		{"Passive scan", fmt.Sprintf("%t", r.Meta.Passive)},
	}
	if len(r.Meta.Exclusions) > 0 {
		rows = append(rows, [2]string{"Exclusions", strings.Join(r.Meta.Exclusions, ", ")})
	}
	for _, row := range rows {
		d.kvRow(row[0], row[1], "F1", 8.8, 11.8, colInk)
	}
	d.gap(10)
	d.ensure(20)
	d.line(pdfLeft, d.cursorTop, pdfRight, d.cursorTop, 0.5, colLine)
	d.cursorTop += 8
	d.flowPara(pdfLeft, pdfContentW, "This report is an automated, read-only posture assessment. It is not a penetration test, audit or certification. Only scan systems you own or have written permission to assess.", "F4", 8.2, 11, colMuted)
}

func (d *pdfDoc) drawPageFurniture() {
	nPages := len(d.pages)
	brand := strings.ToUpper(strings.TrimSpace(d.v.Brand))
	for i := range d.pages {
		prev := d.page
		d.page = i
		if i > 0 {
			d.text(pdfLeft, 32, brand, "F2", 7.4, colMuted)
			d.textRight(pdfRight, 32, "Security posture report", "F1", 7.4, colMuted)
			d.line(pdfLeft, 44, pdfRight, 44, 0.6, colLine)
		}
		d.line(pdfLeft, 802, pdfRight, 802, 0.6, colLine)
		leftText := brand + " | Security posture report |"
		d.text(pdfLeft, 816, leftText, "F1", 7.2, colMuted)
		linkText := "Souq Limited"
		// asciiText trims trailing spaces, so add the Helvetica space width by hand.
		linkX := pdfLeft + pdfTextWidth(leftText, "F1", 7.2) + 0.278*7.2
		linkW := pdfTextWidth(linkText, "F1", 7.2)
		d.text(linkX, 816, linkText, "F1", 7.2, colAccent)
		d.line(linkX, 818.4, linkX+linkW, 818.4, 0.5, colAccent)
		d.cur().links = append(d.cur().links, pdfLinkAnnot{
			rect: [4]float64{linkX, pdfPageH - 816 - 2, linkX + linkW, pdfPageH - 816 + 8},
			uri:  "https://souqlimited.org/",
		})
		d.textRight(pdfRight, 816, fmt.Sprintf("Page %d of %d", i+1, nPages), "F1", 7.2, colMuted)
		d.page = prev
	}
}

type pdfOutlineNode struct {
	obj      int
	item     pdfOutline
	parent   *pdfOutlineNode
	children []*pdfOutlineNode
	prev     *pdfOutlineNode
	next     *pdfOutlineNode
}

func (n *pdfOutlineNode) descendants() int {
	total := len(n.children)
	for _, c := range n.children {
		total += c.descendants()
	}
	return total
}

func (d *pdfDoc) bytes() []byte {
	n := len(d.pages)
	nextObj := 8 + 2*n
	outlinesObj := 0
	if len(d.outlines) > 0 {
		outlinesObj = nextObj
		nextObj += 1 + len(d.outlines)
	}
	totalObjs := nextObj - 1
	pageObj := func(i int) int { return 8 + 2*i }
	contentObj := func(i int) int { return 9 + 2*i }

	var out bytes.Buffer
	out.WriteString("%PDF-1.4\n%\xE2\xE3\xCF\xD3\n")
	offsets := make([]int, totalObjs+1)
	writeObj := func(num int, body string) {
		offsets[num] = out.Len()
		fmt.Fprintf(&out, "%d 0 obj\n%s\nendobj\n", num, body)
	}

	catalog := "<< /Type /Catalog /Pages 2 0 R"
	if outlinesObj > 0 {
		catalog += fmt.Sprintf(" /Outlines %d 0 R /PageMode /UseOutlines", outlinesObj)
	}
	catalog += " /Lang (en-GB) >>"
	writeObj(1, catalog)

	kids := make([]string, 0, n)
	for i := 0; i < n; i++ {
		kids = append(kids, fmt.Sprintf("%d 0 R", pageObj(i)))
	}
	writeObj(2, fmt.Sprintf("<< /Type /Pages /Kids [%s] /Count %d >>", strings.Join(kids, " "), n))
	writeObj(3, "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>")
	writeObj(4, "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>")
	writeObj(5, "<< /Type /Font /Subtype /Type1 /BaseFont /Courier /Encoding /WinAnsiEncoding >>")
	writeObj(6, "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Oblique /Encoding /WinAnsiEncoding >>")
	r := d.v.Report
	title := fmt.Sprintf("%s Security posture report", d.v.Brand)
	author := fallback(r.Meta.Organisation, d.v.Brand)
	writeObj(7, fmt.Sprintf("<< /Title (%s) /Author (%s) /Creator (Souq Posture) /Producer (Souq Posture) /CreationDate (D:%s) >>",
		pdfEscape(asciiText(title)), pdfEscape(asciiText(author)), d.v.GeneratedAt.UTC().Format("20060102150405Z")))

	for i := 0; i < n; i++ {
		annots := ""
		if len(d.pages[i].links) > 0 {
			parts := make([]string, 0, len(d.pages[i].links))
			for _, l := range d.pages[i].links {
				parts = append(parts, fmt.Sprintf("<< /Type /Annot /Subtype /Link /Rect [%.2f %.2f %.2f %.2f] /Border [0 0 0] /A << /S /URI /URI (%s) >> >>",
					l.rect[0], l.rect[1], l.rect[2], l.rect[3], pdfEscape(l.uri)))
			}
			annots = fmt.Sprintf(" /Annots [%s]", strings.Join(parts, " "))
		}
		writeObj(pageObj(i), fmt.Sprintf("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 %.0f %.0f] /Resources << /Font << /F1 3 0 R /F2 4 0 R /F3 5 0 R /F4 6 0 R >> >> /Contents %d 0 R%s >>", pdfPageW, pdfPageH, contentObj(i), annots))
		content := d.pages[i].buf.String()
		writeObj(contentObj(i), fmt.Sprintf("<< /Length %d >>\nstream\n%s\nendstream", len(content), content))
	}

	if outlinesObj > 0 {
		root := &pdfOutlineNode{}
		stack := []*pdfOutlineNode{root}
		itemBase := outlinesObj + 1
		nodes := make([]*pdfOutlineNode, 0, len(d.outlines))
		for i, e := range d.outlines {
			for len(stack) > e.level+1 {
				stack = stack[:len(stack)-1]
			}
			parent := stack[len(stack)-1]
			node := &pdfOutlineNode{obj: itemBase + i, item: e, parent: parent}
			parent.children = append(parent.children, node)
			stack = append(stack, node)
			nodes = append(nodes, node)
		}
		var link func(children []*pdfOutlineNode)
		link = func(children []*pdfOutlineNode) {
			for i, c := range children {
				if i > 0 {
					c.prev = children[i-1]
				}
				if i < len(children)-1 {
					c.next = children[i+1]
				}
				link(c.children)
			}
		}
		link(root.children)
		for _, node := range nodes {
			parentObj := outlinesObj
			if node.parent != root {
				parentObj = node.parent.obj
			}
			parts := []string{
				fmt.Sprintf("/Title (%s)", pdfEscape(node.item.title)),
				fmt.Sprintf("/Parent %d 0 R", parentObj),
				fmt.Sprintf("/Dest [%d 0 R /XYZ 0 %.2f null]", pageObj(node.item.page), pdfPageH-node.item.top),
			}
			if len(node.children) > 0 {
				parts = append(parts,
					fmt.Sprintf("/First %d 0 R", node.children[0].obj),
					fmt.Sprintf("/Last %d 0 R", node.children[len(node.children)-1].obj),
					fmt.Sprintf("/Count %d", node.descendants()),
				)
			}
			if node.prev != nil {
				parts = append(parts, fmt.Sprintf("/Prev %d 0 R", node.prev.obj))
			}
			if node.next != nil {
				parts = append(parts, fmt.Sprintf("/Next %d 0 R", node.next.obj))
			}
			writeObj(node.obj, "<< "+strings.Join(parts, " ")+" >>")
		}
		rootParts := []string{"/Type /Outlines"}
		if len(root.children) > 0 {
			rootParts = append(rootParts,
				fmt.Sprintf("/First %d 0 R", root.children[0].obj),
				fmt.Sprintf("/Last %d 0 R", root.children[len(root.children)-1].obj),
				fmt.Sprintf("/Count %d", root.descendants()),
			)
		}
		writeObj(outlinesObj, "<< "+strings.Join(rootParts, " ")+" >>")
	}

	xrefOffset := out.Len()
	fmt.Fprintf(&out, "xref\n0 %d\n0000000000 65535 f \n", totalObjs+1)
	for i := 1; i <= totalObjs; i++ {
		fmt.Fprintf(&out, "%010d 00000 n \n", offsets[i])
	}
	fmt.Fprintf(&out, "trailer\n<< /Size %d /Root 1 0 R /Info 7 0 R >>\nstartxref\n%d\n%%%%EOF\n", totalObjs+1, xrefOffset)
	return out.Bytes()
}

func fallback(v, f string) string {
	if strings.TrimSpace(v) == "" {
		return f
	}
	return v
}

func RenderPDF(v View) ([]byte, error) {
	d := &pdfDoc{v: v, pages: []*pdfPage{{}}}
	d.coverHeader()
	d.executiveSummary()
	d.topFindings()
	d.fixThisWeek()
	d.scopeAndMethod()
	d.findings()
	d.remediationPlan()
	d.complianceMapping()
	d.quickReference()
	d.dependencies()
	d.evidenceAppendix()
	d.drawPageFurniture()
	return d.bytes(), nil
}
