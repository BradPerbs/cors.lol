package transform

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"image"
	_ "image/gif"
	"image/jpeg"
	"image/png"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"

	"github.com/PuerkitoBio/goquery"
	"golang.org/x/image/draw"
	_ "golang.org/x/image/webp"
)

var jsonpCallbackRe = regexp.MustCompile(`^[a-zA-Z_$][0-9a-zA-Z_$.]{0,63}$`)

type Options struct {
	Format      string // "json"
	Extract     string // CSS selector
	Callback    string // JSONP function name
	Iframe      bool
	ImageWidth  int
	ImageHeight int
	ImageFit    string // "contain" | "cover"
	ImageFormat string // "jpeg" | "png"
	ImageQual   int    // 1..100
}

func (o Options) NeedsBuffer() bool {
	return o.Format != "" || o.Extract != "" || o.Callback != "" || o.HasImageTransform()
}

func (o Options) HasImageTransform() bool {
	return o.ImageWidth > 0 || o.ImageHeight > 0 || o.ImageFormat != ""
}

func (o Options) Signature() string {
	return fmt.Sprintf("f=%s|e=%s|cb=%s|if=%t|iw=%d|ih=%d|fit=%s|ifmt=%s|iq=%d",
		o.Format, o.Extract, o.Callback, o.Iframe, o.ImageWidth, o.ImageHeight, o.ImageFit, o.ImageFormat, o.ImageQual)
}

func ValidateCallback(name string) bool {
	return jsonpCallbackRe.MatchString(name)
}

// ApplyIframeHeaders strips X-Frame-Options and CSP frame-ancestors so pages can render in iframes.
func ApplyIframeHeaders(h http.Header) {
	h.Del("X-Frame-Options")
	for _, key := range []string{"Content-Security-Policy", "Content-Security-Policy-Report-Only"} {
		vals := h.Values(key)
		if len(vals) == 0 {
			continue
		}
		h.Del(key)
		for _, v := range vals {
			parts := strings.Split(v, ";")
			kept := make([]string, 0, len(parts))
			for _, part := range parts {
				trimmed := strings.TrimSpace(part)
				if trimmed == "" {
					continue
				}
				if strings.HasPrefix(strings.ToLower(trimmed), "frame-ancestors") {
					continue
				}
				kept = append(kept, trimmed)
			}
			if len(kept) > 0 {
				h.Add(key, strings.Join(kept, "; "))
			}
		}
	}
}

// Apply executes data format conversion, HTML selector extraction, image resize, and/or JSONP wrapping.
func Apply(body []byte, contentType string, opts Options) ([]byte, string, error) {
	ct := contentType
	data := body

	if opts.HasImageTransform() {
		out, newCT, err := transformImage(data, opts)
		if err != nil {
			return nil, "", err
		}
		return out, newCT, nil
	}

	if opts.Extract != "" {
		out, err := extractHTML(data, opts.Extract)
		if err != nil {
			return nil, "", err
		}
		data = out
		ct = "application/json; charset=utf-8"
	} else if strings.EqualFold(opts.Format, "json") {
		out, err := convertToJSON(data, ct)
		if err != nil {
			return nil, "", err
		}
		data = out
		ct = "application/json; charset=utf-8"
	}

	if opts.Callback != "" {
		if !ValidateCallback(opts.Callback) {
			return nil, "", errors.New("invalid JSONP callback name")
		}
		payload := bytes.TrimSpace(data)
		if !json.Valid(payload) {
			encoded, _ := json.Marshal(string(data))
			payload = encoded
		}
		wrapped := fmt.Sprintf("/**/ typeof %s === 'function' && %s(%s);", opts.Callback, opts.Callback, string(payload))
		data = []byte(wrapped)
		ct = "application/javascript; charset=utf-8"
	}

	return data, ct, nil
}

func convertToJSON(body []byte, contentType string) ([]byte, error) {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		return []byte("{}"), nil
	}
	if json.Valid(trimmed) {
		return trimmed, nil
	}

	lct := strings.ToLower(contentType)
	if strings.Contains(lct, "csv") || (!strings.HasPrefix(string(trimmed), "<") && looksLikeCSV(trimmed)) {
		return csvToJSON(trimmed)
	}
	if strings.Contains(lct, "xml") || strings.Contains(lct, "rss") || strings.Contains(lct, "atom") || strings.HasPrefix(string(trimmed), "<") {
		return xmlOrFeedToJSON(trimmed)
	}
	return json.Marshal(map[string]string{
		"content_type": contentType,
		"body":         string(body),
	})
}

func looksLikeCSV(b []byte) bool {
	lines := strings.SplitN(string(b), "\n", 4)
	if len(lines) < 2 {
		return false
	}
	c0 := strings.Count(lines[0], ",")
	c1 := strings.Count(lines[1], ",")
	return c0 > 0 && c0 == c1
}

func csvToJSON(b []byte) ([]byte, error) {
	r := csv.NewReader(bytes.NewReader(b))
	r.FieldsPerRecord = -1
	rows, err := r.ReadAll()
	if err != nil {
		return nil, fmt.Errorf("csv parse failed: %w", err)
	}
	if len(rows) == 0 {
		return []byte("[]"), nil
	}
	headers := rows[0]
	result := make([]map[string]string, 0, len(rows)-1)
	for _, row := range rows[1:] {
		obj := make(map[string]string, len(headers))
		for i, h := range headers {
			key := strings.TrimSpace(h)
			if key == "" {
				key = "col_" + strconv.Itoa(i)
			}
			if i < len(row) {
				obj[key] = row[i]
			} else {
				obj[key] = ""
			}
		}
		result = append(result, obj)
	}
	return json.Marshal(result)
}

type rssDoc struct {
	Channel struct {
		Title       string `xml:"title"`
		Link        string `xml:"link"`
		Description string `xml:"description"`
		Items       []struct {
			Title       string `xml:"title"`
			Link        string `xml:"link"`
			Description string `xml:"description"`
			PubDate     string `xml:"pubDate"`
			GUID        string `xml:"guid"`
		} `xml:"item"`
	} `xml:"channel"`
}

type atomDoc struct {
	Title   string `xml:"title"`
	Updated string `xml:"updated"`
	Links   []struct {
		Href string `xml:"href,attr"`
		Rel  string `xml:"rel,attr"`
	} `xml:"link"`
	Entries []struct {
		Title     string `xml:"title"`
		ID        string `xml:"id"`
		Updated   string `xml:"updated"`
		Summary   string `xml:"summary"`
		Content   string `xml:"content"`
		Links     []struct {
			Href string `xml:"href,attr"`
			Rel  string `xml:"rel,attr"`
		} `xml:"link"`
	} `xml:"entry"`
}

func xmlOrFeedToJSON(b []byte) ([]byte, error) {
	lower := strings.ToLower(string(b[:minInt(len(b), 512)]))
	if strings.Contains(lower, "<rss") {
		var rss rssDoc
		if err := xml.Unmarshal(b, &rss); err == nil && (rss.Channel.Title != "" || len(rss.Channel.Items) > 0) {
			items := make([]map[string]string, 0, len(rss.Channel.Items))
			for _, it := range rss.Channel.Items {
				items = append(items, map[string]string{
					"title":       strings.TrimSpace(it.Title),
					"link":        strings.TrimSpace(it.Link),
					"description": strings.TrimSpace(it.Description),
					"pubDate":     strings.TrimSpace(it.PubDate),
					"guid":        strings.TrimSpace(it.GUID),
				})
			}
			return json.Marshal(map[string]interface{}{
				"type":        "rss",
				"title":       strings.TrimSpace(rss.Channel.Title),
				"link":        strings.TrimSpace(rss.Channel.Link),
				"description": strings.TrimSpace(rss.Channel.Description),
				"items":       items,
			})
		}
	}
	if strings.Contains(lower, "<feed") {
		var atom atomDoc
		if err := xml.Unmarshal(b, &atom); err == nil && (atom.Title != "" || len(atom.Entries) > 0) {
			feedLink := ""
			for _, l := range atom.Links {
				if l.Rel == "" || l.Rel == "alternate" {
					feedLink = l.Href
					break
				}
			}
			items := make([]map[string]string, 0, len(atom.Entries))
			for _, e := range atom.Entries {
				link := ""
				for _, l := range e.Links {
					if l.Rel == "" || l.Rel == "alternate" {
						link = l.Href
						break
					}
				}
				desc := strings.TrimSpace(e.Summary)
				if desc == "" {
					desc = strings.TrimSpace(e.Content)
				}
				items = append(items, map[string]string{
					"title":       strings.TrimSpace(e.Title),
					"link":        link,
					"description": desc,
					"updated":     strings.TrimSpace(e.Updated),
					"id":          strings.TrimSpace(e.ID),
				})
			}
			return json.Marshal(map[string]interface{}{
				"type":    "atom",
				"title":   strings.TrimSpace(atom.Title),
				"link":    feedLink,
				"updated": strings.TrimSpace(atom.Updated),
				"items":   items,
			})
		}
	}

	// Generic XML -> JSON tree
	node, err := parseGenericXML(b)
	if err != nil {
		return nil, fmt.Errorf("xml parse failed: %w", err)
	}
	return json.Marshal(node)
}

type xmlNode struct {
	name     string
	attrs    map[string]string
	text     strings.Builder
	children []*xmlNode
}

func (n *xmlNode) toValue() interface{} {
	if len(n.children) == 0 && len(n.attrs) == 0 {
		return strings.TrimSpace(n.text.String())
	}
	m := make(map[string]interface{})
	for k, v := range n.attrs {
		m["@"+k] = v
	}
	if t := strings.TrimSpace(n.text.String()); t != "" {
		m["#text"] = t
	}
	grouped := make(map[string][]interface{})
	for _, ch := range n.children {
		grouped[ch.name] = append(grouped[ch.name], ch.toValue())
	}
	for k, vals := range grouped {
		if len(vals) == 1 {
			m[k] = vals[0]
		} else {
			m[k] = vals
		}
	}
	return m
}

func parseGenericXML(b []byte) (map[string]interface{}, error) {
	dec := xml.NewDecoder(bytes.NewReader(b))
	var stack []*xmlNode
	var root *xmlNode
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		switch t := tok.(type) {
		case xml.StartElement:
			node := &xmlNode{name: t.Name.Local}
			if len(t.Attr) > 0 {
				node.attrs = make(map[string]string, len(t.Attr))
				for _, a := range t.Attr {
					node.attrs[a.Name.Local] = a.Value
				}
			}
			if len(stack) > 0 {
				parent := stack[len(stack)-1]
				parent.children = append(parent.children, node)
			} else {
				root = node
			}
			stack = append(stack, node)
		case xml.CharData:
			if len(stack) > 0 {
				stack[len(stack)-1].text.Write(t)
			}
		case xml.EndElement:
			if len(stack) > 0 {
				stack = stack[:len(stack)-1]
			}
		}
	}
	if root == nil {
		return map[string]interface{}{}, nil
	}
	return map[string]interface{}{root.name: root.toValue()}, nil
}

func extractHTML(body []byte, selector string) ([]byte, error) {
	doc, err := goquery.NewDocumentFromReader(bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("html parse failed: %w", err)
	}

	type matchItem struct {
		Tag   string            `json:"tag"`
		Text  string            `json:"text"`
		HTML  string            `json:"html,omitempty"`
		Attrs map[string]string `json:"attrs,omitempty"`
	}

	const maxMatches = 500
	matches := make([]matchItem, 0)
	doc.Find(selector).EachWithBreak(func(_ int, s *goquery.Selection) bool {
		if len(matches) >= maxMatches {
			return false
		}
		tag := goquery.NodeName(s)
		inner, _ := s.Html()
		attrs := make(map[string]string)
		if len(s.Nodes) > 0 {
			for _, a := range s.Nodes[0].Attr {
				attrs[a.Key] = a.Val
			}
		}
		matches = append(matches, matchItem{
			Tag:   tag,
			Text:  strings.TrimSpace(s.Text()),
			HTML:  strings.TrimSpace(inner),
			Attrs: attrs,
		})
		return true
	})

	return json.Marshal(map[string]interface{}{
		"selector": selector,
		"count":    len(matches),
		"matches":  matches,
	})
}

func transformImage(body []byte, opts Options) ([]byte, string, error) {
	const maxInputBytes = 10 << 20
	if len(body) > maxInputBytes {
		return nil, "", errors.New("source image exceeds 10 MB transform limit")
	}

	cfg, formatName, err := image.DecodeConfig(bytes.NewReader(body))
	if err != nil {
		return nil, "", fmt.Errorf("unsupported or invalid image: %w", err)
	}
	if cfg.Width <= 0 || cfg.Height <= 0 || int64(cfg.Width)*int64(cfg.Height) > 25_000_000 {
		return nil, "", errors.New("source image dimensions exceed 25 MP safety limit")
	}

	src, _, err := image.Decode(bytes.NewReader(body))
	if err != nil {
		return nil, "", fmt.Errorf("image decode failed: %w", err)
	}

	srcW := src.Bounds().Dx()
	srcH := src.Bounds().Dy()
	dstW := opts.ImageWidth
	dstH := opts.ImageHeight
	if dstW > 2048 {
		dstW = 2048
	}
	if dstH > 2048 {
		dstH = 2048
	}

	if dstW == 0 && dstH == 0 {
		dstW = srcW
		dstH = srcH
	} else if dstW > 0 && dstH == 0 {
		dstH = maxInt(1, int(float64(srcH)*float64(dstW)/float64(srcW)))
	} else if dstH > 0 && dstW == 0 {
		dstW = maxInt(1, int(float64(srcW)*float64(dstH)/float64(srcH)))
	}

	srcRect := src.Bounds()
	if strings.EqualFold(opts.ImageFit, "cover") && opts.ImageWidth > 0 && opts.ImageHeight > 0 {
		srcRatio := float64(srcW) / float64(srcH)
		dstRatio := float64(dstW) / float64(dstH)
		if srcRatio > dstRatio {
			cropW := int(float64(srcH) * dstRatio)
			offsetX := (srcW - cropW) / 2
			srcRect = image.Rect(srcRect.Min.X+offsetX, srcRect.Min.Y, srcRect.Min.X+offsetX+cropW, srcRect.Max.Y)
		} else if srcRatio < dstRatio {
			cropH := int(float64(srcW) / dstRatio)
			offsetY := (srcH - cropH) / 2
			srcRect = image.Rect(srcRect.Min.X, srcRect.Min.Y+offsetY, srcRect.Max.X, srcRect.Min.Y+offsetY+cropH)
		}
	} else if opts.ImageWidth > 0 && opts.ImageHeight > 0 {
		// Default contain fit preserving aspect ratio inside dstW x dstH
		scaleW := float64(dstW) / float64(srcW)
		scaleH := float64(dstH) / float64(srcH)
		scale := scaleW
		if scaleH < scale {
			scale = scaleH
		}
		dstW = maxInt(1, int(float64(srcW)*scale))
		dstH = maxInt(1, int(float64(srcH)*scale))
	}

	dst := image.NewRGBA(image.Rect(0, 0, dstW, dstH))
	draw.BiLinear.Scale(dst, dst.Bounds(), src, srcRect, draw.Over, nil)

	outFormat := strings.ToLower(strings.TrimSpace(opts.ImageFormat))
	if outFormat == "" {
		if formatName == "png" {
			outFormat = "png"
		} else {
			outFormat = "jpeg"
		}
	}

	var buf bytes.Buffer
	switch outFormat {
	case "png":
		if err := png.Encode(&buf, dst); err != nil {
			return nil, "", err
		}
		return buf.Bytes(), "image/png", nil
	case "jpg", "jpeg":
		q := opts.ImageQual
		if q < 1 || q > 100 {
			q = 82
		}
		if err := jpeg.Encode(&buf, dst, &jpeg.Options{Quality: q}); err != nil {
			return nil, "", err
		}
		return buf.Bytes(), "image/jpeg", nil
	default:
		return nil, "", fmt.Errorf("unsupported img_format %q (use jpeg or png)", outFormat)
	}
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}
