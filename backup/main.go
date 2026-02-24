package main

import (
	"encoding/xml"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"sync"
	"time"

	"github.com/PuerkitoBio/goquery"
)

const (
	MaxDepth = 3
	MaxPages = 500
	Workers  = 10
)

// privateRanges holds all IP ranges that should never be crawled.
var privateRanges []*net.IPNet

func init() {
	blocked := []string{
		"10.0.0.0/8",
		"172.16.0.0/12",
		"192.168.0.0/16",
		"127.0.0.0/8",     // loopback
		"169.254.0.0/16",  // link-local (AWS metadata, etc.)
		"::1/128",         // IPv6 loopback
		"fc00::/7",        // IPv6 unique local
		"fe80::/10",       // IPv6 link-local
		"0.0.0.0/8",       // "this" network
		"100.64.0.0/10",   // shared address space (RFC 6598)
		"192.0.0.0/24",    // IETF protocol assignments
		"198.18.0.0/15",   // benchmarking
		"198.51.100.0/24", // documentation
		"203.0.113.0/24",  // documentation
		"240.0.0.0/4",     // reserved
	}
	for _, cidr := range blocked {
		_, block, _ := net.ParseCIDR(cidr)
		privateRanges = append(privateRanges, block)
	}
}

// isPrivateIP returns true if the given IP falls in a blocked range.
func isPrivateIP(ip net.IP) bool {
	for _, block := range privateRanges {
		if block.Contains(ip) {
			return true
		}
	}
	return false
}

// isSafeURL resolves the host to IPs and rejects anything pointing at a
// private/internal address. It also enforces http/https only.
func isSafeURL(u *url.URL) error {
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("scheme %q not allowed", u.Scheme)
	}

	host := u.Hostname()
	addrs, err := net.LookupHost(host)
	if err != nil {
		return fmt.Errorf("could not resolve host: %w", err)
	}
	if len(addrs) == 0 {
		return fmt.Errorf("no addresses found for host")
	}

	for _, addr := range addrs {
		ip := net.ParseIP(addr)
		if ip == nil {
			return fmt.Errorf("invalid IP address: %s", addr)
		}
		if isPrivateIP(ip) {
			return fmt.Errorf("host resolves to private/internal IP %s", addr)
		}
	}
	return nil
}

// -- Sitemap XML types -------------------------------------------------------

type URLSet struct {
	XMLName xml.Name    `xml:"urlset"`
	Xmlns   string      `xml:"xmlns,attr"`
	URLs    []SitemapURL `xml:"url"`
}

type SitemapURL struct {
	Loc     string `xml:"loc"`
	LastMod string `xml:"lastmod"`
}

// -- Crawler -----------------------------------------------------------------

type Crawler struct {
	baseURL *url.URL
	visited map[string]bool
	mutex   sync.Mutex
	wg      sync.WaitGroup
	jobs    chan crawlJob
	client  *http.Client
}

type crawlJob struct {
	link  string
	depth int
}

func NewCrawler(base string) (*Crawler, error) {
	u, err := url.Parse(base)
	if err != nil {
		return nil, err
	}
	if err := isSafeURL(u); err != nil {
		return nil, fmt.Errorf("unsafe URL: %w", err)
	}
	return &Crawler{
		baseURL: u,
		visited: make(map[string]bool),
		jobs:    make(chan crawlJob, 1000),
		// Single shared client — more efficient than per-request clients.
		client: &http.Client{Timeout: 10 * time.Second},
	}, nil
}

func (c *Crawler) Start() {
	for i := 0; i < Workers; i++ {
		go c.worker()
	}
}

func (c *Crawler) worker() {
	for job := range c.jobs {
		c.crawl(job.link, job.depth)
		c.wg.Done()
	}
}

func (c *Crawler) enqueue(link string, depth int) {
	c.mutex.Lock()
	if len(c.visited) >= MaxPages || c.visited[link] {
		c.mutex.Unlock()
		return
	}
	c.visited[link] = true
	c.mutex.Unlock()

	c.wg.Add(1)
	c.jobs <- crawlJob{link, depth}
}

func (c *Crawler) crawl(link string, depth int) {
	if depth > MaxDepth {
		return
	}

	resp, err := c.client.Get(link)
	if err != nil {
		return
	}
	defer resp.Body.Close()

	if resp.StatusCode != 200 {
		return
	}

	doc, err := goquery.NewDocumentFromReader(resp.Body)
	if err != nil {
		return
	}

	doc.Find("a").Each(func(i int, s *goquery.Selection) {
		href, exists := s.Attr("href")
		if !exists {
			return
		}

		parsed, err := url.Parse(href)
		if err != nil {
			return
		}

		abs := c.baseURL.ResolveReference(parsed)

		if abs.Host != c.baseURL.Host {
			return
		}

		// Re-check every discovered URL before enqueuing — a page could
		// contain links that redirect to internal infrastructure.
		if err := isSafeURL(abs); err != nil {
			return
		}

		c.enqueue(abs.String(), depth+1)
	})
}

func (c *Crawler) GenerateSitemap() (string, error) {
	today := time.Now().Format("2006-01-02")

	urlset := URLSet{Xmlns: "http://www.sitemaps.org/schemas/sitemap/0.9"}
	for link := range c.visited {
		urlset.URLs = append(urlset.URLs, SitemapURL{Loc: link, LastMod: today})
	}

	out, err := xml.MarshalIndent(urlset, "", "  ")
	if err != nil {
		return "", err
	}
	return xml.Header + string(out), nil
}

// -- HTTP handler ------------------------------------------------------------

func sitemapHandler(w http.ResponseWriter, r *http.Request) {
	target := r.URL.Query().Get("url")
	if target == "" {
		http.Error(w, "Missing url parameter", http.StatusBadRequest)
		return
	}

	crawler, err := NewCrawler(target)
	if err != nil {
		http.Error(w, fmt.Sprintf("Invalid or unsafe URL: %v", err), http.StatusBadRequest)
		return
	}

	crawler.Start()
	crawler.enqueue(target, 0)
	crawler.wg.Wait()
	close(crawler.jobs)

	sitemap, err := crawler.GenerateSitemap()
	if err != nil {
		http.Error(w, "Failed to generate sitemap", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/xml")
	w.Write([]byte(sitemap))
}

func main() {
	http.HandleFunc("/crawl", sitemapHandler)
	fmt.Println("Server running on :8080")
	log.Fatal(http.ListenAndServe(":8080", nil))
}
