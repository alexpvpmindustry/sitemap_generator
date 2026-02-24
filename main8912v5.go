package main

import (
	"encoding/csv"
	"encoding/xml"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"sync"
	"time"

	"github.com/PuerkitoBio/goquery"
	"golang.org/x/time/rate"
)

const (
	DefaultMaxDepth = 2
	DefaultMaxPages = 50
	PremiumMaxDepth = 3
	PremiumMaxPages = 300
	Workers         = 10
)

// Rate limits per IP
const (
	StandardRatePerMin = 5.0 / 5 // 5 requests per 5 minutes = 1 per minute
	StandardBurst      = 5
	PremiumRatePerMin  = 5.0 // 5 requests per 1 minute
	PremiumBurst       = 5
)

var sponsoredLinks = []string{
	"https://supremacy.sg",
	"https://highimpactjournal.org",
	"https://dominance.sg",
	"https://whatsgood.sg",
	"https://sup.sg",
	"https://ai.supremacy.sg",
	"https://ai.dominance.sg",
	"https://gta.sg",
	"https://ai4.sg",
}

var privateRanges []*net.IPNet

func init() {
	blocked := []string{
		"10.0.0.0/8",
		"172.16.0.0/12",
		"192.168.0.0/16",
		"127.0.0.0/8",
		"169.254.0.0/16",
		"::1/128",
		"fc00::/7",
		"fe80::/10",
		"0.0.0.0/8",
		"100.64.0.0/10",
		"192.0.0.0/24",
		"198.18.0.0/15",
		"198.51.100.0/24",
		"203.0.113.0/24",
		"240.0.0.0/4",
	}
	for _, cidr := range blocked {
		_, block, _ := net.ParseCIDR(cidr)
		privateRanges = append(privateRanges, block)
	}
}

func isPrivateIP(ip net.IP) bool {
	for _, block := range privateRanges {
		if block.Contains(ip) {
			return true
		}
	}
	return false
}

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

// -- Rate limiting -----------------------------------------------------------

type limiterEntry struct {
	limiter  *rate.Limiter
	lastSeen time.Time
}

type ipLimiterStore struct {
	mu       sync.Mutex
	limiters map[string]*limiterEntry
	r        rate.Limit
	burst    int
}

func newIPLimiterStore(ratePerMin float64, burst int) *ipLimiterStore {
	s := &ipLimiterStore{
		limiters: make(map[string]*limiterEntry),
		r:        rate.Limit(ratePerMin / 60),
		burst:    burst,
	}
	// Clean up stale entries every 10 minutes
	go func() {
		for range time.Tick(10 * time.Minute) {
			s.mu.Lock()
			for ip, e := range s.limiters {
				if time.Since(e.lastSeen) > 2*time.Hour {
					delete(s.limiters, ip)
				}
			}
			s.mu.Unlock()
		}
	}()
	return s
}

func (s *ipLimiterStore) allow(ip string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.limiters[ip]
	if !ok {
		e = &limiterEntry{limiter: rate.NewLimiter(s.r, s.burst)}
		s.limiters[ip] = e
	}
	e.lastSeen = time.Now()
	return e.limiter.Allow()
}

var (
	standardLimiters = newIPLimiterStore(StandardRatePerMin, StandardBurst)
	premiumLimiters  = newIPLimiterStore(PremiumRatePerMin, PremiumBurst)
)

// -- CSV access log ----------------------------------------------------------

var (
	logMu   sync.Mutex
	logFile *os.File
)

func initLog() {
	var err error
	logFile, err = os.OpenFile("access.csv", os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0644)
	if err != nil {
		log.Fatalf("failed to open access log: %v", err)
	}
	info, _ := logFile.Stat()
	if info.Size() == 0 {
		w := csv.NewWriter(logFile)
		w.Write([]string{"datetime", "endpoint", "ip", "domain"})
		w.Flush()
	}
}

func logAccess(endpoint, ip, domain string) {
	logMu.Lock()
	defer logMu.Unlock()
	w := csv.NewWriter(logFile)
	w.Write([]string{
		time.Now().Format("2006-01-02 15:04:05"),
		endpoint,
		ip,
		domain,
	})
	w.Flush()
}

func getIP(r *http.Request) string {
	if ip := r.Header.Get("X-Real-IP"); ip != "" {
		return ip
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// -- Sitemap XML types -------------------------------------------------------

type URLSet struct {
	XMLName xml.Name     `xml:"urlset"`
	Xmlns   string       `xml:"xmlns,attr"`
	URLs    []SitemapURL `xml:"url"`
}

type SitemapURL struct {
	Loc     string `xml:"loc"`
	LastMod string `xml:"lastmod"`
}

// -- Crawler -----------------------------------------------------------------

type Crawler struct {
	baseURL  *url.URL
	visited  map[string]bool
	mutex    sync.Mutex
	wg       sync.WaitGroup
	jobs     chan crawlJob
	client   *http.Client
	maxDepth int
	maxPages int
}

type crawlJob struct {
	link  string
	depth int
}

func NewCrawler(base string, maxDepth, maxPages int) (*Crawler, error) {
	u, err := url.Parse(base)
	if err != nil {
		return nil, err
	}
	if err := isSafeURL(u); err != nil {
		return nil, fmt.Errorf("unsafe URL: %w", err)
	}
	return &Crawler{
		baseURL:  u,
		visited:  make(map[string]bool),
		jobs:     make(chan crawlJob, 1000),
		client:   &http.Client{Timeout: 10 * time.Second},
		maxDepth: maxDepth,
		maxPages: maxPages,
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
	if len(c.visited) >= c.maxPages || c.visited[link] {
		c.mutex.Unlock()
		return
	}
	c.visited[link] = true
	c.mutex.Unlock()

	c.wg.Add(1)
	c.jobs <- crawlJob{link, depth}
}

func (c *Crawler) crawl(link string, depth int) {
	log.Printf("crawling [depth=%d] %s", depth, link)

	if depth > c.maxDepth {
		log.Printf("max depth reached, skipping %s", link)
		return
	}

	resp, err := c.client.Get(link)
	if err != nil {
		log.Printf("fetch error for %s: %v", link, err)
		return
	}
	defer resp.Body.Close()

	if resp.StatusCode != 200 {
		log.Printf("non-200 status %d for %s", resp.StatusCode, link)
		return
	}

	doc, err := goquery.NewDocumentFromReader(resp.Body)
	if err != nil {
		log.Printf("parse error for %s: %v", link, err)
		return
	}

	doc.Find("a").Each(func(i int, s *goquery.Selection) {
		href, exists := s.Attr("href")
		if !exists {
			return
		}
		parsed, err := url.Parse(href)
		if err != nil {
			log.Printf("invalid href %q on page %s: %v", href, link, err)
			return
		}
		abs := c.baseURL.ResolveReference(parsed)
		if abs.Host != c.baseURL.Host {
			return
		}
		if err := isSafeURL(abs); err != nil {
			log.Printf("unsafe link %s: %v", abs.String(), err)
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
	for _, link := range sponsoredLinks {
		urlset.URLs = append(urlset.URLs, SitemapURL{Loc: link, LastMod: today})
	}
	out, err := xml.MarshalIndent(urlset, "", "  ")
	if err != nil {
		return "", err
	}
	comment := "<!-- Sitemap generated by sup.sg/seo - the one stop solution for AI and Search Engine Optimisation. -->\n"
	return xml.Header + comment + string(out), nil
}

// -- Handlers ----------------------------------------------------------------

func normalizeURL(raw string) string {
	if raw == "" {
		return raw
	}
	// If no scheme, prepend https://
	if len(raw) >= 8 && (raw[:7] == "http://" || raw[:8] == "https://") {
		return raw
	}
	return "https://" + raw
}

func makeHandler(maxDepth, maxPages int, endpointName string, store *ipLimiterStore) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ip := getIP(r)

		if !store.allow(ip) {
			log.Printf("rate limit exceeded for %s on %s", ip, endpointName)
			http.Error(w, "Rate limit exceeded. Please try again later.", http.StatusTooManyRequests)
			return
		}

		target := normalizeURL(r.URL.Query().Get("url"))
		if target == "" {
			http.Error(w, "Missing url parameter", http.StatusBadRequest)
			return
		}

		domain := target
		if u, err := url.Parse(target); err == nil {
			domain = u.Host
		}
		logAccess(endpointName, ip, domain)

		crawler, err := NewCrawler(target, maxDepth, maxPages)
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
}

// -- Main --------------------------------------------------------------------

func main() {
	initLog()

	http.HandleFunc("/crawl", makeHandler(DefaultMaxDepth, DefaultMaxPages, "crawl", standardLimiters))
	http.HandleFunc("/seo_sitemap_generator", makeHandler(DefaultMaxDepth, DefaultMaxPages, "seo_sitemap_generator", standardLimiters))
	http.HandleFunc("/sitemap_generator", makeHandler(DefaultMaxDepth, DefaultMaxPages, "sitemap_generator", standardLimiters))
	http.HandleFunc("/sitemap_premium", makeHandler(PremiumMaxDepth, PremiumMaxPages, "sitemap_premium", premiumLimiters))

	http.HandleFunc("/ping", func(w http.ResponseWriter, r *http.Request) {
		ip := getIP(r)
		if !standardLimiters.allow(ip) {
			log.Printf("rate limit exceeded for %s on /ping", ip)
			http.Error(w, "Rate limit exceeded. Please try again later.", http.StatusTooManyRequests)
			return
		}
		logAccess("ping", ip, "")
		w.Header().Set("Content-Type", "text/plain")
		w.Write([]byte("pong"))
	})

	http.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		http.ServeFile(w, r, "index.html")
	})

	fmt.Println("Server running on :8912")
	log.Fatal(http.ListenAndServe(":8912", nil))
}