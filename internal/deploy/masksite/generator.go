package masksite

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	"html"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Article represents a blog post on the camouflage site.
type Article struct {
	ID, Title, Date, ReadTime, Category string
	Tags                                []string
	Excerpt                             string
	BodyParagraphs                      []string
	KeyTakeaway                         string
}

// SiteMeta holds descriptive info about the generated camouflage site.
type SiteMeta struct {
	BlogTitle      string    `json:"blogTitle"`
	Tagline        string    `json:"tagline"`
	AuthorName     string    `json:"authorName"`
	AuthorRole     string    `json:"authorRole"`
	AuthorLocation string    `json:"authorLocation"`
	AuthorBio      string    `json:"authorBio"`
	Category       string    `json:"category"`
	AccentColor    string    `json:"accentColor"`
	SecondaryColor string    `json:"secondaryColor"`
	AccentGlow     string    `json:"accentGlow"`
	BgColor        string    `json:"bgColor"`
	SurfaceColor   string    `json:"surfaceColor"`
	SurfaceHover   string    `json:"surfaceHover"`
	BorderColor    string    `json:"borderColor"`
	TextMain       string    `json:"textMain"`
	TextMuted      string    `json:"textMuted"`
	ArticleCount   int       `json:"articleCount"`
	Articles       []Article `json:"articles,omitempty"`
	GeneratedAt    string    `json:"generatedAt"`
}

type colorPair struct{ Accent, Secondary, Glow string }
type topicSpec struct {
	slug, title, subcat, focus, mechanism, outcome string
	tags                                           []string
}
type themeSpec struct {
	category                       string
	titles, taglines, roles, bios  []string
	accents                        []colorPair
	openers, bridges, closings     []string
	topics                         []topicSpec
}

var (
	firstNames = []string{"Julian", "Liam", "Marcus", "Adrian", "Tobias", "Clara", "Elena", "Nadia", "Soren", "Hannah", "Felix", "Maya"}
	lastNames  = []string{"Mercer", "Vance", "Thorne", "Sterling", "Lindholm", "Richter", "Kovacs", "Nystrom", "Voss", "Halvorsen", "Sato", "Keller"}
	locations  = []string{"Zurich, Switzerland", "Seattle, WA", "Stockholm, Sweden", "Oslo, Norway", "Vancouver, BC", "Berlin, Germany", "Kyoto, Japan", "Edinburgh, UK"}
	pubDates   = []string{"Jan 18, 2026", "Dec 04, 2025", "Oct 22, 2025", "Aug 15, 2025", "Jun 29, 2025", "Apr 11, 2025"}
	bgColors   = []string{"#0b0f17", "#0a0d14", "#0d1117", "#0f141c", "#10141d"}
	surfColors = []string{"#111827", "#131b26", "#161e2e", "#151c28"}
)

var themeCatalog = []themeSpec{
	{
		category: "Systems & Distributed Engineering",
		titles:   []string{"Substrate Journal", "Latency & Wire", "Kernel Craft", "Low-Level Dispatch", "The Wireframe Log", "Systems & Protocols"},
		taglines: []string{"Technical reflections on Linux kernel networking, memory models, and zero-allocation systems.", "Notes on high-throughput distributed consensus, hardware topologies, and network protocols."},
		roles:    []string{"Principal Systems Architect", "Distributed Infrastructure Engineer", "Low-Latency Platform Engineer", "Runtime Systems Specialist"},
		bios:     []string{"Focused on cache line alignment, eBPF tracing, and eliminating tail-latency jitter across distributed nodes.", "Building predictable distributed storage engines while tracking Linux kernel networking evolutions."},
		accents:  []colorPair{{"#38bdf8", "#0284c7", "rgba(56,189,248,0.14)"}, {"#60a5fa", "#2563eb", "rgba(96,165,250,0.14)"}, {"#34d399", "#059669", "rgba(52,211,153,0.14)"}},
		openers:  []string{"Modern multi-hundred-gigabit workloads expose subtle bottlenecks in %s.", "Production telemetry across large fleets consistently reveals hidden contention inside %s."},
		bridges:  []string{"By combining %s with careful instrumentation, we isolate per-core overhead without stalling concurrent paths.", "Profiling traces demonstrate that %s removes redundant kernel-to-userspace transitions under burst load."},
		closings: []string{"In sustained benchmarks, this architecture preserves %s even during severe traffic spikes.", "The resulting pipeline delivers %s across multi-region deployments."},
		topics: []topicSpec{
			{"ebpf-packet-filtering", "Dissecting eBPF Packet Filtering at 100GbE Line Rate", "Networking", "ingress frame allocation", "XDP zero-copy ringbuffers", "sub-microsecond filtering latency", []string{"eBPF", "XDP", "Linux", "Performance"}},
			{"eventual-consistency-consensus", "Leader Leases in Multi-Region Consensus", "Architecture", "cross-region quorum state", "bounded monotonic clock leases", "linearizable local reads", []string{"Raft", "Distributed Systems", "Consensus"}},
			{"linux-memory-compaction", "Memory Compaction and HugePages in High-Throughput Daemons", "Internals", "page block defragmentation", "explicit madvise 2MB reservations", "predictable p99 tail latency", []string{"Linux", "Memory", "HugePages", "Kernel"}},
			{"zero-copy-serialization", "Zero-Copy Serialization in Low-Latency IPC Hot Paths", "Protocols", "heap object churn", "vtable-offset wire layouts", "98% fewer heap allocations", []string{"FlatBuffers", "IPC", "Memory", "Systems"}},
		},
	},
	{
		category: "Minimalist Design & Typography",
		titles:   []string{"Nordic Grid", "Quiet Artifacts", "Negative Space", "The Design Lens", "Form & Radius", "Typographic Cadence"},
		taglines: []string{"Essays on Swiss grids, optical sizing, tactile interfaces, and calm software design.", "Investigating variable typography, dark-mode contrast curves, and modular interface geometry."},
		roles:    []string{"Staff Product Designer", "Design Systems Architect", "Principal Interaction Designer", "Typography & Interface Researcher"},
		bios:     []string{"Exploring the boundary between classical editorial typesetting and responsive digital craft.", "Designing low-friction tools with deliberate whitespace, high contrast legibility, and subtle motion."},
		accents:  []colorPair{{"#a78bfa", "#7c3aed", "rgba(167,139,250,0.14)"}, {"#f472b6", "#db2777", "rgba(244,114,182,0.14)"}, {"#fbbf24", "#d97706", "rgba(251,191,36,0.14)"}},
		openers:  []string{"Interface clarity begins long before color palettes, anchored in %s.", "Readers perceive visual hierarchy within milliseconds through %s."},
		bridges:  []string{"Pairing %s with disciplined typographic rhythm eliminates cognitive clutter across dense layouts.", "Systematic calibration of %s ensures effortless scannability on both OLED panels and high-DPI displays."},
		closings: []string{"Ultimately, restraint yields %s that ages gracefully across product iterations.", "These constraints produce %s without sacrificing expressive character."},
		topics: []topicSpec{
			{"swiss-grid-digital-density", "Rethinking the Swiss Grid for Modern Screen Density", "Layout", "proportional spatial rhythm", "fluid 8pt baseline snapping", "balanced cross-viewport proportions", []string{"Typography", "Grid", "UI", "Craft"}},
			{"optical-sizing-dark-mode", "Optical Sizing and Halation Mitigation in Dark Mode", "Typography", "high-contrast text halation", "subtle glyph weight compensation", "fatigue-free long-form reading", []string{"Dark Mode", "Fonts", "Accessibility"}},
			{"calm-software-motion", "Physics-Based Micro-Interactions Without Visual Noise", "Interaction", "abrupt state transitions", "critically damped spring curves", "tactile responsiveness at 120Hz", []string{"Motion", "Design Systems", "UX"}},
			{"editorial-color-tokens", "Semantic Color Tokens Beyond Primary and Secondary", "Color", "brittle theme overrides", "perceptual OKLCH luminance ramps", "consistent contrast across themes", []string{"Color", "OKLCH", "Tokens"}},
		},
	},
	{
		category: "Field Notes & Analog Crafts",
		titles:   []string{"Aperture & Grain", "Chronicle of Things", "Studio Meridian", "Silver Halide Notes", "The Tactile Archive", "Wayfarer Journal"},
		taglines: []string{"Field notes on medium-format optics, mechanical horology, and deliberate craftsmanship.", "Dispatches on analog photography, acoustic instrumentation, and enduring industrial tools."},
		roles:    []string{"Documentary Photographer & Writer", "Industrial Craft Essayist", "Mechanical Restoration Specialist", "Studio Archivist"},
		bios:     []string{"Documenting quiet alpine workshops, silver-gelatin darkrooms, and century-old mechanical instruments.", "Writing about slow workflows, optical glass rendering, and objects built for multi-generational repair."},
		accents:  []colorPair{{"#fb923c", "#ea580c", "rgba(251,146,60,0.14)"}, {"#2dd4bf", "#0d9488", "rgba(45,212,191,0.14)"}, {"#e879f9", "#c026d3", "rgba(232,121,249,0.14)"}},
		openers:  []string{"Working with physical materials teaches patience around %s.", "Every enduring workshop practice revolves around mastering %s."},
		bridges:  []string{"By refining %s through repeated empirical calibration, subtle tonal nuances emerge naturally.", "Careful attention to %s preserves mechanical precision across decades of field use."},
		closings: []string{"The reward for unhurried craft is %s that digital shortcuts rarely replicate.", "Each finished artifact carries %s shaped by its environment."},
		topics: []topicSpec{
			{"medium-format-optics", "Micro-Contrast and Render Character in Vintage Medium Format", "Photography", "aberration and tonal roll-off", "single-coated doublet elements", "three-dimensional highlight transitions", []string{"Optics", "Film", "Medium Format"}},
			{"mechanical-escapements", "Service Intervals and Lubrication in Mechanical Escapements", "Horology", "pallet-fork friction drift", "synthetic epilame surface treatments", "chronometer-grade rate stability", []string{"Watches", "Mechanics", "Precision"}},
			{"baryta-darkroom-printing", "Split-Grade Printing on Fiber-Based Baryta Paper", "Darkroom", "deep shadow separation", "dual-filter exposure sequencing", "archival silver-rich print depth", []string{"Darkroom", "Silver Gelatin", "Print"}},
			{"field-audio-recording", "Capturing Room Acoustics with Matched Ribbon Microphones", "Audio", "natural room reflections", "figure-eight Blumlein placement", "organic spatial stereo imaging", []string{"Acoustics", "Microphones", "Field Recording"}},
		},
	},
}

func secureRandInt(max int) int {
	if max <= 0 {
		return 0
	}
	if nBig, err := rand.Int(rand.Reader, big.NewInt(int64(max))); err == nil {
		return int(nBig.Int64())
	}
	return int(time.Now().UnixNano() % int64(max))
}

func pick[T any](items []T) T { return items[secureRandInt(len(items))] }

func buildArticles(t themeSpec) []Article {
	pool := append([]topicSpec(nil), t.topics...)
	for i := len(pool) - 1; i > 0; i-- {
		j := secureRandInt(i + 1)
		pool[i], pool[j] = pool[j], pool[i]
	}
	count := 3 + secureRandInt(min(2, max(1, len(pool)-2)))
	out := make([]Article, 0, count)
	for i := range count {
		tp := pool[i]
		p1, p2, p3 := fmt.Sprintf(t.openers[i%len(t.openers)], tp.focus), fmt.Sprintf(t.bridges[i%len(t.bridges)], tp.mechanism), fmt.Sprintf(t.closings[i%len(t.closings)], tp.outcome)
		out = append(out, Article{
			ID: tp.slug, Title: tp.title, Date: pubDates[(i+secureRandInt(len(pubDates)))%len(pubDates)],
			ReadTime: fmt.Sprintf("%d min read", 5+secureRandInt(5)), Category: tp.subcat, Tags: tp.tags,
			Excerpt: p1 + " " + p2, BodyParagraphs: []string{p1, p2, p3},
			KeyTakeaway: fmt.Sprintf("Applying %s resolves %s and yields %s.", tp.mechanism, tp.focus, tp.outcome),
		})
	}
	return out
}

// GenerateSite creates a randomized, unique, high-entropy mask blog HTML and metadata.
func GenerateSite() (string, *SiteMeta, error) {
	theme := pick(themeCatalog)
	accent := pick(theme.accents)
	articles := buildArticles(theme)
	meta := &SiteMeta{
		BlogTitle: pick(theme.titles), Tagline: pick(theme.taglines),
		AuthorName: pick(firstNames) + " " + pick(lastNames), AuthorRole: pick(theme.roles),
		AuthorLocation: pick(locations), AuthorBio: pick(theme.bios), Category: theme.category,
		AccentColor: accent.Accent, SecondaryColor: accent.Secondary, AccentGlow: accent.Glow,
		BgColor: pick(bgColors), SurfaceColor: pick(surfColors), SurfaceHover: "#1e293b",
		BorderColor: "rgba(255,255,255,0.08)", TextMain: "#f8fafc", TextMuted: "#94a3b8",
		ArticleCount: len(articles), Articles: articles, GeneratedAt: time.Now().UTC().Format(time.RFC3339),
	}
	return renderHTML(meta), meta, nil
}

// GenerateAndWrite generates the random blog and writes it to targetDir/index.html.
func GenerateAndWrite(targetDir string) (*SiteMeta, error) {
	if err := os.MkdirAll(targetDir, 0755); err != nil {
		return nil, fmt.Errorf("failed to create directory %s: %w", targetDir, err)
	}
	htmlDoc, meta, err := GenerateSite()
	if err != nil {
		return nil, err
	}
	dest := filepath.Join(targetDir, "index.html")
	if err := os.WriteFile(dest, []byte(htmlDoc), 0644); err != nil {
		return nil, fmt.Errorf("failed to write %s: %w", dest, err)
	}
	metaBytes, _ := json.Marshal(struct {
		BlogTitle   string `json:"blogTitle"`
		Author      string `json:"author"`
		Category    string `json:"category"`
		GeneratedAt string `json:"generatedAt"`
	}{meta.BlogTitle, meta.AuthorName, meta.Category, meta.GeneratedAt})
	_ = os.WriteFile(filepath.Join(targetDir, "mask_meta.json"), metaBytes, 0644)
	return meta, nil
}

// ReadExistingMeta returns the meta description if mask_meta.json exists in targetDir.
func ReadExistingMeta(targetDir string) string {
	data, err := os.ReadFile(filepath.Join(targetDir, "mask_meta.json"))
	if err != nil {
		return ""
	}
	return string(data)
}

func renderHTML(m *SiteMeta) string {
	type jsArticle struct {
		ID          string   `json:"id"`
		Title       string   `json:"title"`
		Date        string   `json:"date"`
		ReadTime    string   `json:"readTime"`
		Category    string   `json:"category"`
		Tags        []string `json:"tags"`
		Excerpt     string   `json:"excerpt"`
		Paragraphs  []string `json:"paragraphs"`
		KeyTakeaway string   `json:"keyTakeaway"`
	}
	items := make([]jsArticle, 0, len(m.Articles))
	for _, a := range m.Articles {
		items = append(items, jsArticle{a.ID, a.Title, a.Date, a.ReadTime, a.Category, a.Tags, a.Excerpt, a.BodyParagraphs, a.KeyTakeaway})
	}
	articlesJSON, _ := json.Marshal(items)

	var initials strings.Builder
	for p := range strings.FieldsSeq(m.AuthorName) {
		if initials.Len() < 2 {
			initials.WriteByte(p[0])
		}
	}
	esc := html.EscapeString
	return fmt.Sprintf(htmlTemplate,
		esc(m.BlogTitle), esc(m.Tagline), esc(m.Tagline), esc(m.AuthorName), esc(m.BlogTitle), esc(m.Tagline),
		m.BgColor, m.SurfaceColor, m.SurfaceHover, m.BorderColor, m.TextMain, m.TextMuted,
		m.AccentColor, m.SecondaryColor, m.AccentGlow, m.SecondaryColor,
		esc(initials.String()), esc(m.BlogTitle), esc(m.Category), esc(m.BlogTitle), esc(m.Tagline),
		esc(initials.String()), esc(m.AuthorName), esc(m.AuthorRole), esc(m.AuthorBio), esc(m.AuthorLocation),
		time.Now().Year(), esc(m.BlogTitle), esc(m.Category), string(articlesJSON),
	)
}

const htmlTemplate = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1.0">
<title>%s | %s</title>
<meta name="description" content="%s"><meta name="author" content="%s">
<meta property="og:title" content="%s"><meta property="og:description" content="%s"><meta property="og:type" content="website">
<style>
:root{--bg:%s;--sf:%s;--sh:%s;--bd:%s;--tx:%s;--mt:%s;--dm:#64748b;--ac:%s;--as:%s;--ag:%s}
[data-theme="light"]{--bg:#f8fafc;--sf:#fff;--sh:#f1f5f9;--bd:rgba(0,0,0,.08);--tx:#0f172a;--mt:#475569;--dm:#94a3b8;--ac:%s;--ag:rgba(0,0,0,.05)}
*{box-sizing:border-box;margin:0;padding:0}
body{font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Arial,sans-serif;background:var(--bg);color:var(--tx);line-height:1.65;min-height:100vh;display:flex;flex-direction:column;transition:background .25s,color .25s}
a{color:inherit;text-decoration:none}
.c{max-width:900px;margin:0 auto;padding:0 24px;width:100%%}
header{padding:20px 0;border-bottom:1px solid var(--bd);backdrop-filter:blur(14px);position:sticky;top:0;background:rgba(11,15,23,.85);z-index:100}
[data-theme="light"] header{background:rgba(248,250,252,.88)}
.nw{display:flex;justify-content:space-between;align-items:center}
.br,.nl{display:flex;align-items:center;gap:16px}
.br{font-weight:700;font-size:1.15rem}.nl{font-size:.9rem;color:var(--mt)}.nl a:hover,.rb,.cb{color:var(--ac)}
.av{width:36px;height:36px;border-radius:10px;background:linear-gradient(135deg,var(--ac),var(--as));color:#fff;display:flex;align-items:center;justify-content:center;font-weight:800;font-size:.85rem}
.tb{background:none;border:1px solid var(--bd);color:var(--mt);width:34px;height:34px;border-radius:8px;cursor:pointer}
.hero{padding:52px 0 32px}.cb{display:inline-block;padding:4px 12px;border-radius:20px;background:var(--ag);font-size:.76rem;font-weight:600;text-transform:uppercase;letter-spacing:.04em;margin-bottom:14px}
.hero h1{font-size:2.2rem;font-weight:800;line-height:1.25;margin-bottom:12px}.hero>p{font-size:1.02rem;color:var(--mt);max-width:680px;margin-bottom:24px}
.ac{display:flex;align-items:center;gap:16px;padding:16px 20px;background:var(--sf);border:1px solid var(--bd);border-radius:16px;margin-bottom:36px}
.ac h3{font-size:.95rem}.ac p{font-size:.82rem;color:var(--mt);margin-top:2px}.loc{font-size:.76rem;color:var(--dm);margin-top:4px}
.sb{width:100%%;padding:10px 14px;background:var(--sf);border:1px solid var(--bd);border-radius:10px;color:var(--tx);font-size:.9rem;margin-bottom:24px;outline:none}.sb:focus{border-color:var(--ac)}
.al{display:flex;flex-direction:column;gap:18px;margin-bottom:56px}
.card{background:var(--sf);border:1px solid var(--bd);border-radius:16px;padding:24px;cursor:pointer;transition:.2s}.card:hover{border-color:var(--ac);transform:translateY(-2px)}
.ah{display:flex;align-items:center;gap:10px;font-size:.8rem;color:var(--dm);margin-bottom:8px}
.at{font-size:1.24rem;font-weight:700;margin-bottom:8px}.ae{font-size:.92rem;color:var(--mt);margin-bottom:14px}
.af{display:flex;justify-content:space-between;align-items:center;border-top:1px solid var(--bd);padding-top:12px;font-size:.82rem}
.tags{display:flex;gap:6px;flex-wrap:wrap}.tag{font-size:.74rem;color:var(--dm);background:rgba(255,255,255,.04);padding:2px 8px;border-radius:4px}
.modal-overlay{position:fixed;inset:0;background:rgba(0,0,0,.75);backdrop-filter:blur(8px);display:none;align-items:center;justify-content:center;z-index:1000;padding:20px}.modal-overlay.active{display:flex}
.mc{background:var(--sf);border:1px solid var(--bd);border-radius:16px;max-width:720px;width:100%%;max-height:90vh;overflow-y:auto;padding:32px;position:relative}
.mx{position:absolute;top:16px;right:16px;background:none;border:1px solid var(--bd);color:var(--mt);width:32px;height:32px;border-radius:8px;cursor:pointer;font-size:1.1rem}
.mb{margin-top:18px;font-size:.98rem;line-height:1.8}.mb p{margin-bottom:16px}
.mtk{background:var(--ag);border-left:3px solid var(--ac);padding:12px 16px;border-radius:0 8px 8px 0;margin-top:20px;font-size:.9rem;font-style:italic}
footer{margin-top:auto;border-top:1px solid var(--bd);padding:28px 0;font-size:.82rem;color:var(--dm)}.fc{display:flex;justify-content:space-between;flex-wrap:wrap;gap:12px}
@media(max-width:640px){.hero h1{font-size:1.75rem}.ac{flex-direction:column;align-items:flex-start}}
</style></head>
<body>
<header><div class="c nw"><div class="br"><div class="av">%s</div><span>%s</span></div>
<div class="nl"><a href="#articles">Articles</a><a href="#about">About</a><button class="tb" id="themeToggle" aria-label="Toggle Theme">&#9680;</button></div></div></header>
<main class="c">
<section class="hero"><div class="cb">%s</div><h1>%s</h1><p>%s</p>
<div class="ac" id="about"><div class="av" style="width:48px;height:48px;font-size:1.05rem">%s</div>
<div><h3>%s</h3><p>%s</p><p>%s</p><div class="loc">%s</div></div></div></section>
<section id="articles"><input class="sb" id="searchInput" type="text" placeholder="Filter articles by keyword or tag...">
<div class="al" id="articlesList"></div></section>
</main>
<div class="modal-overlay" id="articleModal"><div class="mc">
<button class="mx" id="modalClose">&times;</button><div class="ah" id="modalMeta"></div>
<h2 class="at" id="modalTitle" style="font-size:1.55rem;margin:10px 0"></h2>
<div class="mb" id="modalBody"></div><div class="mtk" id="modalTakeaway"></div></div></div>
<footer><div class="c fc"><div>&copy; %d %s. Independent publishing.</div><div>Dispatches &middot; %s</div></div></footer>
<script>
const articles=%s,list=document.getElementById('articlesList'),qIn=document.getElementById('searchInput'),modal=document.getElementById('articleModal');
function esc(s){return String(s).replace(/[&<>"']/g,m=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[m]))}
function render(q=''){
  const k=q.trim().toLowerCase(),m=articles.filter(a=>!k||a.title.toLowerCase().includes(k)||a.excerpt.toLowerCase().includes(k)||a.category.toLowerCase().includes(k)||a.tags.some(t=>t.toLowerCase().includes(k)));
  list.innerHTML=m.length?'':'<div style="padding:32px;text-align:center;color:var(--dm)">No dispatches found.</div>';
  m.forEach(a=>{
    const el=document.createElement('article');el.className='card';el.onclick=()=>openArt(a.id);
    el.innerHTML='<div class="ah"><span class="cb" style="margin:0">'+esc(a.category)+'</span><span>&bull;</span><span>'+esc(a.date)+'</span><span>&bull;</span><span>'+esc(a.readTime)+'</span></div><h2 class="at">'+esc(a.title)+'</h2><p class="ae">'+esc(a.excerpt)+'</p><div class="af"><div class="tags">'+a.tags.map(t=>'<span class="tag">'+esc(t)+'</span>').join('')+'</div><span class="rb">Read full story &rarr;</span></div>';
    list.appendChild(el);
  });
}
function openArt(id){
  const a=articles.find(x=>x.id===id);if(!a)return;
  document.getElementById('modalMeta').innerHTML='<span class="cb" style="margin:0">'+esc(a.category)+'</span><span>&bull;</span><span>'+esc(a.date)+'</span><span>&bull;</span><span>'+esc(a.readTime)+'</span>';
  document.getElementById('modalTitle').textContent=a.title;
  document.getElementById('modalBody').innerHTML=a.paragraphs.map(p=>'<p>'+esc(p)+'</p>').join('');
  document.getElementById('modalTakeaway').textContent='Key Takeaway: '+a.keyTakeaway;
  modal.classList.add('active');document.body.style.overflow='hidden';
}
function closeModal(){modal.classList.remove('active');document.body.style.overflow=''}
document.getElementById('modalClose').onclick=closeModal;
modal.onclick=e=>{if(e.target===modal)closeModal()};
document.addEventListener('keydown',e=>{if(e.key==='Escape')closeModal()});
qIn.addEventListener('input',e=>render(e.target.value));
let light=false;document.getElementById('themeToggle').onclick=()=>{light=!light;light?document.documentElement.setAttribute('data-theme','light'):document.documentElement.removeAttribute('data-theme')};
render();
</script></body></html>`
