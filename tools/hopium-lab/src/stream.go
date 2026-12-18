// Application-level sender and receiver for the private two-node fixture.
// No external module dependencies. Rebuild with GOAMD64=v1 CGO_ENABLED=0.
package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

type Plan struct {
	ID, Path, Dir, Mode, Listen, Dest, Source string
	N, Warm, Seconds, Probes, Port            int
	TailS                                     int `json:"tail_s"`
	Start                                     int64
	Mbps                                      float64
	Fast, Rotate, Local                       bool
}

var p Plan
var mu sync.Mutex
var enc = json.NewEncoder(os.Stdout)

func emit(v any) {
	mu.Lock()
	defer mu.Unlock()
	if err := enc.Encode(v); err != nil {
		os.Exit(3)
	}
}
func now() int64 { return time.Now().UnixNano() }

const second = int64(time.Second)

func wait(t int64) {
	if d := t - now(); d > 0 {
		time.Sleep(time.Duration(d))
	}
}
func dest(i int) string {
	if p.Dest != "" {
		return p.Dest
	}
	i %= 1000
	return fmt.Sprintf("198.18.%d.%d", i/125+1, i%125+1)
}
func sum(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }
func fresh() []byte {
	b := make([]byte, 65536)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return b
}
func rate(i int) float64 {
	if p.Fast && i != 0 {
		return 0
	}
	return p.Mbps * 125000
}
func windowStart() int64 { return p.Start + int64(p.Warm)*second }
func windowEnd() int64   { return windowStart() + int64(p.Seconds)*second }
func transferEnd() int64 {
	if p.Mode == "speed" {
		return windowEnd() + int64(p.TailS)*second
	}
	return windowEnd()
}
func speedDeadline() int64 {
	// Leave room for the last probe and for draining both directions.
	if p.Local {
		return transferEnd() + 2*second
	}
	return transferEnd() + 6*second
}

type Event struct {
	Kind     string  `json:"kind"`
	Marker   string  `json:"marker"`
	Id       int     `json:"id"`
	Dir      string  `json:"dir"`
	Op       string  `json:"op"`
	Role     string  `json:"role"`
	Sequence int     `json:"seq"`
	First    int64   `json:"first"`
	Begin    int64   `json:"begin"`
	Done     int64   `json:"done"`
	Bytes    int64   `json:"bytes"`
	Bins     []int64 `json:"bins,omitempty"`
	Warm     int64   `json:"warm"`
	Tail     int64   `json:"tail"`
	Hash     string  `json:"hash,omitempty"`
	TLS      uint16  `json:"tls"`
	Error    string  `json:"error,omitempty"`
	Peer     string  `json:"peer,omitempty"`
	Expected int64   `json:"scheduled,omitempty"`
}

func event(i int, dir, op string, seq int, client bool) *Event {
	role := "recv"
	if (dir == "up") == client {
		role = "send"
	}
	kind := "flow"
	if op == "probe" || op == "negative" || op == "hold" {
		kind = op
		if !client {
			kind = "target-" + op
		}
	}
	e := &Event{Kind: kind, Marker: p.ID, Id: i, Dir: dir, Role: role, Op: op, Sequence: seq, Begin: now()}
	if op == "speed" {
		e.Bins = make([]int64, p.Seconds)
	}
	return e
}
func (e *Event) add(n int) { e.addAt(n, now()) }
func (e *Event) addAt(n int, at int64) {
	b := int64(n)
	if n > 0 && e.First == 0 {
		e.First = at
	}
	e.Bytes += b
	if len(e.Bins) == 0 {
		return
	}
	dt := at - windowStart()
	if dt < 0 {
		e.Warm += b
	} else if dt >= int64(p.Seconds)*second {
		e.Tail += b
	} else {
		e.Bins[dt/second] += b
	}
}
func (e *Event) finish(err error) {
	e.Done = now()
	if err != nil {
		e.Error = "io"
		var ne net.Error
		if errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &ne) && ne.Timeout()) {
			e.Error = "timeout"
		}
		if errors.Is(err, errHash) {
			e.Error = "hash"
		}
		var ce *tls.CertificateVerificationError
		if errors.As(err, &ce) {
			e.Error = "tls"
		}
		if errors.Is(err, errStatus) {
			e.Error = "status"
		}
		if errors.Is(err, errProxy) {
			e.Error = "socks"
		}
	}
	emit(e)
}

var errHash = errors.New("hash")
var errStatus = errors.New("status")
var errProxy = errors.New("socks")

type Source struct {
	e      *Event
	ctx    context.Context
	start  int64
	sample []byte
}

func (s *Source) Read(b []byte) (int, error) {
	if s.start == 0 {
		s.start = now()
		if s.start < p.Start {
			s.start = p.Start
		}
	}
	r := rate(s.e.Id)
	t := s.start
	if r > 0 {
		t += int64(float64(s.e.Bytes) * 1e9 / r)
		// Limit initial burst to ~10 ms for paced profiles.
		k := int(r * .01)
		if k < 1024 {
			k = 1024
		}
		if len(b) > k {
			b = b[:k]
		}
	}
	stop := transferEnd()
	if t > stop {
		t = stop
	}
	wait(t)
	if now() >= stop {
		return 0, io.EOF
	}
	if err := s.ctx.Err(); err != nil {
		return 0, err
	}
	n := copy(b, s.sample)
	s.e.add(n)
	return n, nil
}

type Receiver struct{ e *Event }

func (r Receiver) Write(b []byte) (int, error) { r.e.add(len(b)); return len(b), nil }
func stream(ctx context.Context, e *Event) *Source {
	b := make([]byte, 32768)
	_, _ = rand.Read(b)
	return &Source{e: e, ctx: ctx, sample: b}
}
func holdEnd(seq int) int64 {
	if p.Fast {
		return transferEnd() + second
	}
	off := []int64{14, 12, 21}
	if p.Local {
		off = []int64{1, 1, 1}
	}
	return p.Start + off[seq]*second
}
func serve(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/data" || r.Header.Get("X-Lab") != p.ID || r.TLS == nil {
		http.NotFound(w, r)
		return
	}
	i, ie := strconv.Atoi(r.Header.Get("X-Profile"))
	seq, se := strconv.Atoi(r.Header.Get("X-Seq"))
	op := r.Header.Get("X-Operation")
	local := r.Context().Value(http.LocalAddrContextKey).(net.Addr).(*net.TCPAddr).IP.String()
	if ie != nil || se != nil || i < 0 || i >= p.N || dest(i) != local || (op == "hold" && (seq < 0 || seq > 2)) {
		http.Error(w, "invalid", 400)
		return
	}
	dir := "down"
	if r.Method == "PUT" {
		dir = "up"
	} else if r.Method != "GET" {
		http.Error(w, "method", 405)
		return
	}
	e := event(i, dir, op, seq, false)
	e.Peer, _, _ = net.SplitHostPort(r.RemoteAddr)
	e.TLS = r.TLS.Version
	var err error
	defer func() { e.finish(err) }()
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Lab", p.ID)
	w.Header().Set("X-Profile", strconv.Itoa(i))
	switch op {
	case "hold":
		w.WriteHeader(200)
		w.(http.Flusher).Flush()
		wait(holdEnd(seq))
		_, err = w.Write([]byte("held"))
	case "probe", "negative":
		_, err = w.Write([]byte(p.ID))
	case "integrity":
		if dir == "down" {
			b := fresh()
			e.Hash = sum(b)
			w.Header().Set("X-Digest", e.Hash)
			var n int
			n, err = w.Write(b)
			e.add(n)
		} else {
			var b []byte
			b, err = io.ReadAll(io.LimitReader(r.Body, 65537))
			e.add(len(b))
			e.Hash = sum(b)
			if len(b) != 65536 || r.Header.Get("X-Digest") != e.Hash || err != nil {
				err = errHash
				http.Error(w, "hash", 400)
				return
			}
			w.Header().Set("X-Digest", e.Hash)
			w.WriteHeader(200)
		}
	case "speed":
		// The target may be ahead of the client. Allow for the clock bound
		// before timing out an upload or the corresponding response.
		rc := http.NewResponseController(w)
		until := time.Unix(0, speedDeadline()+second)
		if err = rc.SetReadDeadline(until); err == nil {
			err = rc.SetWriteDeadline(until)
		}
		if err != nil {
			http.Error(w, "deadline", 500)
			return
		}
		if dir == "down" {
			w.WriteHeader(200)
			w.(http.Flusher).Flush()
			_, err = io.CopyBuffer(w, stream(r.Context(), e), make([]byte, 32768))
		} else {
			_, err = io.CopyBuffer(Receiver{e}, r.Body, make([]byte, 32768))
			if err != nil {
				http.Error(w, "body", 400)
				return
			}
			w.WriteHeader(200)
		}
	default:
		err = errStatus
		http.Error(w, "invalid", 400)
	}
}

// Perform the SOCKS5 handshake without local DNS or HTTP proxy fallback.
func dial(ctx context.Context, i, seq int) (net.Conn, error) {
	host := dest(i)
	address := net.JoinHostPort(host, strconv.Itoa(p.Port))
	d := net.Dialer{Timeout: 6 * time.Second}
	if p.Path == "direct" || p.Path == "origin" {
		d.LocalAddr = &net.TCPAddr{IP: net.ParseIP(p.Source)}
	}
	if p.Path != "socks" {
		return d.DialContext(ctx, "tcp4", address)
	}
	port := 35000 + i
	if seq == 1 && p.Rotate {
		port = 36000 + i
	}
	if seq == 2 && p.Rotate {
		port = 36100 + i
	}
	c, err := d.DialContext(ctx, "tcp4", "127.0.0.1:"+strconv.Itoa(port))
	if err != nil {
		return nil, err
	}
	ok := false
	defer func() {
		if !ok {
			c.Close()
		}
	}()
	if x, yes := ctx.Deadline(); yes {
		c.SetDeadline(x)
	}
	if _, err = c.Write([]byte{5, 1, 0}); err != nil {
		return nil, err
	}
	b := make([]byte, 260)
	if _, err = io.ReadFull(c, b[:2]); err != nil || b[0] != 5 || b[1] != 0 {
		return nil, errProxy
	}
	req := append([]byte{5, 1, 0, 1}, net.ParseIP(host).To4()...)
	if _, err = c.Write(append(req, byte(p.Port>>8), byte(p.Port))); err != nil {
		return nil, err
	}
	if _, err = io.ReadFull(c, b[:4]); err != nil || b[0] != 5 || b[1] != 0 {
		return nil, errProxy
	}
	n := 4
	switch b[3] {
	case 1:
	case 4:
		n = 16
	case 3:
		if _, err = io.ReadFull(c, b[:1]); err != nil {
			return nil, err
		}
		n = int(b[0])
	default:
		return nil, errProxy
	}
	if _, err = io.ReadFull(c, b[:n+2]); err != nil {
		return nil, err
	}
	c.SetDeadline(time.Time{})
	ok = true
	return c, nil
}

var roots *x509.CertPool

func request(i int, dir, op string, seq int, at int64) (err error) {
	wait(at)
	if op == "probe" && now()-at > 250000000 {
		emit(map[string]any{"kind": "skipped", "seq": seq, "id": i, "marker": p.ID})
		return errStatus
	}
	e := event(i, dir, op, seq, true)
	e.Expected = at
	defer func() { e.finish(err) }()
	deadline := speedDeadline()
	if op == "probe" || op == "negative" {
		deadline = at + int64(3*time.Second)
		if op == "negative" {
			deadline = at + int64(650*time.Millisecond)
		}
	}
	if op == "integrity" {
		deadline = at + int64(8*time.Second)
	}
	if op == "hold" {
		deadline = holdEnd(seq) + second
	}
	ctx, cancel := context.WithDeadline(context.Background(), time.Unix(0, deadline))
	defer cancel()
	tr := &http.Transport{DisableKeepAlives: true, DisableCompression: true, TLSHandshakeTimeout: 5 * time.Second,
		TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: "origin.test", MinVersion: tls.VersionTLS13, NextProtos: []string{"http/1.1"}},
		DialContext:     func(ctx1 context.Context, network, addr string) (net.Conn, error) { return dial(ctx, i, seq) }}
	defer tr.CloseIdleConnections()
	method := "GET"
	var body io.Reader
	if dir == "up" {
		method = "PUT"
		if op == "integrity" {
			b := fresh()
			e.Hash = sum(b)
			e.add(len(b))
			body = strings.NewReader(string(b))
		} else {
			body = stream(ctx, e)
		}
	}
	req, err := http.NewRequestWithContext(ctx, method, "https://origin.test/data", body)
	if err != nil {
		return err
	}
	req.Header.Set("X-Lab", p.ID)
	req.Header.Set("X-Seq", strconv.Itoa(seq))
	req.Header.Set("X-Profile", strconv.Itoa(i))
	req.Header.Set("X-Operation", op)
	if e.Hash != "" {
		req.Header.Set("X-Digest", e.Hash)
	}
	res, err := tr.RoundTrip(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.TLS == nil || res.StatusCode != 200 || res.Header.Get("X-Lab") != p.ID || res.Header.Get("X-Profile") != strconv.Itoa(i) {
		return errStatus
	}
	e.TLS = res.TLS.Version
	switch op {
	case "hold":
		emit(map[string]any{"kind": "accepted", "seq": seq, "id": i, "marker": p.ID, "time": now()})
		b, x := io.ReadAll(res.Body)
		if x != nil {
			return x
		}
		if string(b) != "held" {
			return errStatus
		}
	case "probe", "negative":
		b, x := io.ReadAll(res.Body)
		if x != nil {
			return x
		}
		if string(b) != p.ID {
			return errStatus
		}
	case "integrity":
		b, x := io.ReadAll(res.Body)
		if x != nil {
			return x
		}
		if dir == "down" {
			e.add(len(b))
			e.Hash = sum(b)
		}
		if e.Bytes != 65536 || e.Hash != res.Header.Get("X-Digest") {
			return errHash
		}
	case "speed":
		if dir == "down" {
			_, err = io.CopyBuffer(Receiver{e}, res.Body, make([]byte, 32768))
		} else {
			_, err = io.Copy(io.Discard, res.Body)
		}
		if err == nil && e.Bytes == 0 {
			err = errStatus
		}
	}
	return err
}
func client() {
	pem, err := os.ReadFile("ca.pem")
	if err != nil {
		panic(err)
	}
	roots = x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem) {
		panic("missing CA")
	}
	var wg sync.WaitGroup
	execute := func(i int, dir, op string, seq int, at int64) {
		wg.Add(1)
		go func() { defer wg.Done(); request(i, dir, op, seq, at) }()
	}
	if p.Mode == "negative" {
		if request(0, "down", "negative", 0, now()) == nil {
			os.Exit(1)
		}
		return
	}
	for i := 0; i < p.N; i++ {
		at := p.Start
		if !p.Local {
			at += int64(i%125)*8000000 + int64(i/125)*80000000
		}
		if p.Rotate {
			execute(i, "down", "hold", 0, at)
			if i < 100 {
				execute(i, "down", "hold", 1, p.Start+8*second)
				execute(i, "down", "hold", 2, p.Start+16*second)
			}
			continue
		}
		if p.Fast && i != 0 {
			execute(i, "down", "hold", 0, at)
			continue
		}
		for _, dir := range []string{"up", "down"} {
			if p.Dir == dir || p.Dir == "both" {
				execute(i, dir, p.Mode, 0, at)
			}
		}
	}
	if !p.Rotate {
		for k := 0; k < p.Probes; k++ {
			execute(k*17%p.N, "down", "probe", k, windowStart()+int64(k)*int64(p.Seconds)*second/int64(p.Probes))
		}
	}
	wg.Wait()
}
func main() {
	if len(os.Args) < 2 {
		os.Exit(2)
	}
	if os.Args[1] == "version" {
		fmt.Println("hbench 2")
		return
	}
	f, err := os.Open("point.json")
	if err != nil {
		panic(err)
	}
	if json.NewDecoder(f).Decode(&p) != nil {
		panic("invalid settings")
	}
	f.Close()
	if p.Mode == "speed" && p.TailS != 1 {
		panic("speed requires one second of post-window traffic")
	}
	if p.N < 1 || p.N > 1000 || p.ID == "" {
		panic("invalid layout")
	}
	switch os.Args[1] {
	case "target", "cover":
		addr := net.JoinHostPort(p.Listen, strconv.Itoa(p.Port))
		handler := http.HandlerFunc(serve)
		if os.Args[1] == "cover" {
			addr = "127.0.0.1:32472"
			handler = http.NotFound
		}
		h := &http.Server{Addr: addr, Handler: handler, ReadHeaderTimeout: 8 * time.Second, ReadTimeout: 50 * time.Second, WriteTimeout: 50 * time.Second, MaxHeaderBytes: 8192}
		if err := h.ListenAndServeTLS("server.pem", "server.key"); err != nil {
			fmt.Fprintln(os.Stderr, "HTTPS listener failed")
			os.Exit(1)
		}
	case "client":
		client()
	case "negative":
		p.Mode = "negative"
		client()
	default:
		os.Exit(2)
	}
}
