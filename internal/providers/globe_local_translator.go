package providers

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/townsendmerino/goinfer/decoder"
	"github.com/townsendmerino/goinfer/tokenizer"
)

const (
	globeModelName = "qwen2.5-1.5b-instruct-q4_k_m.gguf"
	globeModelURL  = "https://huggingface.co/Qwen/Qwen2.5-1.5B-Instruct-GGUF/resolve/main/" + globeModelName
	globeModelHash = "6a1a2eb6d15622bf3c96857206351ba97e1af16c30d7a74ee38970e434e9407e"
)

var globeModelPath = filepath.Join("data", "news-translator", globeModelName)

type globeLocalTranslator struct {
	ctx   context.Context
	mu    sync.Mutex
	once  sync.Once
	model *decoder.Model
	tok   *tokenizer.Tokenizer
	err   error
}

func newGlobeLocalTranslator(ctx context.Context) *globeLocalTranslator {
	t := &globeLocalTranslator{ctx: ctx}
	go func() {
		<-ctx.Done()
		t.mu.Lock()
		defer t.mu.Unlock()
		if t.model != nil {
			_ = t.model.Close()
		}
	}()
	return t
}

func (t *globeLocalTranslator) translate(ctx context.Context, title string) (string, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if err := t.ctx.Err(); err != nil {
		return "", err
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	t.once.Do(func() {
		t.err = t.load()
	})
	if t.err != nil {
		return "", t.err
	}
	// JSON quoting escapes angle brackets in untrusted headlines so they cannot
	// produce the model's ChatML delimiters.
	quoted, err := json.Marshal(title)
	if err != nil {
		return "", err
	}
	prompt := "<|im_start|>system\nTranslate news headlines to English. Preserve facts, quantities, units and names. In Hindi, अरब means billion and निजी दस्तावेज means private documents. Return only the translated headline. If already English, return it unchanged.\n<|im_end|>\n" +
		"<|im_start|>user\nTranslate the following quoted headline into English: " + string(quoted) +
		"\n<|im_end|>\n<|im_start|>assistant\n"
	tokens, err := t.tok.Encode(prompt, false)
	if err != nil {
		return "", err
	}
	output, generation := t.model.Generate(ctx, tokens, 96, decoder.SamplingParams{})
	ids := make([]int, 0, 96)
	for id := range output {
		ids = append(ids, id)
	}
	if err := generation.Err(); err != nil {
		return "", err
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if len(ids) == cap(ids) {
		return "", fmt.Errorf("translation exceeded the token limit")
	}
	result, err := t.tok.Decode(ids)
	if err != nil {
		return "", err
	}
	result = globeNewsTitle(redactTextRC2(redactKnown(strings.Trim(strings.TrimSpace(result), "\""))))
	if result == "" {
		return "", fmt.Errorf("local model returned no translation")
	}
	return result, nil
}

func (t *globeLocalTranslator) load() error {
	path := globeModelPath
	if err := t.ctx.Err(); err != nil {
		return err
	}
	tok, err := tokenizer.LoadGGUF(path)
	if err != nil {
		return err
	}
	model, err := decoder.Load(path, decoder.Options{Backend: "cpu", Quant: "int4", DirectLoad: true})
	if err != nil {
		return err
	}
	t.tok, t.model = tok, model
	return nil
}

func downloadGlobeModel(ctx context.Context, path string, progress func(string)) error {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".model-*.part")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, globeModelURL, nil)
	if err != nil {
		return err
	}
	client := &http.Client{Timeout: 30 * time.Minute}
	res, err := client.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("model download returned HTTP %d", res.StatusCode)
	}
	hash := sha256.New()
	reader := &globeModelProgress{Reader: res.Body, total: res.ContentLength, started: time.Now(), report: progress}
	if _, err := io.Copy(io.MultiWriter(f, hash), io.LimitReader(reader, 1200*1024*1024)); err != nil {
		return err
	}
	progress("Checking model integrity...")
	if hex.EncodeToString(hash.Sum(nil)) != globeModelHash {
		return fmt.Errorf("downloaded translation model failed SHA-256 verification")
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

type globeModelProgress struct {
	io.Reader
	total, received int64
	started, last   time.Time
	report          func(string)
}

func (p *globeModelProgress) Read(buf []byte) (int, error) {
	n, err := p.Reader.Read(buf)
	p.received += int64(n)
	now := time.Now()
	if n > 0 && now.Sub(p.last) >= time.Second {
		p.last = now
		if p.total > 0 {
			fraction := min(1, float64(p.received)/float64(p.total))
			estimatedSeconds := now.Sub(p.started).Seconds() * (1 - fraction) / fraction
			remaining := time.Duration(min(estimatedSeconds, (30*time.Minute).Seconds())+.5) * time.Second
			p.report(fmt.Sprintf("Download %d%% | ETA %s", int(100*fraction), remaining))
		} else {
			p.report(fmt.Sprintf("Downloaded %.0f MB", float64(p.received)/1e6))
		}
	}
	return n, err
}
