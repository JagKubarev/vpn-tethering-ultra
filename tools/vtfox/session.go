// vtfox — локальный SOCKS5 к Firefox VPN (Mozilla IP Protection) для VPN Tether. GPL-3.0.
// Порядок обмена с Mozilla взят из fxpool-proxy (MIT, см. LICENSE.fxpool-proxy), код свой.
//
// Входа по паролю здесь нет намеренно: пароль и капчу человек вводит только на странице Mozilla
// или в самом Firefox, сюда попадает готовая сессия. Представляется клиент своим именем.
package main

import (
	"bytes"
	"context"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	userAgent = "vtfox/1.0"
	clientID  = "5882386c6d801776" // Firefox VPN (Mozilla IP Protection)
	scopes    = "profile https://identity.mozilla.com/apps/vpn"
	fxaAuth   = "https://api.accounts.firefox.com/v1"
	fxaOAuth  = "https://oauth.accounts.firefox.com/v1"
	guardian  = "https://vpn.mozilla.org"
)

// пропуск живёт 10 мин; продлеваем заранее, чтобы пережить перебой сети (23.12 YOTA: Fastly молчал ~3 мин)
var refreshAhead = 5 * time.Minute

var errNoSession = errors.New("nosession")

// fatalError — повторять бесполезно, нужен человек. code идёт в журнал для демона
type fatalError struct{ code, text string }

func (e *fatalError) Error() string { return e.code + ": " + e.text }

type httpError struct {
	status int
	errno  int
	server int64 // время сервера, если дело в часах
	retry  time.Duration
	quota  quota
	where  string
}

func (e *httpError) Error() string {
	return strings.TrimSpace("HTTP " + strconv.Itoa(e.status) + " " + e.where)
}

type session struct {
	Schema int    `json:"schema"`
	UID    string `json:"uid"`
	Token  string `json:"session_token"`
}

func (s session) valid() bool {
	u, e1 := hex.DecodeString(s.UID)
	t, e2 := hex.DecodeString(s.Token)
	return e1 == nil && e2 == nil && len(u) == 16 && len(t) == 32
}

// parseSession понимает свой файл, выгрузку fxpool-proxy и signedInUser.json из профиля Firefox на ПК.
// Почта и ключи шифрования из них не сохраняются.
func parseSession(b []byte) (session, error) {
	var v struct {
		UID     string `json:"uid"`
		Token   string `json:"session_token"`
		Account struct {
			UID   string `json:"uid"`
			Token string `json:"sessionToken"`
		} `json:"accountData"`
	}
	b = bytes.TrimPrefix(bytes.TrimSpace(b), []byte("\xef\xbb\xbf"))
	if json.Unmarshal(b, &v) != nil {
		return session{}, errors.New("это не файл сессии (не JSON)")
	}
	s := session{UID: v.UID, Token: v.Token}
	if s.Token == "" {
		s.UID, s.Token = v.Account.UID, v.Account.Token
	}
	s.Schema, s.UID, s.Token = 1, strings.ToLower(s.UID), strings.ToLower(s.Token)
	if !s.valid() {
		return session{}, errors.New("в файле нет сессии Mozilla")
	}
	return s, nil
}

func writeFile(path string, b []byte) error {
	// имя временного — своё: папка общая у прокси и у «своего сервера через Firefox VPN», пропуск они продлевают разом
	tmp := fmt.Sprintf("%s.%d.tmp", path, os.Getpid())
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// tokens держит пропуск к серверам VPN (ProxyPass) и сам его продлевает
type tokens struct {
	root   string
	client *http.Client
	sess   session

	mu       sync.Mutex
	pass     string
	expires  time.Time
	gen      int
	refresh  sync.Mutex // одно продление за раз
	notUntil time.Time  // Retry-After сервера

	access    string
	accessEnd time.Time
	skew      time.Duration
}

func newTokens(root string, c *http.Client) (*tokens, error) {
	b, err := os.ReadFile(filepath.Join(root, "session.json"))
	if err != nil {
		return nil, errNoSession
	}
	s, err := parseSession(b)
	if err != nil {
		return nil, errNoSession
	}
	t := &tokens{root: root, client: c, sess: s}
	// прежний пропуск: перезапуск не должен лишний раз спрашивать Mozilla
	if b, err = os.ReadFile(t.passPath()); err == nil {
		if exp, err := passExpiry(string(b)); err == nil && time.Until(exp) > 2*time.Minute && time.Until(exp) < time.Hour {
			t.pass, t.expires = string(b), exp
		}
	}
	return t, nil
}

func (t *tokens) passPath() string { return filepath.Join(t.root, "pass.jwt") }

func passClaims(raw string) (exp, iat int64, err error) {
	p := strings.Split(raw, ".")
	if len(p) != 3 {
		return 0, 0, errors.New("пропуск не похож на JWT")
	}
	b, err := base64.RawURLEncoding.DecodeString(p[1])
	if err != nil {
		return 0, 0, err
	}
	var c struct {
		Exp float64 `json:"exp"`
		Iat float64 `json:"iat"`
	}
	if err = json.Unmarshal(b, &c); err != nil {
		return 0, 0, err
	}
	if c.Exp <= c.Iat || c.Iat <= 0 {
		return 0, 0, errors.New("в пропуске нет срока")
	}
	return int64(c.Exp), int64(c.Iat), nil
}

func passExpiry(raw string) (time.Time, error) {
	exp, _, err := passClaims(raw)
	return time.Unix(exp, 0), err
}

func (t *tokens) current() (string, int, time.Duration) {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.pass, t.gen, time.Until(t.expires)
}

// get отдаёт действующий пропуск; stale — номер пропуска, который сервер отверг (-1 — нет такого)
func (t *tokens) get(ctx context.Context, stale int) (string, int, error) {
	if p, g, left := t.current(); p != "" && g != stale && left > 10*time.Second {
		return p, g, nil
	}
	t.refresh.Lock()
	defer t.refresh.Unlock()
	if p, g, left := t.current(); p != "" && g != stale && left > 10*time.Second {
		return p, g, nil // продлил сосед, пока мы ждали
	}
	return t.renewLocked(ctx)
}

func (t *tokens) renewLocked(ctx context.Context) (string, int, error) {
	if d := time.Until(t.notUntil); d > 0 {
		return "", 0, fmt.Errorf("Mozilla просит подождать ещё %d с", int(d.Seconds())+1)
	}
	raw, err := t.fetch(ctx)
	var he *httpError
	if errors.As(err, &he) && he.retry > 0 {
		t.notUntil = time.Now().Add(min(he.retry, time.Hour))
	}
	if err != nil {
		return "", 0, err
	}
	exp, iat, err := passClaims(raw)
	if err != nil {
		return "", 0, err
	}
	t.mu.Lock()
	// срок — от получения, а не по часам телефона: они могут врать
	t.pass, t.expires = raw, time.Now().Add(time.Duration(exp-iat)*time.Second)
	t.gen++
	g := t.gen
	t.mu.Unlock()
	_ = writeFile(t.passPath(), []byte(raw))
	return raw, g, nil
}

// после включения VPN пропуск могут выдать не сразу
var activatePause = 2 * time.Second

func (t *tokens) fetch(ctx context.Context) (string, error) {
	activated, again := false, 3 // again — сколько ещё раз спросить пропуск после включения
	for try := 0; ; try++ {
		if t.access == "" || time.Now().After(t.accessEnd) {
			if err := t.authorize(ctx); err != nil {
				return "", err
			}
		}
		var v struct {
			Token string `json:"token"`
		}
		err := t.call(ctx, "GET", guardian+"/api/v1/fpn/token", nil, "Bearer "+t.access, &v)
		if err == nil && v.Token == "" {
			err = errors.New("Mozilla не выдала пропуск")
		}
		var he *httpError
		if errors.As(err, &he) {
			switch he.status {
			case 401:
				t.access = ""
				if try == 0 {
					continue
				}
			case 403:
				// новый аккаунт: VPN в нём ещё не включён. Firefox включает его этим же запросом, когда человек нажимает кнопку VPN;
				// у нас человек уже вошёл ради VPN. Включаем один раз, пропуск спрашиваем сразу и ещё трижды с паузой
				if !activated {
					activated = true
					e := t.call(ctx, "POST", guardian+"/api/v1/fpn/activate", nil, "Bearer "+t.access, nil)
					if e == nil {
						continue
					}
					var ae *httpError
					if !errors.As(e, &ae) { // сеть, а не отказ — повторит модуль
						return "", e
					}
					switch {
					case ae.status == 451:
						return "", &fatalError{"region", "Mozilla не включает VPN из этой сети (HTTP 451)"}
					case ae.status == 429 || ae.status >= 500:
						return "", e
					}
					// отказ: VPN мог только что включить второй vtfox (прокси и «свой сервер») — спрашиваем столько же, сколько он
				}
				if again > 0 {
					again--
					select {
					case <-ctx.Done():
						return "", ctx.Err()
					case <-time.After(activatePause):
					}
					continue
				}
				return "", &fatalError{"noaccess", "VPN в этом аккаунте не включён, и сам не включился: включите его один раз в Firefox на ПК"}
			case 451:
				return "", &fatalError{"region", "Mozilla не выдаёт доступ из этой сети (HTTP 451)"}
			case 429: // лимит кончился или просто слишком часто — различаем по остатку
				if he.quota.limit > 0 && he.quota.spent() {
					return "", &fatalError{"quota", he.quota.spentText()}
				}
			}
		}
		return v.Token, err
	}
}

// authorize меняет сессию на ключ доступа (OAuth с PKCE)
func (t *tokens) authorize(ctx context.Context) error {
	verifier, state := randomText(32), randomText(24)
	sum := sha256.Sum256([]byte(verifier))
	body, _ := json.Marshal(map[string]any{
		"client_id": clientID, "state": state, "scope": scopes,
		"code_challenge": base64.RawURLEncoding.EncodeToString(sum[:]), "code_challenge_method": "S256",
	})
	var a struct {
		Redirect string `json:"redirect"`
	}
	endpoint := fxaAuth + "/oauth/authorization"
	for try := 0; ; try++ {
		h, err := hawk("POST", endpoint, body, t.sess.Token, time.Now().Add(t.skew))
		if err != nil {
			return err
		}
		err = t.call(ctx, "POST", endpoint, body, h, &a)
		var he *httpError
		if errors.As(err, &he) && he.status == 401 {
			if he.errno == 111 && he.server > 0 && try == 0 { // часы телефона врут — взять время сервера
				t.skew = time.Until(time.Unix(he.server, 0))
				continue
			}
			return &fatalError{"reauth", "Mozilla не приняла сессию: войдите заново"}
		}
		if err != nil {
			return err
		}
		break
	}
	u, err := url.Parse(a.Redirect)
	if err != nil || u.Query().Get("state") != state || u.Query().Get("code") == "" {
		return errors.New("Mozilla ответила без кода доступа")
	}
	body, _ = json.Marshal(map[string]any{"code": u.Query().Get("code"), "client_id": clientID, "code_verifier": verifier})
	var k struct {
		Access  string `json:"access_token"`
		Expires int    `json:"expires_in"`
	}
	if err = t.call(ctx, "POST", fxaOAuth+"/token", body, "", &k); err != nil {
		return err
	}
	if k.Access == "" {
		return errors.New("Mozilla ответила без ключа доступа")
	}
	life := time.Duration(k.Expires) * time.Second
	if life < 10*time.Minute {
		life = 10 * time.Minute
	}
	t.access, t.accessEnd = k.Access, time.Now().Add(min(life/2, 12*time.Hour))
	return nil
}

// forget отзывает ключ доступа при остановке
func (t *tokens) forget() {
	if !t.refresh.TryLock() {
		return
	}
	defer t.refresh.Unlock()
	if t.access == "" {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()
	body, _ := json.Marshal(map[string]string{"token": t.access})
	_ = t.call(ctx, "POST", fxaOAuth+"/destroy", body, "", nil)
	t.access = ""
}

func (t *tokens) call(ctx context.Context, method, endpoint string, body []byte, auth string, out any) error {
	req, err := http.NewRequestWithContext(ctx, method, endpoint, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", userAgent)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if auth != "" {
		req.Header.Set("Authorization", auth)
	}
	resp, err := t.client.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err // без адреса запроса в журнале
		}
		return err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	q, known := parseQuota(resp.Header, time.Now())
	if known {
		q.save(t.root)
	}
	if resp.StatusCode/100 != 2 {
		var e struct {
			Errno  int   `json:"errno"`
			Server int64 `json:"serverTime"`
		}
		_ = json.Unmarshal(b, &e)
		he := &httpError{status: resp.StatusCode, errno: e.Errno, server: e.Server, quota: q, where: req.URL.Path}
		if n, err := strconv.Atoi(resp.Header.Get("Retry-After")); err == nil && n > 0 {
			he.retry = time.Duration(n) * time.Second
		}
		return he
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(b, out)
}

// keep продлевает пропуск заранее. Возвращает ошибку, только если нужен человек
func (t *tokens) keep(ctx context.Context) error {
	wait := 5 * time.Second
	for {
		_, _, left := t.current()
		d := left - refreshAhead
		if d < time.Second {
			d = time.Second
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(d):
		}
		t.refresh.Lock()
		if _, _, left = t.current(); left > refreshAhead {
			t.refresh.Unlock()
			continue
		}
		c, cancel := context.WithTimeout(ctx, 40*time.Second)
		_, _, err := t.renewLocked(c)
		cancel()
		t.refresh.Unlock()
		if err == nil {
			wait = 5 * time.Second
			continue
		}
		var fe *fatalError
		if errors.As(err, &fe) {
			return err
		}
		_, _, left = t.current()
		logf("WARN token: %v; осталось %d с, повтор через %d с", err, int(left.Seconds()), int(wait.Seconds()))
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(wait):
		}
		wait = min(wait*2, time.Minute)
	}
}

func randomText(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func hawk(method, endpoint string, body []byte, token string, now time.Time) (string, error) {
	u, err := url.Parse(endpoint)
	if err != nil {
		return "", err
	}
	secret, err := hex.DecodeString(token)
	if err != nil {
		return "", err
	}
	km, err := hkdf.Key(sha256.New, secret, nil, "identity.mozilla.com/picl/v1/sessionToken", 64)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	h.Write([]byte("hawk.1.payload\napplication/json\n"))
	h.Write(body)
	h.Write([]byte("\n"))
	hash := base64.StdEncoding.EncodeToString(h.Sum(nil))
	ts, nonce := strconv.FormatInt(now.Unix(), 10), randomText(6)
	m := hmac.New(sha256.New, km[32:64])
	fmt.Fprintf(m, "hawk.1.header\n%s\n%s\n%s\n%s\n%s\n443\n%s\n\n\n\n", ts, nonce, method, u.RequestURI(), u.Hostname(), hash)
	return fmt.Sprintf(`Hawk id="%s", ts="%s", nonce="%s", hash="%s", mac="%s"`,
		hex.EncodeToString(km[:32]), ts, nonce, hash, base64.StdEncoding.EncodeToString(m.Sum(nil))), nil
}
