package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

type fakeAPI func(*http.Request) (int, string)

func (f fakeAPI) RoundTrip(r *http.Request) (*http.Response, error) {
	c, b := f(r)
	if c == 0 {
		return nil, errors.New("connection reset by peer")
	}
	return &http.Response{StatusCode: c, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(b)), Request: r}, nil
}

// новый аккаунт: 403 на пропуск — один раз включить VPN и повторить
func TestActivate(t *testing.T) {
	defer func(d time.Duration) { activatePause = d }(activatePause)
	activatePause = time.Millisecond
	for _, c := range []struct {
		name     string
		activate int  // ответ на включение, 0 — обрыв сети
		works    bool // включение помогло
		want     string
		posts    int
		lag      int // столько раз после включения пропуск ещё не дают
		gets     int // всего запросов пропуска
	}{
		{"включился", 200, true, "", 1, 0, 2},
		{"включился, 204", 204, true, "", 1, 0, 2},
		{"включился не сразу", 200, true, "", 1, 3, 5},
		{"слишком долго", 200, true, "noaccess", 1, 4, 5},
		{"уже включил сосед", 409, true, "", 1, 0, 2},
		{"сосед включил, пропуск не сразу", 409, true, "", 1, 2, 4},
		{"не помогло", 200, false, "noaccess", 1, 0, 5},
		{"отказ", 403, false, "noaccess", 1, 0, 4},
		{"регион", 451, false, "region", 1, 0, 1},
		{"обрыв", 0, false, "net", 1, 0, 1},
		{"сервер занят", 503, false, "net", 1, 0, 1},
	} {
		on, posts, gets, lag := false, 0, 0, c.lag
		tk := &tokens{root: t.TempDir(), access: "k", accessEnd: time.Now().Add(time.Hour)}
		tk.client = &http.Client{Transport: fakeAPI(func(r *http.Request) (int, string) {
			if r.Header.Get("Authorization") != "Bearer k" {
				t.Errorf("%s: нет ключа", c.name)
			}
			switch r.Method + " " + r.URL.Path {
			case "POST /api/v1/fpn/activate":
				posts++
				on = c.works
				return c.activate, ""
			case "GET /api/v1/fpn/token":
				gets++
				if on && lag > 0 {
					lag--
				} else if on {
					return 200, `{"token":"pass"}`
				}
				return 403, `{}`
			}
			return 500, ""
		})}
		got, err := tk.fetch(context.Background())
		kind := ""
		var fe *fatalError
		if errors.As(err, &fe) {
			kind = fe.code
		} else if err != nil {
			kind = "net"
		}
		if kind != c.want || posts != c.posts || gets != c.gets || (c.want == "" && got != "pass") {
			t.Error(fmt.Sprintf("%s: %q %v, включений %d, запросов %d", c.name, got, err, posts, gets))
		}
	}
}
