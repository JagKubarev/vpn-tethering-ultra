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
	for _, c := range []struct {
		name     string
		activate int  // ответ на включение, 0 — обрыв сети
		works    bool // включение помогло
		want     string
		posts    int
	}{
		{"включился", 200, true, "", 1},
		{"включился, 204", 204, true, "", 1},
		{"не помогло", 200, false, "noaccess", 1},
		{"отказ", 403, false, "noaccess", 1},
		{"регион", 451, false, "region", 1},
		{"обрыв", 0, false, "net", 1},
		{"сервер занят", 503, false, "net", 1},
	} {
		on, posts := false, 0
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
				if on {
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
		if kind != c.want || posts != c.posts || (c.want == "" && got != "pass") {
			t.Error(fmt.Sprintf("%s: %q %v, включений %d", c.name, got, err, posts))
		}
	}
}
