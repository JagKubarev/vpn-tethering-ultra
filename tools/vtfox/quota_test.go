package main

import (
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func hdr(kv ...string) http.Header {
	h := http.Header{}
	for i := 0; i < len(kv); i += 2 {
		h.Set(kv[i], kv[i+1])
	}
	return h
}

func TestParseQuota(t *testing.T) {
	now := time.Unix(1798000000, 0)
	for _, c := range []struct {
		h    http.Header
		ok   bool
		want quota
	}{
		{hdr(), false, quota{}},
		{hdr("X-Quota-Unlimited", "true"), true, quota{unlimited: true}},
		{hdr("X-Quota-Unlimited", "false", "X-Quota-Limit", "50000000000", "X-Quota-Remaining", "7", "X-Quota-Reset", "2027-01-01T00:00:00Z"),
			true, quota{limit: 50000000000, left: 7, reset: time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)}},
		{hdr("X-Quota-Limit", "5", "X-Quota-Remaining", "0", "X-Quota-Reset", "60"), true, quota{limit: 5, reset: now.Add(time.Minute)}},
		{hdr("X-Quota-Limit", "5", "X-Quota-Remaining", "x"), false, quota{}},
	} {
		q, ok := parseQuota(c.h, now)
		if ok != c.ok || q != c.want {
			t.Errorf("%v: %+v %v", c.h, q, ok)
		}
	}
}

type fakeMozilla struct {
	status int
	h      http.Header
}

func (f fakeMozilla) RoundTrip(r *http.Request) (*http.Response, error) {
	return &http.Response{StatusCode: f.status, Header: f.h, Body: io.NopCloser(strings.NewReader("{}")), Request: r}, nil
}

func TestSpentQuotaNeedsHuman(t *testing.T) {
	for _, c := range []struct {
		h     http.Header
		fatal bool
	}{
		{hdr("Retry-After", "60", "X-Quota-Limit", "50000000000", "X-Quota-Remaining", "0"), true},
		{hdr("Retry-After", "60"), false}, // просто слишком часто
	} {
		root := t.TempDir()
		k := &tokens{root: root, client: &http.Client{Transport: fakeMozilla{429, c.h}}, access: "x", accessEnd: time.Now().Add(time.Hour)}
		_, _, err := k.get(context.Background(), -1)
		var fe *fatalError
		if got := errors.As(err, &fe); got != c.fatal || err == nil {
			t.Errorf("%v: %v", c.h, err)
		}
		b, _ := os.ReadFile(filepath.Join(root, "quota"))
		if c.fatal && string(b) != "50000000000 0 0\n" || !c.fatal && len(b) > 0 {
			t.Errorf("файл: %q", b)
		}
	}
}
