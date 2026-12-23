package main

import (
	"fmt"
	"net/http"
	"path/filepath"
	"strconv"
	"time"
)

// quota — лимит трафика аккаунта из заголовков X-Quota-* ответа Mozilla на запрос пропуска.
// 23.12 аккаунты получали «unlimited», цифр вживую не видели: единицы (байты) и вид срока — по fxpool-proxy
type quota struct {
	unlimited   bool
	limit, left int64
	reset       time.Time // нулевое — неизвестно
}

func parseQuota(h http.Header, now time.Time) (quota, bool) {
	if v, err := strconv.ParseBool(h.Get("X-Quota-Unlimited")); err == nil && v {
		return quota{unlimited: true}, true
	}
	limit, e1 := strconv.ParseInt(h.Get("X-Quota-Limit"), 10, 64)
	left, e2 := strconv.ParseInt(h.Get("X-Quota-Remaining"), 10, 64)
	if e1 != nil || e2 != nil || limit <= 0 || left < 0 {
		return quota{}, false
	}
	q := quota{limit: limit, left: left}
	r := h.Get("X-Quota-Reset")
	if n, err := strconv.ParseInt(r, 10, 64); err == nil && n > 0 {
		if n > 1e9 {
			q.reset = time.Unix(n, 0)
		} else {
			q.reset = now.Add(time.Duration(n) * time.Second)
		}
	} else if t, err := time.Parse(time.RFC3339, r); err == nil {
		q.reset = t
	}
	return q, true
}

func (q quota) spent() bool { return !q.unlimited && q.left == 0 }

func (q quota) spentText() string {
	s := "лимит трафика Mozilla кончился"
	if !q.reset.IsZero() {
		s += ", сброс " + q.reset.Local().Format("02.01 15:04")
	}
	return s
}

// save — строка для WebUI (webctl fx-status): «unlimited» или «лимит остаток срок», срок 0 — неизвестен
func (q quota) save(root string) {
	s := "unlimited"
	if !q.unlimited {
		var r int64
		if !q.reset.IsZero() {
			r = q.reset.Unix()
		}
		s = fmt.Sprintf("%d %d %d", q.limit, q.left, r)
	}
	_ = writeFile(filepath.Join(root, "quota"), []byte(s+"\n"))
}
