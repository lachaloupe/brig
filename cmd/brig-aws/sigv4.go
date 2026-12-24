package main

import (
	"cmp"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
)

type credentials struct{ id, secret, token string }

const timeFormat = "20060102T150405Z"

// authorization is the Authorization header of a request with header h, in AWS's Signature Version 4.
// It signs the host, the content's type and MD5, and every X-Amz- header, of which X-Amz-Date must say now.
func authorization(method string, u *url.URL, h http.Header, c credentials, s scope, now time.Time, payload string) string {
	signed := map[string]string{"host": u.Host}
	for name, values := range h {
		name = strings.ToLower(name)
		if name == "content-type" || name == "content-md5" || strings.HasPrefix(name, "x-amz-") {
			var trimmed []string
			for _, v := range values {
				trimmed = append(trimmed, strings.Join(strings.Fields(v), " "))
			}
			signed[name] = strings.Join(trimmed, ",")
		}
	}
	names := slices.Sorted(maps.Keys(signed))

	// The path is escaped again, but for S3.
	path := cmp.Or(u.EscapedPath(), "/")
	if s.service == "s3" {
		path = cmp.Or(u.Path, "/")
	}
	var canonical strings.Builder
	fmt.Fprintf(&canonical, "%s\n%s\n%s\n", method, strings.ReplaceAll(escape(path), "%2F", "/"), canonicalQuery(u.Query()))
	for _, name := range names {
		fmt.Fprintf(&canonical, "%s:%s\n", name, signed[name])
	}
	fmt.Fprintf(&canonical, "\n%s\n%s", strings.Join(names, ";"), payload)

	day := now.Format(time.DateOnly)
	day = strings.ReplaceAll(day, "-", "")
	credential := strings.Join([]string{day, s.region, s.service, "aws4_request"}, "/")
	hash := sha256.Sum256([]byte(canonical.String()))
	key := []byte("AWS4" + c.secret)
	for part := range strings.SplitSeq(credential, "/") {
		key = sum(key, part)
	}
	signature := sum(key, fmt.Sprintf("AWS4-HMAC-SHA256\n%s\n%s\n%x", now.Format(timeFormat), credential, hash))
	return fmt.Sprintf("AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s", c.id, credential, strings.Join(names, ";"), hex.EncodeToString(signature))
}

func canonicalQuery(q url.Values) string {
	type param struct{ name, value string }
	var params []param
	for name, values := range q {
		for _, v := range values {
			params = append(params, param{escape(name), escape(v)})
		}
	}
	slices.SortFunc(params, func(a, b param) int {
		return cmp.Or(cmp.Compare(a.name, b.name), cmp.Compare(a.value, b.value))
	})
	var b strings.Builder
	for i, p := range params {
		if i > 0 {
			b.WriteByte('&')
		}
		b.WriteString(p.name + "=" + p.value)
	}
	return b.String()
}

// escape escapes every byte of s but letters, digits, -, ., _ and ~.
func escape(s string) string {
	return strings.ReplaceAll(url.QueryEscape(s), "+", "%20")
}

func sum(key []byte, s string) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(s))
	return m.Sum(nil)
}
