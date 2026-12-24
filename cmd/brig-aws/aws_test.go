package main

import (
	"net/http"
	"net/url"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/lachaloupe/brig/api/plugin"
)

const emptyHash = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

// TestAuthorization checks signatures against those of AWS's test suite and documentation.
func TestAuthorization(t *testing.T) {
	now := time.Date(2015, 8, 30, 12, 36, 0, 0, time.UTC)
	c := credentials{id: "AKIDEXAMPLE", secret: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY"}
	for _, test := range []struct {
		name, url, service, contentType, headers, want string
	}{
		{"get-vanilla", "https://example.amazonaws.com/", "service", "", "host;x-amz-date", "5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31"},
		{"get-vanilla-query-order-key-case", "https://example.amazonaws.com/?Param2=value2&Param1=value1", "service", "", "host;x-amz-date", "b97d918cfa904a5beff61c982a1b6f458b799221646efd99d3219ec94cdf2500"},
		{"iam ListUsers", "https://iam.amazonaws.com/?Action=ListUsers&Version=2010-05-08", "iam", "application/x-www-form-urlencoded; charset=utf-8", "content-type;host;x-amz-date", "5d672d79c15b13162d9279b0855cfba6789a8edb4c82c400e06b5924a6f2b5d7"},
	} {
		u, err := url.Parse(test.url)
		if err != nil {
			t.Fatal(err)
		}
		h := http.Header{"X-Amz-Date": {now.Format(timeFormat)}, "Accept": {"unsigned"}}
		if test.contentType != "" {
			h.Set("Content-Type", test.contentType)
		}
		want := "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/" + test.service + "/aws4_request, SignedHeaders=" + test.headers + ", Signature=" + test.want
		if got := authorization("GET", u, h, c, scope{test.service, "us-east-1"}, now, emptyHash); got != want {
			t.Errorf("%s:\n got %s\nwant %s", test.name, got, want)
		}
	}
}

func TestCanonicalQuery(t *testing.T) {
	for raw, want := range map[string]string{
		"":                       "",
		"b=2&a=x%20y&a=1&c":      "a=1&a=x%20y&b=2&c=",
		"a=%2F*~&a-b=1&a=%c3%bc": "a=%2F%2A~&a=%C3%BC&a-b=1",
	} {
		q, _ := url.ParseQuery(raw)
		if got := canonicalQuery(q); got != want {
			t.Errorf("%s: %s, want %s", raw, got, want)
		}
	}
}

// request is a request as the sandbox's tools sign it for service, unless it is empty.
func request(method, rawURL, service string, header ...string) *plugin.Request {
	h := http.Header{}
	if service != "" {
		h.Set("Authorization", "AWS4-HMAC-SHA256 Credential="+placeholder+"/20261220/us-east-1/"+service+"/aws4_request, SignedHeaders=host;x-amz-date, Signature=0")
	}
	for i := 0; i < len(header); i += 2 {
		h.Add(header[i], header[i+1])
	}
	return &plugin.Request{Method: method, URL: rawURL, Header: h}
}

// classify has the plugin classify r, giving it body as it asks for it.
func classify(t *testing.T, r *plugin.Request, body string) (*plugin.Classification, error) {
	t.Helper()
	u, err := url.Parse(r.URL)
	if err != nil {
		t.Fatal(err)
	}
	c := &plugin.Classify{Host: u.Hostname(), Port: 443, HTTP: r, EOF: body == ""}
	for {
		told, err := (&aws{}).Classify(t.Context(), c)
		if err != nil || !told.More {
			return told, err
		}
		if c.EOF {
			t.Fatalf("%s %s: it wants more than there is", r.Method, r.URL)
		}
		n := min(10, len(body))
		c.Body, body = append(c.Body, body[:n]...), body[n:]
		c.EOF = body == ""
	}
}

const form = "application/x-www-form-urlencoded"

func TestClassify(t *testing.T) {
	const s3 = "https://b.s3.us-east-1.amazonaws.com"
	for _, c := range []struct {
		r                      *plugin.Request
		body, action, resource string
	}{
		{request("POST", "https://dynamodb.us-east-1.amazonaws.com/", "dynamodb", "X-Amz-Target", "DynamoDB_20120810.PutItem", "Content-Type", "application/x-amz-json-1.0"), "{}", "PutItem", ""},
		{request("POST", "https://sts.amazonaws.com/", "sts", "Content-Type", form+"; charset=utf-8"), "Action=GetCallerIdentity&Version=2011-06-15", "GetCallerIdentity", ""},
		{request("GET", "https://ec2.us-west-2.amazonaws.com/?Action=DescribeInstances", "ec2"), "", "DescribeInstances", ""},
		{request("POST", "https://monitoring.us-east-1.amazonaws.com/service/GraniteServiceVersion20100801/operation/GetMetricData", "monitoring", "Smithy-Protocol", "rpc-v2-cbor"), "x", "GetMetricData", ""},
		{request("GET", "https://lambda.us-east-1.amazonaws.com/2015-03-31/functions", "lambda"), "", "", ""},
		{request("GET", "https://api.ecr.us-east-1.amazonaws.com/", "ecr"), "", "", ""},

		{request("GET", "https://s3.amazonaws.com/", "s3"), "", "ListBuckets", "arn:aws:s3:::*"},
		{request("GET", "https://s3.us-east-1.amazonaws.com/?x-id=ListBuckets", "s3"), "", "ListBuckets", "arn:aws:s3:::*"},
		{request("DELETE", s3+"/?lifecycle", "s3"), "", "DeleteBucketLifecycle", "arn:aws:s3:::b"},
		{request("DELETE", s3+"/?publicAccessBlock", "s3"), "", "DeletePublicAccessBlock", "arn:aws:s3:::b"},
		{request("DELETE", s3+"/?acl", "s3"), "", "", "arn:aws:s3:::b"},
		{request("GET", s3+"/?list-type=2&prefix=a", "s3"), "", "ListObjectsV2", "arn:aws:s3:::b"},
		{request("GET", s3+"/a/b.txt?versionId=1", "s3"), "", "GetObject", "arn:aws:s3:::b/a/b.txt"},
		{request("PUT", "https://s3.eu-west-1.amazonaws.com/b/k%20/", "s3"), "data", "PutObject", "arn:aws:s3:::b/k /"},
		{request("PUT", s3+"/k?partNumber=1&uploadId=1", "s3"), "data", "UploadPart", "arn:aws:s3:::b/k"},
		{request("DELETE", s3+"/k?uploadId=1", "s3"), "", "AbortMultipartUpload", "arn:aws:s3:::b/k"},
		{request("PUT", s3+"/?policy", "s3"), "{}", "PutBucketPolicy", "arn:aws:s3:::b"},
		{request("GET", s3+"/?location", "s3"), "", "GetBucketLocation", "arn:aws:s3:::b"},
		{request("GET", s3+"/k?tagging", "s3"), "", "GetObjectTagging", "arn:aws:s3:::b/k"},
		{request("POST", s3+"/?delete", "s3"), "<Delete/>", "DeleteObjects", "arn:aws:s3:::b"},
		// A bucket's name may look like an endpoint's.
		{request("GET", "https://b.s3.evil.s3.amazonaws.com/k", "s3"), "", "GetObject", "arn:aws:s3:::b.s3.evil/k"},
		{request("GET", "https://b.s3-evil.s3-us-west-2.amazonaws.com/k", "s3"), "", "GetObject", "arn:aws:s3:::b.s3-evil/k"},
		{request("GET", "https://b.s3.us-east-1.s3.dualstack.us-east-1.amazonaws.com/k", "s3"), "", "GetObject", "arn:aws:s3:::b.s3.us-east-1/k"},
		// S3 doesn't look at these.
		{request("DELETE", s3+"/k", "s3", "X-Amz-Target", "S3.GetObject"), "", "DeleteObject", "arn:aws:s3:::b/k"},
		{request("DELETE", s3+"/k?Action=GetObject", "s3"), "", "", "arn:aws:s3:::b/k"},
		// It isn't known which of these S3 takes, nor what these are.
		{request("PUT", s3+"/k?acl&tagging", "s3"), "", "", "arn:aws:s3:::b/k"},
		{request("PUT", s3+"/k?renameObject", "s3"), "", "", "arn:aws:s3:::b/k"},
		{request("PATCH", s3+"/k?acl", "s3"), "", "", "arn:aws:s3:::b/k"},
		{request("DELETE", "https://1.s3-control.us-east-1.amazonaws.com/v20180820/bucket/b", "s3"), "", "", ""},
	} {
		told, err := classify(t, c.r, c.body)
		if err != nil {
			t.Errorf("%s %s: %v", c.r.Method, c.r.URL, err)
			continue
		}
		s, _ := parseScope(c.r.Header)
		if want := (plugin.Classification{Service: s.service, Region: "us-east-1", Action: c.action, Resource: c.resource}); !reflect.DeepEqual(*told, want) {
			t.Errorf("%s %s: %+v", c.r.Method, c.r.URL, told)
		}
	}

	for path, action := range map[string]string{"/k": "CopyObject", "/k?uploadId=1&partNumber=1": "UploadPartCopy", "/": ""} {
		told, err := classify(t, request("PUT", s3+path, "s3", "X-Amz-Copy-Source", "/other/secret"), "")
		if err != nil || told.Action != action || !reflect.DeepEqual(told.Data, map[string]any{"copy_source": "/other/secret"}) {
			t.Errorf("a copy to %s: %+v, %v", path, told, err)
		}
	}
	if told, err := classify(t, request("GET", s3+"/public", ""), ""); err != nil || !told.NoSign {
		t.Errorf("unsigned: %+v, %v", told, err)
	}
}

// TestClassifyRefuses checks the requests that a service might take for another than the plugin says, or that aren't to be signed.
func TestClassifyRefuses(t *testing.T) {
	const sts = "https://sts.amazonaws.com/"
	for name, c := range map[string]struct {
		r    *plugin.Request
		body string
	}{
		"a target and a form":         {request("POST", sts, "sts", "X-Amz-Target", "A.B", "Content-Type", form), "Action=C"},
		"a target and an action":      {request("POST", sts+"?Action=C", "sts", "X-Amz-Target", "A.B"), ""},
		"two targets":                 {request("POST", sts, "sts", "Content-Type", "application/x-amz-json-1.0", "X-Amz-Target", "A.B", "X-Amz-Target", "A.C"), ""},
		"a target of a REST request":  {request("DELETE", "https://lambda.us-east-1.amazonaws.com/2015-03-31/functions/f", "lambda", "X-Amz-Target", "A.List"), ""},
		"an action of a REST request": {request("GET", "https://lambda.us-east-1.amazonaws.com/2015-03-31/functions?Action=B", "lambda"), ""},
		"two actions in a form":       {request("POST", sts, "sts", "Content-Type", form), "Action=A&Action=B"},
		"two actions, but for case":   {request("POST", sts, "sts", "Content-Type", form), "Action=A&action=B"},
		"an action and a form":        {request("POST", sts+"?Action=A", "sts", "Content-Type", form), "Action=B"},
		"an action and a body":        {request("POST", sts+"?Action=A", "sts"), "Action=B"},
		"no action":                   {request("POST", sts, "sts", "Content-Type", form), "Version=1"},
		"a bad form":                  {request("POST", sts, "sts", "Content-Type", form), "Action=A;Action=B"},
		"a compressed form":           {request("POST", sts, "sts", "Content-Type", form, "Content-Encoding", "gzip"), "Action=A"},
		"another charset":             {request("POST", sts, "sts", "Content-Type", form+"; charset=utf-16"), "Action=A"},
		"two types":                   {request("POST", sts, "sts", "Content-Type", "text/plain", "Content-Type", form), "Action=A"},
		"a bad type":                  {request("POST", sts, "sts", "Content-Type", form+"; a"), "Action=A"},
		"CBOR and a target":           {request("POST", "https://a.amazonaws.com/service/A/operation/B", "a", "Smithy-Protocol", "rpc-v2-cbor", "X-Amz-Target", "A.C"), ""},
		"CBOR at another path":        {request("POST", sts, "sts", "Smithy-Protocol", "rpc-v2-cbor"), ""},
		"a bad query":                 {request("GET", "https://b.s3.amazonaws.com/k?a;acl", "s3"), ""},
		"no bucket":                   {request("GET", "https://s3.amazonaws.com//b/k", "s3"), ""},
		"an API of a customer's":      {request("POST", "https://a.execute-api.us-east-1.amazonaws.com/", "dynamodb", "X-Amz-Target", "A.GetItem", "Content-Type", "application/x-amz-json-1.0"), ""},
		"a load balancer":             {request("GET", "https://a.us-east-1.elb.amazonaws.com/", "sts"), ""},
		"a machine":                   {request("GET", "https://ec2-1-2-3-4.compute-1.amazonaws.com/", "sts"), ""},
		"a cluster":                   {request("GET", "https://a.us-east-1.es.amazonaws.com/", "es"), ""},
		"a target and no type":        {request("POST", sts, "sts", "X-Amz-Target", "A.B"), "Action=C"},
		"an escaped slash":            {request("GET", "https://b.s3.amazonaws.com/a%2Fb", "s3"), ""},
		"an empty segment":            {request("GET", "https://lambda.us-east-1.amazonaws.com//a", "lambda"), ""},
		"a plus":                      {request("GET", "https://b.s3.amazonaws.com/?prefix=a+b", "s3"), ""},
		"plain HTTP":                  {request("GET", "http://ec2-1-2-3-4.compute-1.amazonaws.com/", "sts"), ""},
		"a signed URL":                {request("GET", "https://b.s3.amazonaws.com/k?x-amz-credential=x", ""), ""},
		"a signed URL, the old way":   {request("GET", "https://b.s3.amazonaws.com/k?AWSAccessKeyId=x", ""), ""},
		"signed the old way":          {request("GET", "https://b.s3.amazonaws.com/k", "", "Authorization", "AWS AKID:sig"), ""},
		"signed for any region":       {request("GET", "https://b.s3.amazonaws.com/k", "", "Authorization", "AWS4-ECDSA-P256-SHA256 Credential=a/20261220/s3/aws4_request, "), ""},
		"signed twice":                {request("GET", "https://b.s3.amazonaws.com/k", "s3", "Authorization", "x"), ""},
		"a body signed in chunks":     {request("PUT", "https://b.s3.amazonaws.com/k", "s3", payloadHeader, "STREAMING-AWS4-HMAC-SHA256-PAYLOAD"), "x"},
		"a bad hash":                  {request("PUT", "https://b.s3.amazonaws.com/k", "s3", payloadHeader, "x"), "x"},
		"two hashes":                  {request("PUT", "https://b.s3.amazonaws.com/k", "s3", payloadHeader, emptyHash, payloadHeader, emptyHash), "x"},
	} {
		if told, err := classify(t, c.r, c.body); err == nil {
			t.Errorf("%s: %+v", name, told)
		}
	}
}

func TestSign(t *testing.T) {
	a := &aws{
		credentials: credentials{id: "AKIAREAL", secret: "secret", token: "token"},
		now:         func() time.Time { return time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC) },
	}
	s := &plugin.Sign{Request: *request("POST", "https://sts.amazonaws.com/", "sts", "Content-Type", form, "X-Amz-Security-Token", "sandbox", "X-Amz-Date", "20000101T000000Z")}
	if sig, err := a.Sign(t.Context(), s); err != nil || !sig.NeedBodySHA256 {
		t.Fatalf("without the body's hash: %+v, %v", sig, err)
	}
	s.BodySHA256 = emptyHash
	sig, err := a.Sign(t.Context(), s)
	if err != nil {
		t.Fatal(err)
	}
	const prefix = "AWS4-HMAC-SHA256 Credential=AKIAREAL/20261220/us-east-1/sts/aws4_request, SignedHeaders=content-type;host;x-amz-date;x-amz-security-token, "
	if !strings.HasPrefix(sig.Header.Get("Authorization"), prefix) || sig.Header.Get("X-Amz-Security-Token") != "token" || sig.Header.Get("X-Amz-Date") != "20261220T100000Z" || sig.Header[payloadHeader] != nil {
		t.Errorf("%+v", sig)
	}
	// What the sandbox said of these doesn't matter.
	s.Request.Header.Del("X-Amz-Security-Token")
	s.Request.Header.Del("X-Amz-Date")
	if again, err := a.Sign(t.Context(), s); err != nil || !reflect.DeepEqual(again, sig) {
		t.Errorf("%+v, %v, not %+v", again, err, sig)
	}

	// Without a token, the sandbox's goes, and S3 gets the hash.
	a.credentials.token = ""
	s.Request = *request("PUT", "https://b.s3.amazonaws.com/k", "s3")
	if sig, err := a.Sign(t.Context(), s); err != nil || len(sig.Del) != 1 || sig.Del[0] != "X-Amz-Security-Token" || sig.Header.Get(payloadHeader) != emptyHash {
		t.Errorf("s3: %+v, %v", sig, err)
	}
	s.Request.Header.Set(payloadHeader, "UNSIGNED-PAYLOAD")
	s.BodySHA256 = ""
	if sig, err := a.Sign(t.Context(), s); err != nil || sig.Header.Get(payloadHeader) != "UNSIGNED-PAYLOAD" {
		t.Errorf("s3, unsigned payload: %+v, %v", sig, err)
	}

	for _, r := range []*plugin.Request{request("GET", "https://sts.amazonaws.com/", ""), request("GET", "http://sts.amazonaws.com/", "sts"), request("GET", "https://sts.amazonaws.com/", "sts", payloadHeader, "x")} {
		if sig, err := a.Sign(t.Context(), &plugin.Sign{Request: *r, BodySHA256: emptyHash}); err == nil {
			t.Errorf("%+v: %+v", r, sig)
		}
	}
}

func TestFromEnv(t *testing.T) {
	for _, name := range []string{"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN", "AWS_REGION", "AWS_DEFAULT_REGION"} {
		t.Setenv(name, "")
	}
	os.Setenv("AWS_ACCESS_KEY_ID", "id")
	if _, err := fromEnv(); err == nil {
		t.Error("no secret: no error")
	}
	os.Setenv("AWS_SECRET_ACCESS_KEY", "s3cret")
	os.Setenv("AWS_DEFAULT_REGION", "eu-west-1")
	a, err := fromEnv()
	if err != nil {
		t.Fatal(err)
	}
	env := strings.Join(a.Info().Env, " ")
	if strings.Contains(env, "s3cret") || !strings.Contains(env, "AWS_REGION=eu-west-1") {
		t.Errorf("the sandbox's variables: %s", env)
	}
}
