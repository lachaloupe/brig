package main

import (
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/lachaloupe/brig/api/plugin"
)

// s3HostRE matches S3's endpoints, with the bucket if the host has it: greedily, as a bucket's name may have .s3. in it.
var s3HostRE = regexp.MustCompile(`^(?:(.+)\.)?(?:s3|s3-fips|s3-accelerate)(?:\.dualstack)?(?:[.-][a-z]{2}(?:-[a-z]+)+-[0-9]+)?\.amazonaws\.com$`)

// s3Resources are the parameters that name what a request is about, instead of the bucket or the object, with what the actions call it, and the methods that act on it.
var s3Resources = map[string]struct{ name, methods string }{
	"bucket accelerate":          {"BucketAccelerateConfiguration", "GET PUT"},
	"bucket acl":                 {"BucketAcl", "GET PUT"},
	"bucket analytics":           {"BucketAnalyticsConfiguration", "GET PUT DELETE"},
	"bucket cors":                {"BucketCors", "GET PUT DELETE"},
	"bucket encryption":          {"BucketEncryption", "GET PUT DELETE"},
	"bucket intelligent-tiering": {"BucketIntelligentTieringConfiguration", "GET PUT DELETE"},
	"bucket inventory":           {"BucketInventoryConfiguration", "GET PUT DELETE"},
	"bucket lifecycle":           {"BucketLifecycleConfiguration", "GET PUT"},
	"bucket location":            {"BucketLocation", "GET"},
	"bucket logging":             {"BucketLogging", "GET PUT"},
	"bucket metrics":             {"BucketMetricsConfiguration", "GET PUT DELETE"},
	"bucket notification":        {"BucketNotificationConfiguration", "GET PUT"},
	"bucket object-lock":         {"ObjectLockConfiguration", "GET PUT"},
	"bucket ownershipControls":   {"BucketOwnershipControls", "GET PUT DELETE"},
	"bucket policy":              {"BucketPolicy", "GET PUT DELETE"},
	"bucket policyStatus":        {"BucketPolicyStatus", "GET"},
	"bucket publicAccessBlock":   {"PublicAccessBlock", "GET PUT DELETE"},
	"bucket replication":         {"BucketReplication", "GET PUT DELETE"},
	"bucket requestPayment":      {"BucketRequestPayment", "GET PUT"},
	"bucket tagging":             {"BucketTagging", "GET PUT DELETE"},
	"bucket versioning":          {"BucketVersioning", "GET PUT"},
	"bucket website":             {"BucketWebsite", "GET PUT DELETE"},
	"object acl":                 {"ObjectAcl", "GET PUT"},
	"object attributes":          {"ObjectAttributes", "GET"},
	"object legal-hold":          {"ObjectLegalHold", "GET PUT"},
	"object retention":           {"ObjectRetention", "GET PUT"},
	"object tagging":             {"ObjectTagging", "GET PUT DELETE"},
}

// s3Actions are the other actions, by method, whether they are on an object, and the parameter that makes them, if one does.
var s3Actions = map[string]string{
	"GET bucket":              "ListObjects",
	"GET bucket list-type":    "ListObjectsV2",
	"GET bucket versions":     "ListObjectVersions",
	"GET bucket uploads":      "ListMultipartUploads",
	"HEAD bucket":             "HeadBucket",
	"PUT bucket":              "CreateBucket",
	"DELETE bucket lifecycle": "DeleteBucketLifecycle",
	"DELETE bucket":           "DeleteBucket",
	"POST bucket delete":      "DeleteObjects",
	"GET object":              "GetObject",
	"GET object uploadId":     "ListParts",
	"HEAD object":             "HeadObject",
	"PUT object":              "PutObject",
	"PUT object uploadId":     "UploadPart",
	"DELETE object":           "DeleteObject",
	"DELETE object uploadId":  "AbortMultipartUpload",
	"POST object uploads":     "CreateMultipartUpload",
	"POST object uploadId":    "CompleteMultipartUpload",
	"POST object restore":     "RestoreObject",
	"POST object select":      "SelectObjectContent",
}

// s3Options are the parameters that don't change a request's action.
var s3Options = map[string]bool{
	"bucket-region": true, "continuation-token": true, "delimiter": true, "encoding-type": true, "fetch-owner": true, "id": true, "key-marker": true, "marker": true,
	"max-buckets": true, "max-keys": true, "max-parts": true, "max-uploads": true, "part-number-marker": true, "partNumber": true, "prefix": true, "select-type": true,
	"start-after": true, "upload-id-marker": true, "version-id-marker": true, "versionId": true, "x-id": true,
	"response-cache-control": true, "response-content-disposition": true, "response-content-encoding": true,
	"response-content-language": true, "response-content-type": true, "response-expires": true,
}

// s3 says the action and the resource of a request to S3, and the source of a copy.
// It says no action if the request has a parameter it doesn't know, or more than one that makes an action.
func s3(told *plugin.Classification, c *plugin.Classify, u *url.URL, q url.Values) error {
	host := s3HostRE.FindStringSubmatch(c.Host)
	if host == nil {
		// Such as an access point, or S3 Control, which has an API of its own.
		return nil
	}
	bucket, key := host[1], strings.TrimPrefix(u.Path, "/")
	if bucket == "" {
		bucket, key, _ = strings.Cut(key, "/")
		if bucket == "" && key != "" {
			return errors.New("no bucket")
		}
	}
	about, known := "", true
	for name := range q {
		if !s3Options[name] {
			known = known && about == ""
			about = name
		}
	}
	if bucket == "" {
		if c.HTTP.Method == http.MethodGet && about == "" {
			told.Action, told.Resource = "ListBuckets", "arn:aws:s3:::*"
		}
		return nil
	}
	told.Resource = "arn:aws:s3:::" + bucket
	on := "bucket"
	if key != "" {
		told.Resource += "/" + key
		on = "object"
	}

	if !known {
		return nil
	}
	if r := s3Resources[on+" "+about]; slices.Contains(strings.Fields(r.methods), c.HTTP.Method) {
		told.Action = map[string]string{"GET": "Get", "PUT": "Put", "DELETE": "Delete"}[c.HTTP.Method] + r.name
		return nil
	}
	told.Action = s3Actions[strings.TrimSpace(c.HTTP.Method+" "+on+" "+about)]

	if source := c.HTTP.Header.Values("X-Amz-Copy-Source"); len(source) > 0 {
		copies := map[string]string{"PutObject": "CopyObject", "UploadPart": "UploadPartCopy"}
		told.Action = copies[told.Action]
		told.Data = map[string]any{"copy_source": strings.Join(source, ",")}
	}
	return nil
}
