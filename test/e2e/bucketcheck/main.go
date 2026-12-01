// Command bucketcheck plays the role of a workload: it reads the BucketInfo
// document written by the COSI sidecar and exercises the bucket with the
// granted credentials.
//
//	-mode readwrite: put, list, get and check the content
//	-mode readonly:  list and get must work, put must be denied
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/smithy-go"
)

type bucketInfo struct {
	Spec struct {
		BucketName         string `json:"bucketName"`
		AuthenticationType string `json:"authenticationType"`
		SecretS3           struct {
			Endpoint        string `json:"endpoint"`
			Region          string `json:"region"`
			AccessKeyID     string `json:"accessKeyID"`
			AccessSecretKey string `json:"accessSecretKey"`
		} `json:"secretS3"`
	} `json:"spec"`
}

const (
	key     = "e2e/hello.txt"
	content = "hello from the COSI e2e test"
)

func main() {
	path := flag.String("bucketinfo", "/var/run/secrets/cosi/BucketInfo", "path to the BucketInfo file")
	mode := flag.String("mode", "readwrite", "readwrite or readonly")
	flag.Parse()
	if err := run(*path, *mode); err != nil {
		fmt.Println("FAIL:", err)
		os.Exit(1)
	}
	fmt.Println("PASS")
}

func run(path, mode string) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var bi bucketInfo
	if err := json.Unmarshal(raw, &bi); err != nil {
		return fmt.Errorf("parse BucketInfo: %w", err)
	}
	s := bi.Spec.SecretS3
	fmt.Printf("bucket=%s endpoint=%s region=%s accessKey=%s auth=%s\n",
		bi.Spec.BucketName, s.Endpoint, s.Region, s.AccessKeyID, bi.Spec.AuthenticationType)
	if bi.Spec.BucketName == "" || s.Endpoint == "" || s.AccessKeyID == "" || s.AccessSecretKey == "" {
		return errors.New("BucketInfo is incomplete")
	}

	cli := s3.NewFromConfig(aws.Config{
		Region:                     s.Region,
		Credentials:                credentials.NewStaticCredentialsProvider(s.AccessKeyID, s.AccessSecretKey, ""),
		RequestChecksumCalculation: aws.RequestChecksumCalculationWhenRequired,
		ResponseChecksumValidation: aws.ResponseChecksumValidationWhenRequired,
	}, func(o *s3.Options) {
		o.BaseEndpoint = aws.String(s.Endpoint)
		o.UsePathStyle = true
	})
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	bucket := aws.String(bi.Spec.BucketName)

	put := func() error {
		_, err := cli.PutObject(ctx, &s3.PutObjectInput{Bucket: bucket, Key: aws.String(key), Body: bytes.NewReader([]byte(content))})
		return err
	}
	switch mode {
	case "readwrite":
		if err := put(); err != nil {
			return fmt.Errorf("put: %w", err)
		}
		fmt.Println("ok   put", key)
	case "readonly":
		err := put()
		var apiErr smithy.APIError
		if err == nil || !errors.As(err, &apiErr) || apiErr.ErrorCode() != "AccessDenied" {
			return fmt.Errorf("put with readonly credentials: want AccessDenied, got %v", err)
		}
		fmt.Println("ok   put denied (AccessDenied)")
	default:
		return fmt.Errorf("unknown mode %q", mode)
	}

	list, err := cli.ListObjectsV2(ctx, &s3.ListObjectsV2Input{Bucket: bucket, Prefix: aws.String("e2e/")})
	if err != nil {
		return fmt.Errorf("list: %w", err)
	}
	if len(list.Contents) != 1 || aws.ToString(list.Contents[0].Key) != key {
		return fmt.Errorf("list: got %d objects", len(list.Contents))
	}
	fmt.Println("ok   list", key)

	obj, err := cli.GetObject(ctx, &s3.GetObjectInput{Bucket: bucket, Key: aws.String(key)})
	if err != nil {
		return fmt.Errorf("get: %w", err)
	}
	defer obj.Body.Close()
	body, err := io.ReadAll(obj.Body)
	if err != nil {
		return err
	}
	if string(body) != content {
		return fmt.Errorf("get: content mismatch: %q", body)
	}
	fmt.Println("ok   get", key)
	return nil
}
