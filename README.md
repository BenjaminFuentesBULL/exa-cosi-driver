# exa-cosi-driver

Kubernetes [COSI](https://github.com/kubernetes-sigs/container-object-storage-interface)
driver for **DDN EXAScaler S3 Data Services (S3DS)**. Workloads request buckets and
credentials with `BucketClaim` and `BucketAccess` objects; the driver creates them on S3DS.

A co-development of **DDN** and **Bull**, initiated by Benjamin Fuentes (Bull,
<benjamin.fuentes@bull.com>). See [AUTHORS.md](AUTHORS.md).

| | |
|---|---|
| Driver name | `exa.cosi.ddn.com` |
| Image | `quay.io/ddn/exascaler-cosi-driver` |
| Helm chart | `deploy/helm/exa-cosi` |
| COSI API | `v1alpha1` (controller and sidecar `v0.2.2`) |
| S3DS | 6.3.9 and later |

> Status: early development. Unit tests and an in-cluster end-to-end test
> ([test/e2e](test/e2e/README.md)) pass against an in-memory S3DS stand-in;
> validation on a real S3DS cluster is pending.

## How it maps onto S3DS

| COSI object | S3DS |
|---|---|
| `BucketClass` | One S3DS **root user** (its keys in a Kubernetes Secret, one per platform), endpoints, bucket directory, quota and defaults |
| `BucketClaim` → `Bucket` | A bucket owned by that root user, named `bucket-<claim uid>` |
| `BucketAccessClass` | A permission set: `readwrite` or `readonly` |
| `BucketAccess` | A dedicated **sub-user** of the root user, tagged `cosi-ba-<access uid>`, granted through a statement in the bucket policy |

The driver only needs root user keys, never the S3DS admin password. The S3DS
administrator keeps control of each root user's `fsuid`, `fspaths` and
`user_bucket_path`, which decide where and as which UID data lands on EXAScaler.

### Lifecycle

- **Create bucket**: S3 `CreateBucket` (optionally with `x-ddn-specified-directory`),
  then object ownership (`BucketOwnerEnforced` by default), versioning and Lustre
  quota if requested. Retries are idempotent; a bucket owned by another user is
  never adopted.
- **Grant access**: create (or reuse) the sub-user, then add its statement to the
  bucket policy. Existing statements not created by the driver are preserved,
  with one exception: S3DS refuses a whole policy that names a deleted user,
  so when it does, the driver drops the principals that are no longer users of
  the root user (in any statement) and logs each one, instead of failing on
  every later grant and revoke for that bucket.
- **Revoke access**: remove the statement first, then disable and delete the
  sub-user. Users not created by the driver are never touched. If the COSI
  `Bucket` object is gone (finalizer removed by hand), the driver finds the root
  user owning the sub-user among its BucketClasses, so keys never outlive their
  access.
- **Delete bucket** (`deletionPolicy: Delete`): only empty buckets without
  remaining accesses are deleted: while the bucket policy still grants a
  sub-user, delete returns `FailedPrecondition` until its BucketAccesses are
  deleted, so keys are always revoked before their bucket goes.
  A non-empty bucket returns `FailedPrecondition` and the COSI sidecar keeps
  retrying until it is emptied or the Bucket's `deletionPolicy` is set to
  `Retain`. The driver never purges data: a bucket can map onto an EXAScaler
  directory that NFS/SMB users also see.

## Multi-tenancy

| Level | S3DS / EXAScaler | Kubernetes |
|---|---|---|
| Platform (a cluster, isolated from the others) | One **root user**, with its own `fsuid` and `fspaths` | One driver release, holding only that root user's keys |
| Tenant inside a platform | Its buckets, optionally in its own `bucketDirectory`, each with its own quota | Namespaces labelled `exa.cosi.ddn.com/tenant=<tenant>`, BucketClasses named `<tenant>-...` |
| Bucket reserved to one member | A bucket whose policy holds a single sub-user | One BucketClaim and one BucketAccess; the platform decides which workloads mount the credentials Secret |

Isolation between platforms is enforced by S3DS (separate root users) and by
Lustre (separate `fsuid` and `fspaths`). Isolation between tenants of one
platform is enforced by the bucket policies the driver writes and by the
Kubernetes tenant guard below; their files share the platform's `fsuid` on
Lustre. The root user's keys, held by the driver, can reach all buckets of the
platform.

**Tenant guard.** BucketClasses are cluster-scoped, and the COSI v0.2.2
controller binds a BucketClaim to whatever existing Bucket its
`spec.existingBucketName` names. Without a guard, a namespace allowed to create
BucketClaims can use another tenant's class, or take over another tenant's
bucket and obtain keys for it. The chart installs a ValidatingAdmissionPolicy
(`admissionPolicy` values, Kubernetes 1.30+) that, for non-exempt users:

- refuses BucketClaims in namespaces without the tenant label;
- only accepts BucketClasses named `<tenant>-...`;
- refuses `existingBucketName` (reserved to platform administrators);
- makes the BucketClaim spec immutable.

Only the platform may set the tenant label on namespaces, and tenants must not
be able to read Secrets of other members' buckets.

## Install

1. Install the COSI CRDs and controller:
   ```sh
   kubectl apply -k 'github.com/kubernetes-sigs/container-object-storage-interface?ref=v0.2.2'
   ```
2. Install the driver (the image is not published yet: build and push it with
   `make push IMAGE=<your registry>/exascaler-cosi-driver`, then set `image.repository`):
   ```sh
   helm install exa-cosi deploy/helm/exa-cosi --namespace exa-cosi --create-namespace
   ```
3. Have the S3DS administrator create the platform's root user, then store its keys:
   ```sh
   kubectl -n s3ds create secret generic platform-root \
     --from-literal=accessKey=AKIA... --from-literal=secretKey=...
   ```
4. Create the classes and claims: see [examples/](examples/). Label tenant
   namespaces `exa.cosi.ddn.com/tenant=<tenant>` and name BucketClasses
   `<tenant>-...` (see [Multi-tenancy](#multi-tenancy)), or exempt the platform's
   service accounts with `admissionPolicy.exemptUsers`.

The provisioner sidecar elects a leader through a Lease in the release namespace, so
only one driver process serves requests at a time; set `replicas: 2` for a warm standby.
Each bucket change (policy, sub-users) also holds a short-lived Lease
(`exa-cosi-lock-*`, deleted when done) in the release namespace, so calls still in
flight during a leader hand-over cannot overwrite each other's policy statements.
Never point two driver releases at the same root user from different clusters: the
Leases only coordinate processes of one cluster.

## BucketClass parameters

| Parameter | Required | Description |
|---|---|---|
| `s3Endpoint` | yes | S3 API URL returned to workloads, e.g. `https://s3.acme.example` |
| `mgmtEndpoint` | yes | S3DS management API, e.g. `https://s3ds-node1:8088` |
| `region` | yes | S3DS region name (SigV4) |
| `rootUserSecretName`, `rootUserSecretNamespace` | yes | Secret with `accessKey` and `secretKey` (`AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY` also accepted) |
| `tlsCASecretName`, `tlsCASecretNamespace` | no | Secret with a PEM bundle under `ca.crt`, trusted for both endpoints |
| `insecureSkipVerify` | no | `true` to skip TLS verification (lab only) |
| `bucketDirectory` | no | Absolute EXAScaler path for bucket directories (`x-ddn-specified-directory`) |
| `quotaBlockHard`, `quotaInodeHard` | no | Per-bucket quota, e.g. `100G` and `1000000`; both or neither |
| `objectOwnership` | no | `BucketOwnerEnforced` (default), `BucketOwnerPreferred`, `ObjectWriter` or `None` |
| `versioning` | no | `Enabled` to turn on versioning |

Unknown parameters are rejected, to catch typos.

## BucketAccessClass parameters

| Parameter | Default | Description |
|---|---|---|
| `accessMode` | `readwrite` | `readwrite`: GetObject, ListBucket, PutObject, DeleteObject, AbortMultipartUpload, ListMultipartUploadParts. `readonly`: GetObject, ListBucket. |

Only `authenticationType: Key` is supported. Connection settings always come from the
bucket's BucketClass: the v0.2.2 sidecar sends no parameters on revoke, so the driver
reads them from the `Bucket` object, and access must be managed by the root user that
owns the bucket.

## Credentials given to workloads

With COSI `v1alpha1`, the Secret named in `BucketAccess.spec.credentialsSecretName`
contains one key, `BucketInfo`, a JSON document whose `spec.secretS3` holds
`endpoint`, `region`, `accessKeyID` and `accessSecretKey`. Mount it as a file and
parse it (see [examples/app.yaml](examples/app.yaml)).

## Development

Requires Go 1.26.

```sh
make check     # gofmt, go vet, unit and component tests (race detector)
make build     # bin/exa-cosi-driver
make image     # container image (VERSION=... to tag)
make helm-lint
make e2e       # in-cluster e2e against the fake S3DS (see test/e2e/README.md)
make lab       # acceptance and security suite against a real S3DS (see test/lab/README.md)
```

Layout:

```
cmd/exa-cosi-driver/   entry point: gRPC server on the COSI Unix socket
internal/driver/       COSI Identity + Provisioner implementation
internal/config/       BucketClass / BucketAccessClass parameter parsing
internal/policy/       S3DS bucket-policy editing
internal/s3ds/s3api/   S3 calls (AWS SDK for Go v2, path-style)
internal/s3ds/mgmt/    S3DS management REST API client
internal/s3ds/fake/    in-memory S3DS used by tests
internal/kube/         Secret and COSI Bucket lookups
test/e2e/              in-cluster e2e: fake-s3ds server, workload checker, manifests, run.sh
test/lab/              acceptance and security suite against a real S3DS (build tag "lab")
deploy/helm/exa-cosi/  Helm chart (driver + objectstorage sidecar)
examples/              BucketClass, BucketAccessClass, claim, access and pod
```

## Roadmap

- Validation on a real S3DS cluster with [test/lab](test/lab/README.md) (see open points below).
- Migration to COSI `v1alpha2` once released upstream.

Open points to confirm on a real S3DS:
- cross-access between two sub-users of the same bucket with `BucketOwnerEnforced`;
- HTTPS requirement on the management port;
- tag uniqueness and allowed characters for sub-user tags;
- exact management API error formats.

## Authors

Co-developed by DDN and Bull. Project initiated and created by Benjamin Fuentes (Bull,
<benjamin.fuentes@bull.com>). Contributors are listed in [AUTHORS.md](AUTHORS.md) and in the
git history.

## License

MIT, see [LICENSE.md](LICENSE.md). Container images also ship third-party Go modules
under their own licenses (mainly Apache-2.0 and BSD).
