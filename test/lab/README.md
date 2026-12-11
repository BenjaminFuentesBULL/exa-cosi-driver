# Lab acceptance and security suite (real S3DS)

Validates the tenancy model (one S3DS root user per tenant / BucketClass, one
sub-user per BucketAccess) against a real EXAScaler S3 Data Services cluster,
and looks for corner cases and security gaps before production.

The driver runs **in-process**: no Kubernetes cluster is needed, Secrets and
COSI Bucket objects are served by a stub. Every check then attacks S3DS
directly with each identity involved: the tenant root users, the sub-users the
driver issues, another tenant, anonymous callers and revoked keys. The
Kubernetes side (chart, sidecar, BucketInfo Secrets) is covered by
[test/e2e](../e2e/README.md).

## Prerequisites

- Network access from the test host to the S3 and management endpoints.
- Two **test** root users, A and B, created by the S3DS administrator with
  different `fsuid` and `fspaths`. The admin password is never needed. They
  stand for two platforms (two Kubernetes clusters, one root user each):
  the I* checks attack the boundary between them. Tenants inside one platform
  share its root user; their isolation is the bucket policy (C07, C08) plus
  the Kubernetes tenant guard (test/e2e), and on Lustre they share its
  `fsuid` (B09).
- Optional: a Lustre client mount of the tenants' bucket directories on the test
  host, to check where files land and which uid owns them.
- Go 1.26.

## Run

```sh
cp test/lab/lab.env.example test/lab/lab.env   # fill it in
make lab-preflight                             # read-only: network, region, keys
make lab                                       # about 2 to 5 minutes
```

`make lab-preflight` (curl only, no Go needed) creates nothing. It tells apart a
closed or firewalled port, a wrong region, a wrong secret, sub-user keys given
instead of root keys, and the same root user used for A and B. Endpoints
without wildcard DNS work as is: the driver and the suite use path-style
requests.

The run writes `test/lab/lab-report-<date>.md`: results, **findings** (design
limits or risky S3DS behaviour that do not fail the run but must be discussed)
and **observations** (S3DS facts, such as error codes and revocation latency).
Send that file back; it contains access key ids but no secret.

Run one area with `go test -tags lab ./test/lab -run 'TestC'` (with the
variables of `lab.env` exported and `LAB_TARGET=real`).

`make lab-selftest` (also part of `make test`) runs the same suite against the
in-memory fake S3DS. It only proves the harness works; checks needing real
S3DS features are skipped.

Everything the suite creates is deleted at the end of each check: buckets
prefixed `cosilab-`, sub-users tagged `cosi-ba-lab-*` or `lab-*`. After an
interrupted run, set `LAB_CLEANUP=1` to remove leftovers.

## Checks

A failure prefixed `SECURITY:` is a breach; any other failure breaks the
driver contract.

| ID | Area | What is verified |
|---|---|---|
| T01 | Setup | A and B are distinct root users; a root user's listing never shows the other tenant's users. Records `fsuid`, `fspaths`, `user_bucket_path`. |
| T02 | Setup | Endpoints use TLS; a BucketClass trusting an unrelated CA cannot reach S3DS. |
| T03 | Setup | A BucketClass holding sub-user keys instead of root keys is refused. |
| B01 | Bucket | Create is idempotent (retry, driver restart), owned by the tenant root, `BucketOwnerEnforced`, no policy, no group grant. |
| B02 | Bucket | A name already owned by another tenant is refused (`AlreadyExists`) and that bucket is left untouched. |
| B03 | Bucket | Delete refuses a non-empty bucket and keeps the data; deletes it once empty; delete is idempotent. |
| B04 | Bucket | A versioned bucket holding only old versions / delete markers is not deleted. |
| B05 | Bucket | Delete of a bucket holding only an unfinished multipart upload (orphan parts on Lustre?). |
| B06 | Bucket | Delete through tenant A's class never deletes tenant B's bucket. |
| B07 | Bucket | Quota from the class is set and enforced (inodes and blocks). `LAB_QUOTA=1` |
| B08 | Bucket | S3DS refuses a `bucketDirectory` outside the root user's `fspaths`. `LAB_FOREIGN_DIRECTORY` |
| B09 | Lustre | Objects land under `bucketDirectory`, owned by the tenant's `fsuid`, also when a sub-user writes; not world-writable. |
| C01 | Access | Read-write key: put, get, head, list, delete; never the root keys; tag `cosi-<account>`. |
| C02 | Access | Read-write key: multipart upload, list parts, complete, abort; records who S3DS lists as initiator and whether the key can list uploads in progress (resume). |
| C03 | Access | Read-only key: get, head (SDK startup check), list; put, overwrite, delete, multi-delete refused. |
| C04 | Access | Read-only key cannot start, list or abort multipart uploads. |
| C05 | Access | A sub-user cannot create or delete buckets, nor read or change policy, ACL, versioning, ownership. |
| C06 | Access | No anonymous access (get, list, head, put, delete, list buckets); a sub-user cannot make data public through ACLs. |
| C07 | Access | A key has no access to the tenant's other buckets. |
| C08 | Access | `CopyObject` cannot pull data from, or push data to, a bucket the key is not granted (including another tenant's). |
| C09 | Access | `ListBuckets` does not reveal other tenants' buckets (and records what a sub-user sees). |
| C10 | Access | Sub-user keys cannot list, create, disable, delete, regenerate users or set quotas on the management API; no unauthenticated listing. |
| C11 | Access | Two read-write keys and a read-only key share objects with `BucketOwnerEnforced` (R1); records `ObjectWriter` behaviour. |
| C12 | Access | Presigned URLs work, expire, and stop working once the key is revoked. |
| C13 | Access | The bucket-policy dialect: the Resource format and every action the driver writes are accepted; records which other forms S3DS refuses. |
| I01 | Isolation | Tenant B's root cannot read, write, list, take over the policy of, or delete tenant A's bucket. |
| I02 | Isolation | Keys granted to tenant B cannot reach tenant A's bucket. |
| I03 | Isolation | Tenant B's root cannot disable, delete, read, regenerate tenant A's sub-users nor set a quota on A's bucket. |
| I04 | Isolation | The driver refuses to grant on a bucket its class does not own (forged COSI Bucket object). |
| I05 | Isolation | A tag pre-created by tenant B neither blocks nor hijacks tenant A's grant. |
| D01 | Revoke | Revoked keys stop working on S3 and on the management API (latency recorded); statement and sub-user removed. |
| D02 | Revoke | Revoking one access keeps the other one and its statement. |
| D03 | Revoke | Revoke is idempotent and ignores unknown accounts. |
| D04 | Revoke | Revoke never disables or deletes manual sub-users, the root user, or another tenant's users. |
| D05 | Revoke | Hand-written policy statements survive grants and revokes. |
| D06 | Revoke | A grant retry re-enables a sub-user left disabled by a crash. |
| D07 | Revoke | A revoke interrupted half-way completes on retry. |
| D08 | Revoke | Keys do not outlive their bucket: delete waits until accesses are revoked; revoke works without the COSI Bucket object, also after an out-of-band bucket deletion. |
| D09 | Revoke | Grant on a missing bucket fails without creating a sub-user. |
| D10 | Revoke | A policy statement left by another tool for a since-deleted user does not block later grants and revokes; statements of live users are kept and still grant access. |
| E01 | Tags | The sidecar's tag format `cosi-ba-<uuid>` is accepted and stored verbatim (R4). |
| E02 | Tags | Duplicate tags under one root user are refused, by S3DS or by the driver (R3). |
| F01 | Concurrency | Parallel grants then parallel revokes on one bucket keep the policy consistent. |
| F02 | Concurrency | Two driver instances granting and revoking at once (leader hand-over overlap) lose no statement with the shared Lease lock; records what write verification alone achieves. |
| F03 | Concurrency | How many accesses one bucket policy holds. `LAB_SLOW=1` |
| Z01 | Hygiene | No secret key appears in driver logs or errors. |
| Z02 | Hygiene | Cleanup of leftovers of interrupted runs. `LAB_CLEANUP=1` |
