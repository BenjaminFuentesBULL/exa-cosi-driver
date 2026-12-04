# In-cluster end-to-end test

Runs the real COSI controller, the real provisioner sidecar and the driver
(deployed with the Helm chart) on a Kubernetes cluster, against
`fake-s3ds`, an in-memory stand-in for S3DS.

It validates the Kubernetes side: chart and RBAC, sidecar/driver wiring,
bucket and access lifecycle, BucketInfo Secrets used by a workload, and the
refusal to delete non-empty buckets. It does **not** validate S3DS itself: the
fake only mimics the documented behaviour.

No image registry is needed: `make e2e-bin` builds static binaries, which the
script copies into a PVC; test containers run them from a distroless image.

```sh
make e2e-bin
test/e2e/run.sh              # keep namespace and driver for inspection
test/e2e/run.sh --teardown   # remove namespace and chart RBAC afterwards
```

Set `KUBECTL` to change the kubectl command (for example `KUBECTL="kubectl --context lab"`)
and `E2E_STORAGE_CLASS` to pick the StorageClass of the binaries volume (cluster default
otherwise; the pods must be able to share it, so on a multi-node cluster use an RWX class or
a single node).

Prerequisites: `helm`, `kubectl` (for local `kustomize` rendering), `python3`,
and cluster-admin rights for the first run (COSI CRDs and controller v0.2.2
are installed if missing; the script never removes them).

Steps and checks:

1. COSI CRDs and controller (released `registry.k8s.io` image).
2. Namespace `exa-cosi-e2e`, binaries PVC, root user Secret, `fake-s3ds`, driver chart.
3. BucketClass with directory and quota, read-write and read-only BucketAccessClasses,
   one BucketClaim, two BucketAccesses: checks 2 sub-users, 2 policy statements,
   ownership controls and quota on the fake.
4. Tenant guard (the chart's admission policy, scoped to the e2e namespace,
   labelled `exa.cosi.ddn.com/tenant=e2e`), as a tenant ServiceAccount with
   server-side dry runs: its own `e2e-*` class is accepted; another tenant's class,
   `existingBucketName` pointing at the e2e bucket, and a change of the bound
   claim's class are refused by the policy; a `system:masters` administrator
   bypasses it.
5. Workload jobs read `BucketInfo`: read-write puts/lists/gets; read-only lists/gets
   and gets `AccessDenied` on put.
6. Revoke both accesses: sub-users and bucket policy removed; the driver runs with
   the shared Lease lock and leaves no `exa-cosi-lock-*` Lease behind.
7. Delete the claim while the bucket holds an object: the driver refuses
   (`FailedPrecondition`, `FailedDeleteBucket` event) and the bucket stays.
8. Empty the bucket through the fake: the sidecar retries and the bucket is deleted.

Inspect the fake state at any time:

```sh
$KUBECTL get --raw /api/v1/namespaces/exa-cosi-e2e/services/fake-s3ds:9000/proxy/_fake/state
```
