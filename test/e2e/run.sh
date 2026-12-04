#!/usr/bin/env bash
# End-to-end test of the COSI driver on a real Kubernetes cluster, against the
# in-memory S3DS stand-in (test/e2e/fake-s3ds). It validates the Kubernetes
# side (COSI controller + sidecar + driver + chart + BucketInfo Secrets), NOT
# the behaviour of a real S3DS.
#
# Usage:
#   make e2e-bin
#   test/e2e/run.sh              # run, keep namespace and driver for inspection
#   test/e2e/run.sh --teardown   # run, then remove namespace and chart RBAC
#
# Environment:
#   KUBECTL            kubectl command (default "kubectl"), e.g. "kubectl --context lab"
#   E2E_STORAGE_CLASS  StorageClass for the binaries PVC (default: cluster default)
#
# COSI itself (CRDs + controller) is installed if missing and never removed.
set -euo pipefail
cd "$(dirname "$0")/../.."

KUBECTL=${KUBECTL:-kubectl}
E2E_STORAGE_CLASS=${E2E_STORAGE_CLASS:-}
NS=exa-cosi-e2e
COSI_REF=v0.2.2
TEARDOWN=false
[[ "${1:-}" == "--teardown" ]] && TEARDOWN=true

k() { $KUBECTL "$@"; }
step() { printf '\n=== %s\n' "$*"; }
fail() { echo "FAIL: $*" >&2; exit 1; }
state() { k get --raw "/api/v1/namespaces/$NS/services/fake-s3ds:9000/proxy/_fake/state"; }
# py EXPR: evaluate EXPR with d = fake state.
py() { state | python3 -c "import json,sys; d=json.load(sys.stdin); print($1)"; }

for b in exa-cosi-driver fake-s3ds bucketcheck; do
  [[ -x bin/$b ]] || fail "bin/$b missing: run 'make e2e-bin'"
done

step "COSI CRDs and controller $COSI_REF"
if k get crd buckets.objectstorage.k8s.io >/dev/null 2>&1; then
  echo "already installed"
else
  # The v0.2.2 kustomization still points at a staging controller image.
  kubectl kustomize "github.com/kubernetes-sigs/container-object-storage-interface?ref=$COSI_REF" |
    sed -E "s#gcr.io/k8s-staging-sig-storage/objectstorage-controller:[^\"' ]+#registry.k8s.io/sig-storage/objectstorage-controller:$COSI_REF#" |
    k apply -f -
fi
k -n container-object-storage-system rollout status deploy/container-object-storage-controller --timeout=180s

step "namespace, binaries volume, loader"
if [[ -n $E2E_STORAGE_CLASS ]]; then
  sed "s|^  accessModes: \[\"ReadWriteOnce\"\]$|&\n  storageClassName: $E2E_STORAGE_CLASS|" test/e2e/manifests/00-base.yaml | k apply -f -
else
  k apply -f test/e2e/manifests/00-base.yaml
fi
k -n $NS wait --for=condition=Ready pod/e2e-loader --timeout=180s
for b in exa-cosi-driver fake-s3ds bucketcheck; do
  k -n $NS exec -i e2e-loader -- sh -c "cat > /bin-e2e/.$b && chmod 0555 /bin-e2e/.$b && mv -f /bin-e2e/.$b /bin-e2e/$b" < "bin/$b"
done

step "root user Secret, fake S3DS, driver (Helm chart)"
if ! k -n $NS get secret tenant-a-root >/dev/null 2>&1; then
  sk=$(head -c 30 /dev/urandom | base64 | tr -d '/+=' | head -c 40)
  k -n $NS create secret generic tenant-a-root --from-literal=accessKey=AKIAE2EROOT000000001 --from-literal=secretKey="$sk"
fi
k apply -f test/e2e/manifests/10-fake-s3ds.yaml
helm template exa-cosi deploy/helm/exa-cosi --namespace $NS -f test/e2e/driver/values-e2e.yaml > test/e2e/driver/chart.yaml
kubectl kustomize test/e2e/driver | k apply -f -
# Restart so pods pick up the new binaries and the fake starts empty.
k -n $NS rollout restart deploy/fake-s3ds deploy/exa-cosi
k -n $NS rollout status deploy/fake-s3ds --timeout=180s
k -n $NS rollout status deploy/exa-cosi --timeout=180s

step "provision: BucketClaim + 2 BucketAccesses"
k apply -f test/e2e/manifests/20-cosi.yaml
k -n $NS wait bucketclaim/e2e-bucket --for=jsonpath='{.status.bucketReady}'=true --timeout=180s
k -n $NS wait bucketaccess/e2e-rw bucketaccess/e2e-ro --for=jsonpath='{.status.accessGranted}'=true --timeout=180s
[[ $(py 'sum(u["user_type"]=="SUB_USER" for u in d["users"])') == 2 ]] || fail "expected 2 sub-users"
[[ $(py 'len(json.loads(d["buckets"][0]["policy"])["Statement"])') == 2 ]] || fail "expected 2 policy statements"
[[ $(py 'd["buckets"][0]["ownership"]') == BucketOwnerEnforced ]] || fail "ownership controls not applied"
[[ $(py 'd["buckets"][0]["quota"]["block_hard"]') == 10G ]] || fail "quota not applied"
echo "ok: bucket, 2 sub-users, 2 statements, ownership, quota"

step "tenant guard (admission policy): a tenant stays on its own classes and buckets"
k apply -f test/e2e/manifests/40-tenant-guard.yaml >/dev/null
as_tenant="--as=system:serviceaccount:$NS:e2e-tenant"
bucket=$(k -n $NS get bucketclaim e2e-bucket -o jsonpath='{.status.bucketName}')
claim() { # name class [existingBucketName]
  printf 'apiVersion: objectstorage.k8s.io/v1alpha1\nkind: BucketClaim\nmetadata: {name: %s, namespace: %s}\nspec:\n  protocols: ["S3"]\n  bucketClassName: %s\n' "$1" "$NS" "$2"
  [[ -n ${3:-} ]] && printf '  existingBucketName: %s\n' "$3"
  return 0
}
# guard WANT DESCRIPTION COMMAND...: WANT is allow or deny (denied by the policy).
guard() {
  local want=$1 desc=$2 out got; shift 2
  out=$("$@" 2>&1) && got=allow || got=deny
  if [[ $got == deny ]] && ! grep -q 'ValidatingAdmissionPolicy' <<<"$out"; then
    fail "$desc: refused, but not by the admission policy: $out"
  fi
  [[ $got == "$want" ]] || fail "$desc: got $got, want $want: $out"
  echo "ok: $desc ($got)"
}
guard allow "own tenant class" bash -c "$(declare -f claim); NS=$NS; claim g1 e2e-other | $KUBECTL create $as_tenant --dry-run=server -f -"
guard deny "another tenant's class" bash -c "$(declare -f claim); NS=$NS; claim g2 acme-exa | $KUBECTL create $as_tenant --dry-run=server -f -"
guard deny "take over an existing Bucket (existingBucketName)" bash -c "$(declare -f claim); NS=$NS; claim g3 e2e-exa $bucket | $KUBECTL create $as_tenant --dry-run=server -f -"
guard deny "change the class of a bound claim" $KUBECTL -n $NS patch bucketclaim e2e-bucket $as_tenant --dry-run=server --type=merge -p '{"spec":{"bucketClassName":"e2e-other"}}'
if k auth whoami -o jsonpath='{.status.userInfo.groups}' 2>/dev/null | grep -q system:masters; then
  guard allow "platform administrator bypass (system:masters)" bash -c "$(declare -f claim); NS=$NS; claim g4 e2e-exa $bucket | $KUBECTL create --dry-run=server -f -"
fi

step "workloads"
k -n $NS delete job e2e-readwrite e2e-readonly --ignore-not-found --wait=true
for mode in readwrite readonly; do
  f=test/e2e/manifests/30-readwrite.yaml; [[ $mode == readonly ]] && f=test/e2e/manifests/31-readonly.yaml
  k apply -f $f
  if ! k -n $NS wait job/e2e-$mode --for=condition=Complete --timeout=120s; then
    k -n $NS logs job/e2e-$mode || true
    fail "workload $mode"
  fi
  k -n $NS logs job/e2e-$mode
done

step "revoke accesses"
k -n $NS delete bucketaccess e2e-ro e2e-rw --timeout=120s
[[ $(py 'sum(u["user_type"]=="SUB_USER" for u in d["users"])') == 0 ]] || fail "sub-users left after revoke"
[[ $(py 'd["buckets"][0].get("policy","")') == "" ]] || fail "policy left after last revoke"
echo "ok: sub-users and policy removed"
k -n $NS logs deploy/exa-cosi -c exa-cosi-driver | grep -q 'serialized across driver processes' ||
  fail "driver did not enable the shared Lease lock"
leases=$(k -n $NS get leases -o name | grep -c exa-cosi-lock- || true)
[[ $leases == 0 ]] || fail "$leases lock Lease(s) left after grants and revokes"
k -n $NS logs deploy/exa-cosi -c exa-cosi-driver | grep -qi 'leases.*forbidden' && fail "driver is not allowed to manage its lock Leases"
echo "ok: shared Lease lock enabled, no lock Lease left"

step "delete claim with a non-empty bucket: must be refused"
bucket=$(py 'd["buckets"][0]["name"]')
k -n $NS delete bucketclaim e2e-bucket --wait=false
sleep 20
k get bucket "$bucket" >/dev/null || fail "Bucket object deleted while S3DS bucket not empty"
[[ $(py 'len(d["buckets"])') == 1 ]] || fail "non-empty bucket was deleted"
k get events -A --field-selector "involvedObject.kind=Bucket,involvedObject.name=$bucket,reason=FailedDeleteBucket" -o name | grep -q . ||
  fail "no FailedDeleteBucket event for $bucket"
echo "ok: deletion refused, bucket kept"

step "empty the bucket: deletion must complete"
echo -n | k create --raw "/api/v1/namespaces/$NS/services/fake-s3ds:9000/proxy/_fake/empty?bucket=$bucket" -f -
for _ in $(seq 1 30); do
  k get bucket "$bucket" >/dev/null 2>&1 || break
  sleep 10
done
k get bucket "$bucket" >/dev/null 2>&1 && fail "Bucket object still present 5 minutes after emptying"
[[ $(py 'len(d["buckets"])') == 0 ]] || fail "S3DS bucket still present"
echo "ok: bucket deleted"

step "cleanup"
k -n $NS delete job e2e-readwrite e2e-readonly --ignore-not-found
k delete -f test/e2e/manifests/40-tenant-guard.yaml --ignore-not-found >/dev/null
k delete -f test/e2e/manifests/20-cosi.yaml --ignore-not-found --wait=false >/dev/null
if $TEARDOWN; then
  kubectl kustomize test/e2e/driver | k delete -f - --ignore-not-found
  k delete namespace $NS --ignore-not-found
fi

printf '\nE2E PASSED\n'
