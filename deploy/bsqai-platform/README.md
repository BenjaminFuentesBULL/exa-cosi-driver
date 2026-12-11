# Driver COSI DDN EXAScaler S3DS sur une plateforme BullSequana AI

Ce dossier installe le driver COSI DDN (`exa.cosi.ddn.com`) sur une plateforme
BSQ AI déjà en place, puis vérifie qu'un tenant obtient un bucket S3DS et des
clés qui fonctionnent. L'installation se fait avec Helm, dans son propre
namespace `exa-cosi`, à côté de ce qu'ArgoCD gère. Elle ne touche pas aux
applications ArgoCD.

| Fichier | Rôle |
|---|---|
| `chart/exa-cosi-0.1.0-rc.4.tgz` | Chart Helm du driver (deployment driver + sidecar COSI, RBAC, tenant guard) |
| `values-bsqai.yaml` | Valeurs adaptées à BSQ AI (label tenant `bsqai.io/tenant-id`) |
| `01-root-user-secret.yaml` | Clés du root user S3DS de la plateforme (à remplir) |
| `02-classes.yaml` | BucketClass `acme-shared`, BucketAccessClasses `exa-readwrite` et `exa-readonly` |
| `03-smoke-test.yaml` | Bucket + accès + Job de test dans `tenant-acme` |

## Prérequis

- Kubernetes 1.30 ou plus (ValidatingAdmissionPolicy).
- Controller COSI v0.2.2 et ses CRDs. Ils sont déjà présents sur la
  plateforme (namespace `container-object-storage-system`).
- De l'administrateur S3DS :
  - un root user dédié à la plateforme, avec ses clés (access key, secret key),
    son fsuid et son `user_bucket_path` ;
  - l'endpoint S3 (ex. `https://s3.exemple`), l'endpoint de management
    (`https://<nœud>:8088`) et le nom de région ;
  - la CA des certificats S3DS, si elle est privée.
- Réseau : le pod du driver (namespace `exa-cosi`) doit joindre l'API de
  management (TCP 8088). Les workloads des tenants doivent joindre l'endpoint S3
  (TCP 443).

## 1. Image du driver

L'image n'est pas encore publiée sur `quay.io/ddn`. Il faut la construire depuis
le dépôt (multi-arch amd64/arm64) et la pousser dans un registry que le cluster
peut lire :

```sh
git clone https://github.com/DDNStorage/exa-cosi-driver && cd exa-cosi-driver
git checkout v0.1.0-rc.4   # ou la branche dev
make push IMAGE=<REGISTRY>/exascaler-cosi-driver VERSION=v0.1.0-rc.4
```

Reporter ensuite `<REGISTRY>` dans `values-bsqai.yaml` (`image.repository`).
Si la plateforme ne sort pas sur `registry.k8s.io`, mettre aussi le sidecar
`objectstorage-sidecar:v0.2.2` dans le registry miroir et changer
`sidecar.image.repository`.

## 2. Nettoyer l'installation de test e2e (cluster de dev seulement)

Le cluster de dev porte encore une installation de test du driver, posée sans
Helm : namespace `exa-cosi-e2e` (driver + faux S3DS) et objets cluster
`exa-cosi`. Ils portent les mêmes noms que ceux du chart, donc `helm install`
échouera tant qu'ils existent. Ils servent aussi le même nom de driver.

```sh
kubectl delete namespace exa-cosi-e2e
kubectl delete clusterrolebinding exa-cosi
kubectl delete clusterrole exa-cosi
kubectl delete validatingadmissionpolicybinding exa-cosi-bucketclaims
kubectl delete validatingadmissionpolicy exa-cosi-bucketclaims
```

Sur une plateforme où le driver n'a jamais été installé, sauter cette étape.

## 3. Installer le driver

```sh
kubectl create namespace exa-cosi
# remplir 01-root-user-secret.yaml, puis :
kubectl apply -f 01-root-user-secret.yaml

helm install exa-cosi chart/exa-cosi-0.1.0-rc.4.tgz \
  -n exa-cosi -f values-bsqai.yaml

kubectl -n exa-cosi rollout status deploy/exa-cosi
kubectl -n exa-cosi logs deploy/exa-cosi -c exa-cosi-driver
```

Les deux conteneurs (driver et sidecar) doivent être `Running`.

## 4. Déclarer les classes

Remplir les `<...>` de `02-classes.yaml` (endpoints, région), puis :

```sh
kubectl apply -f 02-classes.yaml
kubectl get bucketclass,bucketaccessclass
```

**Règle de nommage (tenant guard).** Un namespace labellé
`bsqai.io/tenant-id=<tenant>` ne peut créer de BucketClaim que sur une
BucketClass nommée `<tenant>-...`. Il ne peut pas non plus utiliser
`spec.existingBucketName`. `tenant-acme` (tenant `acme`) utilise donc
`acme-shared`. Pour un autre tenant, dupliquer la BucketClass en la renommant.

## 5. Tester

Remplir `<S3DS_CIDR>` dans `03-smoke-test.yaml`. Le namespace tenant a une
NetworkPolicy de type default-deny, et le fichier ouvre le DNS et S3DS au seul
pod de test. Ensuite :

```sh
kubectl apply -f 03-smoke-test.yaml
kubectl -n tenant-acme get bucketclaim,bucketaccess exa-cosi-smoke
kubectl -n tenant-acme logs job/exa-cosi-smoke -f      # attendu : SMOKE TEST OK
```

Le BucketClaim doit passer `bucketReady: true` et le BucketAccess
`accessGranted: true`. Le Secret `exa-cosi-smoke-creds` contient une seule clé,
`BucketInfo`, un JSON avec l'endpoint, la région et des clés propres à cet
accès (un sous-utilisateur S3DS créé par le driver).

Contrôle du guard, qui doit être refusé :

```sh
kubectl -n tenant-acme create -f - <<'EOF'
apiVersion: objectstorage.k8s.io/v1alpha1
kind: BucketClaim
metadata: { name: guard-check }
spec: { bucketClassName: autre-tenant-shared, protocols: [S3] }
EOF
```

Nettoyage du test (le bucket est supprimé car il est vide) :

```sh
kubectl delete -f 03-smoke-test.yaml
```

## Cohabitation avec le driver RustFS

Les deux drivers peuvent tourner en même temps. Chaque classe vise un seul
driver par `driverName`, et le controller COSI est partagé. Les buckets créés
par RustFS restent liés à RustFS : pas de migration possible, il faut de
nouveaux BucketClaims sur les classes DDN.

Le tenant guard ne regarde pas le driver. Dans un namespace tenant, un
BucketClaim RustFS doit donc lui aussi viser une classe `<tenant>-...`, sinon il
est refusé. Pendant la phase de comparaison, on peut mettre
`admissionPolicy.validationActions: ["Warn", "Audit"]` pour observer sans
bloquer.

## Intégration au générateur de la plateforme (plus tard)

Avec `[object_storage] provisioning = "cosi"`, le générateur BSQ AI crée une
BucketClass et une BucketAccessClass uniques nommées `bsqai-tenant`. Pour le
driver DDN, deux points sont à régler avant de passer par ce chemin :

- **Le nom `bsqai-tenant` ne suit pas la règle `<tenant>-...` du guard.** Il
  faudra soit une classe par tenant, soit adapter le guard.
- **Les paramètres du driver** (`s3Endpoint`, `mgmtEndpoint`, `region`,
  `rootUserSecretName`, `rootUserSecretNamespace`) doivent passer par
  `bucket_class_parameters`. Le driver refuse tout paramètre inconnu, donc
  `access_class_parameters` ne doit contenir que `accessMode=...`.

## Désinstaller

```sh
kubectl delete -f 03-smoke-test.yaml --ignore-not-found
# supprimer d'abord tous les BucketClaims qui utilisent les classes DDN
kubectl delete -f 02-classes.yaml
helm uninstall exa-cosi -n exa-cosi
kubectl delete namespace exa-cosi
```

Les buckets S3DS en `deletionPolicy: Retain`, ou non vides, restent sur S3DS.
Les supprimer côté S3DS si besoin.
