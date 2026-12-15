# Déployer Trimtab from scratch

Trois chemins, du plus rapide au plus complet. Tous partent de zéro, tous sont **durcis par défaut**
(non-root, système de fichiers en lecture seule, aucune capacité Linux, Qdrant jamais exposé,
télémétrie coupée) et tous **refusent d'exposer Trimtab sans OIDC** : sans OIDC, Trimtab fait
confiance à l'en-tête de rôle de chaque requête, ce qui ne convient qu'à un accès local.

| Cas | Pour qui | Prérequis | Dossier |
|---|---|---|---|
| 1. Essai local | Dev ou DevOps qui découvre le projet | Docker | [`compose/`](compose/) |
| 2. Machine distante | PC du réseau local, VM Proxmox, VPS | Ansible sur le poste, SSH + sudo sur la cible (Debian, Ubuntu) | [`ansible/`](ansible/) |
| 3. Cluster Kubernetes | Plateforme existante | Helm 3, Kubernetes ≥ 1.25 | [`helm/trimtab/`](helm/trimtab/) |

## 1. Essai local en une commande

```bash
git clone https://github.com/CloudToDoor/Trimtab-Community.git && cd Trimtab-Community
docker compose -f deploy/compose/compose.yaml up -d --wait
```

Interface : <http://127.0.0.1:7420/> · MCP : `http://127.0.0.1:7420/mcp` · détails dans
[`compose/README.md`](compose/README.md).

## 2. Machine distante avec Ansible

```bash
cd deploy/ansible
cp inventory.example.yml inventory.yml      # adresse de la cible, utilisateur SSH
ansible-galaxy collection install -r requirements.yml
ansible-playbook site.yml
```

Le rôle installe Docker depuis le dépôt officiel (clé vérifiée), déploie la pile, attend la santé,
lance `trimtab doctor` et programme une sauvegarde quotidienne. HTTPS automatique (Caddy +
Let's Encrypt) pour un VPS. Détails dans [`ansible/README.md`](ansible/README.md).

## 3. Cluster Kubernetes avec Helm

```bash
helm install trimtab ./deploy/helm/trimtab -n trimtab --create-namespace
kubectl -n trimtab port-forward svc/trimtab-server 7420:7420
```

Compatible Pod Security `restricted`, NetworkPolicies, PVC, métriques Prometheus. Détails dans
[`helm/trimtab/README.md`](helm/trimtab/README.md).

## Essais

Chaque chemin a son essai de bout en bout, rejoué par la CI à chaque PR (job
« Déploiements from scratch ») et lançable sur un poste avec Docker seul :

```bash
TRIMTAB_TEST_IMAGE=trimtab:local bash deploy/helm/test-chart.sh      # rendus et refus du chart
TRIMTAB_TEST_IMAGE=trimtab:local bash deploy/helm/test-e2e.sh        # k3s neuf, PSA restricted
TRIMTAB_TEST_IMAGE=trimtab:local bash deploy/ansible/tests/run.sh    # cible Debian neuve en SSH
```

(`docker build --target runtime -t trimtab:local .` construit l'image locale.)

## Remerciements

Le chart Helm repose sur le gabarit de chart de **[This-Is-Tobi](https://github.com/this-is-tobi)**,
[`this-is-tobi/helm-charts`](https://github.com/this-is-tobi/helm-charts/tree/main/template) :
helpers, validation au rendu, valeurs durcies et documentation sont son travail, repris fidèlement
(voir [`helm/trimtab/NOTICE`](helm/trimtab/NOTICE)). Rendons à César ce qui est à César : merci Tobi !
