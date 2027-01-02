# Contribuer à Trimtab

Merci pour votre intérêt pour **Trimtab** ! Ce guide présente les règles techniques et juridiques applicables à toute contribution.

---

## Prérequis & environnement 100 % Docker

Aucune installation locale de Rust n'est nécessaire : la compilation, le formatage, le linting et les tests s'exécutent dans le conteneur `trimtab-dev` :

```bash
node --check src/ui/app.js && node --check src/ui/experience.js && node --check crates/trimtab-sync/src/ui/app.js
docker compose --profile dev run --rm trimtab-dev bash -c \
  "cargo fmt --all --check && cargo clippy --workspace --all-targets --locked -- -D warnings && cargo test --workspace --locked"
```

## Normes techniques obligatoires

1. **Qualité Rust stricte** (vérifiée mécaniquement par `Cargo.toml`, `clippy.toml` et `rustfmt.toml`) :
   - `unsafe_code = "forbid"` et `warnings = "deny"` ;
   - interdiction hors `#[cfg(test)]` de `unwrap()`, `expect()`, `panic!()`, `todo!()`, `unimplemented!()`, `dbg!()` et des indexations paniquantes (`&s[..n]`) ;
   - erreurs typées et explicites (`thiserror`).
2. **Sobriété (« matériel contraint »)** :
   - limiter les allocations superflues (emprunts `&str`/`&[T]`, streaming/itérateurs, pas de `.clone()` gratuits) ;
   - requêtes SQLite WAL systématiquement indexées et bornées (`LIMIT`) ;
   - justifier toute nouvelle dépendance Cargo et garder les features lourdes (`onnx-embed`) hors image par défaut.
3. **Sécurité & confidentialité** :
   - zéro secret, token ou donnée personnelle dans Git, les tests ou les logs ;
   - support systématique `<VAR>_FILE` pour tout nouveau secret ;
   - les invariants `human` / `agent` / `viewer` (mode OIDC *fail-closed*, `403` sur mutation pour `viewer`) ne doivent jamais être contournables.
4. **Langue, commits, cohérence documentaire & évals** :
   - commits atomiques en français (`feat(...)`, `fix(...)`, `docs(...)`, `chore(...)`), vérifiés au vert avant ouverture de Pull Request ;
   - maintenir au vert `tests/docs_consistency.rs` (synchronisation lockstep version/badges/manifests) et `tests/retrieval_eval_bench.rs` (`Recall@5 >= 0.90`, `MRR >= 0.85`, zéro fuite `superseded`) ;
   - politique de versionnement sémantique, de dépréciation et de publication en lockstep définie dans [`docs/rfc/RFC-0001-semver-et-releases.md`](docs/rfc/RFC-0001-semver-et-releases.md).

---

## Accord de contribution (CLA — Contributor License Agreement)

Trimtab étant distribué sous **double licence** (**PolyForm Noncommercial 1.0.0** pour l'usage non commercial et **licence commerciale** pour l'usage professionnel, voir [`LICENSE`](LICENSE) et [`COMMERCIAL-LICENSE.md`](COMMERCIAL-LICENSE.md)), **toute soumission de Pull Request ou de correctif implique votre accord avec les termes suivants** :

1. Vous certifiez que votre contribution est votre œuvre originale (ou que vous disposez légalement des droits nécessaires pour la soumettre) et qu'elle n'enfreint aucun droit de tiers.
2. Vous accordez au titulaire des droits du projet (**Thibaut CHOPPY**) une licence perpétuelle, mondiale, non exclusive, irrévocable, libre de redevances et transférable permettant d'utiliser, modifier, reproduire, distribuer et **sous-licencier votre contribution sous la licence PolyForm Noncommercial 1.0.0 ainsi que sous toute licence commerciale ou open source choisie pour Trimtab**.
3. Vous conservez la propriété intellectuelle de votre contribution et restez libre de l'utiliser ailleurs.

Si vous ne souhaitez pas accepter cet accord de contribution, merci de ne pas soumettre de Pull Request (les rapports de bugs et suggestions dans les Issues restent bien entendu les bienvenus).
