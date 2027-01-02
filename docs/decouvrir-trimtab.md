# Comprendre Trimtab en 3 minutes

> Pas besoin d'être expert Docker, Rust ou DevOps : cette page explique simplement **ce que fait Trimtab**, **pourquoi il change la façon de coder avec une IA** et **comment il fonctionne au quotidien**.

---

## Le problème que tout le monde rencontre avec les agents IA

Que vous utilisiez **Claude Code, Cursor, Antigravity, Codex, Windsurf** ou un autre agent IA, vous avez sûrement déjà vécu au moins une de ces situations :

- L'IA part dans tous les sens, oublie vos règles au bout de 10 messages et **casse ce qui marchait hier**.
- Elle affirme *« c'est bon, tout marche ! »* sans avoir vraiment lancé les tests ni vérifié le build.
- Elle exécute une commande risquée ou modifie un fichier sensible **sans vous demander votre avis**.
- Sur un projet qui grandit, elle relit les mauvais fichiers, ressort une **vieille note obsolète** ou explose votre quota de tokens.
- Vous perdez le fil entre 3 idées annexes, un bug urgent et la tâche principale.

**Trimtab règle ces 5 problèmes à la source**, sans dépendre du bon vouloir du modèle IA.

---

## Ce que Trimtab fait concrètement (en 4 idées simples)

Sur un navire ou un avion, le *trim tab* (compensateur) est une toute petite surface au bout du gouvernail : un tout petit ajustement suffit à garder le cap sans effort.

Trimtab joue exactement ce rôle pour vos agents IA, en combinant **4 briques légères** dans un seul outil local :

1. **Un tableau de tâches à portes infranchissables**
   Une tâche avance étape par étape (`triage → plan → execution → verification → clos`). Tant que l'agent n'a pas enregistré les **preuves attendues** (plan validé, tests verts, documentation à jour…), Trimtab **refuse mécaniquement** de passer à l'étape suivante.
2. **Des validations humaines non contournables**
   Besoin d'un feu vert avant une suppression, une commande sensible ou une mise en ligne ? L'agent ouvre une **attente bloquante**. Seul un humain peut la valider ou la refuser dans l'interface Web — l'agent ne peut jamais s'auto-valider.
3. **Une vraie carte vivante de votre code et de vos notes**
   Trimtab indexe votre code (9 langages : Rust, TypeScript, JavaScript, Python, Go, C, C++, Java, C#) et vos notes Markdown / **Obsidian**. Avant de toucher un fichier, l'agent peut demander : *« qui appelle cette fonction ? quels tests sont touchés ? quelle décision fait foi aujourd'hui ? »*. Il reçoit **le bon extrait au bon moment**, sans polluer son contexte.
4. **Chez vous, léger et sans enfermement**
   Trimtab tourne en local sur votre machine (ou sur un vieux PC / Raspberry Pi chez vous), sans compte cloud obligatoire, sans CDN, et **fonctionne à 100 % même sans GPU ni clé API payante**.

---

## Ce que Trimtab apporte selon votre profil

| Vous êtes… | Ce que Trimtab vous apporte dès le premier jour |
|---|---|
| **Vibe codeur** | Fini les boucles infinies où l'IA détruit votre projet : vous gardez un tableau clair, les idées annexes partent dans l'**Inbox** sans casser le travail en cours, et l'IA doit prouver que ça compile et que ça passe les tests avant de dire « c'est fini ». |
| **Développeur** | Un graphe AST multi-dépôts (`graph_blast_radius`, `graph_impact`, `graph_bridges`), une recherche hybride code + docs (FTS5/BM25 + Qdrant RRF), des règles projet injectées *Just-In-Time* selon l'étape et le langage, et 53 outils MCP propres. |
| **Étudiant / Projet d'école** | Un cadre pro prêt en 5 minutes (gratuit en usage personnel et académique), un coffre Obsidian pré-structuré, la traçabilité complète des décisions et un graphe visuel 2D/3D idéal pour comprendre une grosse base de code ou préparer une soutenance. |
| **Curieux / Maker / Home-lab** | Un seul outil sobre (~25 Mo binaire, ~15–50 Mo RAM hors Qdrant), hébergeable sur un vieux laptop ou un Raspberry Pi, avec interface Web moderne (PC & mobile) et sauvegardes 1 clic. |

---

## Comment ça fonctionne ensemble ?

```mermaid
flowchart LR
    YOU["Vous\n(Navigateur Web · PC ou Mobile)"] <-->|"Valide les portes,\nattentes et projets"| TT
    AI["Votre Agent IA\n(Claude, Cursor, Antigravity…)"] <-->|"Protocole MCP\n(http://.../mcp)"| TT

    subgraph TT["Trimtab (chez vous · 100 % local)"]
        P["1. Tâches, règles & portes\n(SQLite local)"]
        G["2. Carte du code & notes\n(AST + FTS5 + Qdrant)"]
    end

    CODE["Vos dépôts Git\n(clonés en lecture temporaire)"] --> G
    DOC["Vos notes Markdown / Obsidian\n(optionnel)"] --> G
    LLM["IA locale optionnelle\n(LM Studio / Ollama)\nou mode OFF"] -.->|"Optionnel"| G
```

### Le déroulement d'une tâche typique
1. Vous demandez une fonctionnalité à votre agent IA (comme d'habitude).
2. L'agent crée ou récupère la tâche dans Trimtab et charge le **contexte juste-à-temps** : uniquement les règles utiles à cette étape + les bons morceaux de code et de documentation.
3. Si une décision humaine est nécessaire, vous voyez une notification **en direct** dans l'interface Web (`http://127.0.0.1:7420/`) et vous validez en 1 clic.
4. L'agent exécute, enregistre les preuves (tests, build, vérifications), puis clôture proprement.

---

## À quoi ça ressemble ?

L'interface Web embarquée (zéro compte externe, zéro CDN, thème sombre et clair, utilisable sur téléphone) rassemble tout au même endroit :

- **Vue d'ensemble & Tâches** : le tableau de bord, les validations en attente, les tâches en cours et l'Inbox ([voir les captures dans le README](../README.md#apercu-de-linterface)).
- **Graphe & Vecteurs** : votre projet en carte interactive 2D/3D (communautés, onde d'impact d'une fonction, lien entre votre code et votre documentation).
- **Projets & Setup** : un assistant visuel en 6 étapes pour créer un projet, régler ses règles et copier la configuration MCP en 1 clic — **sans écrire de YAML à la main**.
- **Système** : état de santé, sauvegardes 1 clic et notification discrète lorsqu'une nouvelle version est disponible.

---

## Petit glossaire (en français simple)

| Terme | Ce que ça veut dire en une phrase |
|---|---|
| **MCP** (*Model Context Protocol*) | La « prise standard » qui permet à Claude, Cursor, Antigravity ou Codex de parler directement aux 53 outils de Trimtab. |
| **Porte (*gate*) & Preuve** | Une condition à remplir (ex. *« les tests passent »*) avant que Trimtab autorise une tâche à avancer. |
| **Attente humaine (`user_wait`)** | Une pause officielle demandée par l'agent quand seul un humain doit trancher ou approuver. |
| **Graphe AST** | La carte exacte de votre code (fonctions, classes, imports, qui appelle qui), calculée mécaniquement sans IA. |
| **FTS5 / BM25** | Un moteur de recherche par mots-clés ultra-rapide intégré à SQLite — fonctionne **même sans modèle IA**. |
| **Qdrant** | La base vectorielle (optionnelle pour la recherche par sens) qui complète FTS5 si vous activez des embeddings. |
| **Vault Obsidian** | Un simple dossier de fichiers Markdown (`.md`) contenant vos notes, décisions et docs projet (totalement optionnel). |
| **OIDC** | Le système de connexion sécurisée (ex. Zitadel, Keycloak) utile uniquement si vous partagez Trimtab sur un réseau ou en équipe. |

---

## Étape suivante

- Prêt à l'essayer en 2 minutes sur votre PC ou sur un Raspberry Pi / vieux PC ? 👉 **[Guide d'installation local & maison](installation-locale-et-maison.md)**
- Une question, un blocage, besoin de sauvegarder, mettre à jour ou supprimer ? 👉 **[FAQ, Dépannage & Exploitation](exploitation-faq-depannage.md)**
