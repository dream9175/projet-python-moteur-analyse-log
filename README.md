# Moteur d’analyse de logs

**Projet Python ING3** · Ahmet SEZER, Noham SLIMANI et Mateo CAMBON

Nous avons écrit un moteur Python qui lit des journaux ligne par ligne et signale certains événements. Pour la démo, nous avons réparti les échecs de connexion d’Alice sur deux fichiers. À `10:00:18`, elle échoue pour la première fois dans le second fichier et une alerte se déclenche. Le moteur a gardé en mémoire ses deux échecs du premier fichier en suivant le couple `(IP, utilisateur)`.

[Lancer la démo](#lancer-la-démo) · [Suivre l’alerte](#suivre-lalerte) · [Passer à 200 000 lignes](#passer-à-200-000-lignes) · [Rapport du projet (PDF)](docs/rapport.pdf)

## Lancer la démo

Il faut **Python 3.10 ou plus récent**. Avec macOS ou Linux, ouvrez un terminal dans le dossier qui contient `main.py`, puis lancez les commandes suivantes.

```sh
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --no-index -r requirements.txt
python main.py --preview 3
```

<details>
<summary>Commandes pour Windows PowerShell</summary>

Ouvrez PowerShell dans le dossier qui contient `main.py`. Créez et activez un environnement virtuel, puis lancez la démo :

```powershell
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --no-index -r requirements.txt
python main.py
```

Une fois l’environnement activé, `python` utilise automatiquement l’interpréteur de `.venv`. Pour afficher aussi un aperçu dans le terminal, lancez `python main.py --preview 3`.

</details>

Nous ajoutons `--preview 3` dans l’exemple macOS/Linux pour montrer les **trois premiers événements valides après normalisation**. C’est utile pour voir concrètement comment le moteur interprète une ligne, par exemple quand il uniformise le niveau de gravité. Le `3` fixe le nombre d’événements affichés. Sans cette option, on voit le résumé et on obtient les mêmes fichiers de sortie.

Le moteur utilise la bibliothèque standard de Python, ce qui explique pourquoi `requirements.txt` est vide. La démo lit les deux journaux de `data/`. Pour parcourir les résultats, ouvrez `outputs/rapport.html` dans votre navigateur.

Sur cet essai, nous obtenons **24 événements valides, 5 entrées rejetées et 1 ligne vide**, soit 30 lignes lues. Parmi les **11 alertes**, 6 concernent une IP sur liste noire, 3 une série d’échecs de connexion et 2 un événement `CRITICAL`. Une même ligne peut déclencher deux règles. Nous avons regroupé les résultats attendus dans [data/expected.json](data/expected.json).

<details>
<summary>Retrouver un résultat dans les quatre fichiers de sortie</summary>
  
| Dans `outputs/` | Ce qu’on peut y lire |
| --- | --- |
| `rapport.html` | La répartition des événements, deux classements indépendants (utilisateurs et IP) et les premières alertes. |
| `summary.json` | Les compteurs complets, dont `ingestion.rejected_by_reason` pour comprendre les rejets. |
| `alerts.jsonl` | Une alerte par ligne, avec son heure, son type, l’IP et l’utilisateur. |
| `audit.json` | L’inventaire des noms et types de variables présents dans les portées globale et locale du pipeline. Les valeurs sont exclues de l’export. |

Avec `--top`, on choisit combien d’entrées apparaissent dans les classements et combien d’exemples d’alertes sont affichés. Le fichier `alerts.jsonl` contient toujours toutes les alertes. `--strict` arrête la lecture à la première ligne invalide. Les autres options sont listées dans `python main.py --help`.

</details>

## Suivre l’alerte

| Heure (UTC) | Événement pour `alice` depuis `192.0.2.10` | État du détecteur |
| --- | --- | --- |
| `10:00:13` | Connexion réussie | Le compteur repart à zéro. |
| `10:00:14` et `10:00:16` | Deux échecs dans le premier fichier | Deux échecs en cours. |
| `10:00:18` | Troisième échec, dans le second fichier | Une alerte `brute_force` est émise. |
| `10:00:19` | Quatrième échec | La série a déjà été signalée. |

Nous avons aussi placé une connexion réussie de Dave à `10:00:17`. Elle remet son compteur à zéro, tandis que la série d’Alice continue. Pour retrouver les étapes, regardez [la fin du premier journal](data/demo_part1.log#L14-L17), [le début du second](data/demo_part2.log#L1-L5) et [le détecteur](log_engine/analysis.py#L128-L153).

<details>
<summary>Que devient cette alerte si on passe le seuil de 3 à 4 ?</summary>

```sh
python main.py --threshold 4 --output-dir outputs/seuil4
```

Quand on passe le seuil à 4, l’alerte d’Alice qui apparaissait à `10:00:18` passe à **`10:00:19`**. Bob réussit sa connexion après trois échecs, donc sa série ne déclenche plus d’alerte. Au total, on passe de **11 à 10 alertes**. Comparez `outputs/alerts.jsonl` et `outputs/seuil4/alerts.jsonl` pour voir lesquelles ont changé.

</details>

## Passer à 200 000 lignes

```sh
python -m tools.generate_logs --count 200000 --varied --seed 42 --output outputs/large_test.log
python main.py outputs/large_test.log --output-dir outputs/large_test_results --preview 3
```

Pour cet essai, nous avons utilisé `--varied` pour donner plus d’activité à certains comptes, mélanger des lignes JSON et du texte séparé par `|`, et ajouter quelques entrées incorrectes. Le générateur insère aussi deux IP prédéfinies. Le moteur les compare ensuite aux adresses de [data/blacklist.txt](data/blacklist.txt).

Avec la graine `42` et la configuration fournie, nous obtenons **196 723 lignes valides**, **863 vides** et **2 414 rejetées**. Dans `outputs/large_test_results/summary.json`, on retrouve les causes des rejets : 842 lignes de JSON malformé, 794 IP invalides et 778 niveaux de gravité inconnus. Le rapport `outputs/large_test_results/rapport.html` détaille les **40 930 alertes** de l’essai.

<details>
<summary>Lire un flux directement ou mesurer la mémoire</summary>

Avec le tiret `-`, le moteur lit l’entrée standard. On peut ainsi relier le générateur au moteur et traiter les événements à mesure qu’ils arrivent, sans créer de fichier intermédiaire.

```sh
python -m tools.generate_logs --count 10000 --varied --seed 42 | python main.py - --output-dir outputs/flux
```

Pour voir comment la mémoire évolue, nous gardons 32 identités fixes et faisons varier le nombre de lignes. L’outil utilise le générateur régulier et relève le pic des allocations Python avec `tracemalloc`. En mode `file`, il prépare le fichier temporaire avant la mesure. La génération du fichier et l’export des rapports sont exclus du chronométrage.

```sh
python -m tools.measure_memory --source file --sizes 10000 100000 200000 --identities 32 --output outputs/memoire.json
```

Notre moteur lit une ligne à la fois, mais il garde en mémoire les compteurs et les séries d’échecs en cours. La mémoire utilisée dépend donc du nombre d’IP, d’utilisateurs et de couples suivis, ainsi que du seuil d’alerte. On peut limiter le nombre d’identités suivies avec `--max-identities`.

</details>

## Du fichier au rapport

| Étape | Choix d’implémentation | Code |
| --- | --- | --- |
| Lire | `yield` fournit une ligne à la demande. `yield from` enchaîne les sources. | [Ingestion](log_engine/ingestion.py) |
| Valider et normaliser | Chaque événement valide devient un dictionnaire. `filter` et une lambda écartent les rejets, `map` normalise les champs et `match/case` distingue le texte, les dictionnaires et les tuples de connexion. | [Lecture des formats](log_engine/parsing.py) · [Transformations](log_engine/transformation.py) |
| Agréger et détecter | `defaultdict` compte les événements, les `set` d’IP sont comparés à la liste noire en `frozenset`. La détection suit les échecs successifs par couple `(IP, utilisateur)`, dans l’ordre de lecture, sans fenêtre temporelle. | [Analyse](log_engine/analysis.py) |
| Appliquer les règles et auditer | `apply_security_rules(*args, **kwargs)` reçoit les fonctions de règle et leur configuration. Le pipeline transmet ses propres `globals()` et `locals()` au module d’audit. | [Règles](log_engine/security_rules.py) · [Pipeline](log_engine/pipeline.py) · [Audit](log_engine/audit.py) |

Pour vérifier qu’on pouvait ajouter une règle au moteur, nous avons écrit `tools.demo_rules`. En lançant `python -m tools.demo_rules`, on ajoute une règle qui surveille le compte `bob`. La démo produit alors 17 alertes sur les mêmes 30 lignes. [Lire la règle](tools/demo_rules.py)

## Vérifier le projet

Nous installons les outils de vérification dans un environnement séparé. `requirements-dev.txt` fixe les versions de pytest, flake8 et mypy. `setup.cfg` contient leurs réglages. Lancez les commandes depuis la racine du dépôt.

```sh
python3 -m venv .venv-dev
.venv-dev/bin/python -m pip install -r requirements-dev.txt
.venv-dev/bin/python -m tools.check_quality
```

<details>
<summary>Contrôles sous Windows PowerShell</summary>

```powershell
py -3 -m venv .venv-dev
.\.venv-dev\Scripts\python.exe -m pip install -r requirements-dev.txt
.\.venv-dev\Scripts\python.exe -m tools.check_quality
```

Deux tests vérifient le comportement du moteur avec des liens physiques et symboliques. Si Windows refuse leur création (par exemple avec WinError 5 ou 1314), ouvrez PowerShell **en tant qu'administrateur** et relancez les contrôles ci-dessus. La démo fonctionne avec un terminal normal.

</details>

La commande exécute d’abord les tests avec `pytest`, puis contrôle le style avec `flake8` et les types avec `mypy`. Parmi les cas que nous testons : les lignes malformées, les séries d’échecs qui continuent dans un autre fichier et la remise à zéro après une connexion réussie.

[Rapport synthétique (PDF)](docs/rapport.pdf) · [Tests du projet](tests/)
