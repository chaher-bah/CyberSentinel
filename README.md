# CyberSentinel — Projet 20

Prototype XDR pédagogique : Python, Suricata réel, Machine Learning, simulation et protection contre la force brute, l'injection SQL et le scan de ports.

## Démarrer

Ouvrir Docker Desktop, attendre que le moteur fonctionne, puis ouvrir PowerShell dans ce dossier (celui qui contient compose.yaml). Python et Suricata sont installés dans le conteneur : aucune installation Python supplémentaire sur Windows n'est nécessaire.

```powershell
docker compose up --build -d
docker compose ps
```

Ouvrir [CyberSentinel](http://127.0.0.1:8501) et [CampusDocs](http://127.0.0.1:8502) dans deux onglets. Le démarrage entraîne le modèle et démarre Suricata. Les essais précédents restent disponibles et aucune campagne ne se lance automatiquement.

## Démonstration en deux onglets

1. Dans CampusDocs, utiliser le compte fictif **etudiant** et le mot de passe **Campus20!**. Rechercher **Python**, lire la fiche, puis choisir **Tout voir**.
2. Sur **Notes du jury**, cliquer sur **Vérifier l’accès**. Le serveur renvoie HTTP 403 en raison du rôle étudiant. Un refus d’autorisation ne constitue pas à lui seul une détection d’attaque.
3. Dans **CampusDocs · En direct**, vérifier les actions et ouvrir le journal pour voir les événements Suricata. La vue se rafraîchit toutes les deux secondes. Les recherches sont journalisées. Tous les navigateurs partagent le relais local 127.0.0.7 et donc le même blocage temporaire. Les journaux du portail sont dans `artifacts/campusdocs`.
4. Dans **Expériences**, sélectionner un scénario et un essai. **Relancer la détection sur la sélection** traite les événements des deux modes avec le modèle actuel et les règles. **Tous** traite les quatre scénarios de cet essai. Les résultats HTTP et les mesures de protection sont historiques.
5. Conserver ensemble `artifacts/experiments.json` et `artifacts/live_events.jsonl`. La relecture associe les événements à leur essai par le champ `stage`. Elle ne contacte aucune cible et ne modifie aucun blocage.

## Comprendre les sorties

1. **Expériences** : comparer monitor et protect. Pour une attaque, successes compte les objectifs atteints par l'attaquant ; pour normal, les essais légitimes réussis.
2. Sélectionner une exécution : force brute → codes HTTP et authenticated ; SQLi → présence puis absence de PRIVATE_LAB_DOCUMENT ; scan → open_ports et ports filtered.
3. **Incidents et réponses** : observer les capteurs et les mesures appliquées. La source fictive 127.0.0.6 enchaîne scan, force brute et SQLi. container_firewall_drop correspond à une commande iptables réellement exécutée dans le conteneur.
4. **Machine Learning** : comparer Decision Tree et Random Forest, F1, faux positifs et matrice. La sélection utilise la validation, pas le test.
5. **Télémétrie** : filtrer sur suricata pour lire les preuves réseau. Une observation SYN seule est une donnée, pas une attaque confirmée.
6. **Guide et livrables** : télécharger le rapport et les données. Les mêmes fichiers sont dans artifacts sur Windows.

## Relancer, vérifier et arrêter

```powershell
# Relancer les 24 essais et la séquence corrélée
docker compose exec -T lab python -m lab.control evaluate
docker compose exec -T lab python -m lab.control wait

# Tests et diagnostic
docker compose exec -T lab python -m unittest discover -s tests -v
docker compose exec -T lab python -m lab.control status
docker compose logs --tail 80

# Arrêter ; les résultats artifacts sont conservés
docker compose down
```

Une seule évaluation peut fonctionner à la fois. Les résultats résument la dernière évaluation terminée ; les événements de la session peuvent inclure plusieurs évaluations identifiées par stage. Start-Lab.ps1 fournit aussi start/status/evaluate/wait/test/stop si votre configuration autorise les scripts ; les commandes Docker suffisent sans changer de politique PowerShell.

## Architecture

```text
Simulations Python → cible Flask / vingt ports TCP
                          ↓                  ↓
                 journaux applicatifs   Suricata sur lo
                          ↓                  ↓
                       moteur Python + EVE JSON
                                  ↓
                    huit variables sur fenêtre de 15 s
                                  ↓
                   ML + règles → alertes → corrélation
                                  ↓
                blocage applicatif / iptables / SQL paramétré
                                  ↓
                     fichiers de preuves → Streamlit
```

La chaîne expérimentale fonctionne dans un conteneur Linux sur un réseau Docker interne. Un second conteneur, sans droits réseau supplémentaires, relaie Streamlit et CampusDocs sur les ports locaux 8501 et 8502 de Windows. La cible expérimentale reste interne. Les simulations utilisent des destinations fixes et des données fictives. NET_RAW permet la capture ; NET_ADMIN permet le filtrage dans ce conteneur. Le pare-feu Windows n'est pas modifié.

Python normalise les données, applique le modèle et des règles de confirmation, regroupe les alertes par source et étape expérimentale, puis déclenche une réponse. La protection est hybride : on ne peut pas attribuer son efficacité à l'IA seule.

## Correspondance avec le cahier des charges

| Exigence | Implémentation / preuve |
|---|---|
| Simulations Python | lab/scenarios.py : dictionnaire limité, SQLi fictive, vingt ports réels |
| Collecte réseau/application | lab/sensor.py, lab/target.py, suricata/lab.rules |
| Dataset et préparation | lab/training.py, lab/features.py, dataset.csv et événements synthétiques JSONL |
| Comparaison IA | Decision Tree / Random Forest ; précision, rappel, F1, faux positifs, matrice, temps |
| Détection et corrélation | lab/engine.py, onglets Incidents et Télémétrie |
| Protection | blocage temporaire de 30 s, limitation des tentatives, SQL paramétré, iptables |
| Évaluation | lab/experiments.py : 24 essais + une séquence corrélée |
| Rapport | artifacts/Rapport_CyberSentinel.html et .md : six parties du cahier des charges |
| PowerPoint | Presentation_CyberSentinel.pptx : moins de 30 diapositives |
| Reproduction | Docker, tests, données, capture PCAP et ce guide |

## Fichiers produits

| Sortie dans artifacts | Contenu |
|---|---|
| summary.json | Résultats compacts avant/après |
| experiments.json | Requêtes, réponses, ports, alertes, délais et vérifications |
| sensor/eve.json | Événements bruts réellement produits par Suricata |
| sensor/lab.pcap | Capture du laboratoire, ouvrable avec Wireshark |
| live_events.jsonl | Événements normalisés cumulés, filtrables par stage |
| predictions.jsonl | Variables, scores et décisions |
| ml_results.json | Métriques, partitions, modèle retenu et limites |
| ml_comparison.png | Comparaison et matrice de confusion |
| dataset.csv | 1 200 fenêtres synthétiques, étiquettes et partitions |
| synthetic_sessions.jsonl | Événements générés à l'origine du dataset |
| model.joblib | Modèle entraîné localement |
| versions.json | Versions réellement utilisées |

Garder le rapport HTML et ml_comparison.png dans le même dossier. Le rapport est imprimable depuis le navigateur. Les anciens run.py/demo.py/simulate.py et le package cybersentinel conservent le premier exercice Flask ; pour le projet complet, utiliser Docker et le package lab.

## Limites scientifiques

Le dataset est synthétique, avec 720 fenêtres d'entraînement, 240 de validation et 240 de test. Les campagnes sont séparées entre partitions ; étiquettes, IP et signatures ne sont pas des variables d'entrée. Le générateur produit des classes faciles à séparer : un score élevé ne prouve pas une détection fiable en production. Les essais réels vérifient la chaîne complète et les protections, sur un périmètre limité.

Les premières connexions d'un scan peuvent réussir avant la réponse. Les règles Suricata à seuil conservent un état temporel, donc leurs nombres d'alertes varient entre répétitions. Le HTTP est en clair, la corrélation est simple et l'effet des règles n'est pas séparé de celui de l'IA. Extensions : captures indépendantes, trafic normal varié, attaques lentes, plusieurs machines et comparaison IA seule / règles seules / hybride.

## Démonstration de soutenance (8–10 minutes)

Présenter l'architecture et les actions en direct dans CampusDocs, puis montrer SQLi et force brute avant/après ; comparer les ports accessibles ; ouvrir une preuve Suricata et l'incident 127.0.0.6 ; expliquer les variables et le modèle ; conclure avec les limites. Chaque membre doit expliquer simulations, modèle, règles et résultats.

## Dépannage

- Docker inaccessible : ouvrir Docker Desktop et vérifier docker info.
- Vérifier que les ports 8501 et 8502 sont disponibles avant le démarrage.
- Message rouge : lire docker compose logs --tail 100 et artifacts/sensor/suricata.log.
- Avertissement ioctl sur lo : certaines fonctions de carte physique ne concernent pas le loopback ; vérifier que Suricata est running et que les événements arrivent.
- Après modification du code : docker compose up --build -d reconstruit et relance le laboratoire.

Sources : [Suricata EVE](https://docs.suricata.io/en/latest/output/eve/eve-json-output.html), [seuils Suricata](https://docs.suricata.io/en/latest/rules/thresholding.html), [GroupShuffleSplit](https://scikit-learn.org/stable/modules/generated/sklearn.model_selection.GroupShuffleSplit.html).
