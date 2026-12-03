# CyberSentinel — Rapport expérimental

## 1 Introduction
CyberSentinel est un prototype pédagogique XDR en Python. Il associe les journaux d'une application Flask, la télémétrie réseau réelle de Suricata, un modèle de Machine Learning et des contre-mesures. Le périmètre comprend la force brute, l'injection SQL et le scan de ports.

## 2 Problématique
Comment détecter plusieurs attaques à partir de sources complémentaires et limiter leur effet dans un environnement contrôlé ? Les alertes doivent être reliées à des preuves et les performances mesurées séparément pour la classification et pour la protection.

## 3 Objectifs
Simuler trois attaques par du code Python fonctionnel ; constituer des données documentées ; comparer Decision Tree et Random Forest ; intégrer le modèle retenu ; développer une réponse fonctionnelle ; fournir une démonstration reproductible.

## 4 Architecture et implémentation
Un conteneur Linux contient une cible Flask sur 127.0.0.1:8765, vingt ports TCP de démonstration, Suricata sur l'interface lo, un moteur Python et Streamlit. Un second conteneur sert de relais à destination fixe vers Streamlit ; seul ce tableau de bord est publié sur 127.0.0.1:8501 de l'hôte. Les simulations sont limitées à des destinations et ports fixes. Le réseau Docker d'exécution est interne.

Les sources 127.0.0.2 à 127.0.0.6 représentent uniquement des acteurs fictifs dans le conteneur. Aucun mot de passe réel ni aucune donnée privée n'est utilisé. Les droits NET_RAW et NET_ADMIN permettent respectivement la capture et le filtrage dans ce conteneur ; le pare-feu Windows n'est pas modifié.

### Attaques et contre-mesures
La force brute teste un petit dictionnaire incluant le mot de passe public de démonstration. La protection bloque la source dans l'application. L'injection SQL tente d'obtenir PRIVATE_LAB_DOCUMENT : le mode monitor comporte volontairement une requête vulnérable ; le mode protect utilise des paramètres SQL et le filtrage. Le scan teste vingt ports réellement ouverts ; une règle iptables bloque les connexions suivantes de la source après détection. Les ports déjà découverts restent connus.

### Suricata et corrélation
Suricata produit eve.json avec des observations SYN, des alertes HTTP et des statistiques. Une observation SYN n'est pas à elle seule une preuve d'attaque : Python compte les ports distincts. La règle réseau de connexions répétées observe la fréquence, tandis que l'application connaît les échecs d'authentification. La corrélation regroupe les preuves par source et étape expérimentale. Ce mécanisme simple constitue un prototype, pas un XDR d'entreprise.

### Dataset et modèles
Le dataset contient 1200 fenêtres synthétiques générées à partir d'événements de laboratoire simulés, réparties en quatre classes. Il ne s'agit pas de captures de production ni d'un dataset CIC. Les fichiers synthetic_sessions.jsonl et dataset.csv permettent de retrouver les événements et les variables. Les campagnes sont séparées entre entraînement, validation et test : {'train': 720, 'test': 240, 'validation': 240}. La même fonction extrait les variables à l'entraînement et en ligne. Les étiquettes, les identifiants de campagne, les IP et les signatures Suricata sont exclus des entrées du modèle.

Le choix du modèle utilise uniquement le macro-F1 de validation, puis le taux de fausses alertes en cas d'égalité. Le test est réservé à l'évaluation finale. Modèle retenu : **DecisionTree**. Les hyperparamètres sont fixes dans lab/training.py ; aucune optimisation sur le test n'est effectuée.

| Modèle | F1 validation | F1 test | Faux positifs test | ms par fenêtre en lot |
|---|---:|---:|---:|---:|
| DecisionTree | 1.000 | 0.996 | 1.7% | 0.005 |
| RandomForest | 1.000 | 0.996 | 1.7% | 0.235 |

Référence à règles : macro-F1 test 0.892, taux de faux positifs 3.3%. Les matrices de confusion et les mesures par classe sont dans ml_results.json. Le temps en lot ne représente pas la latence totale de détection ; les mesures en ligne figurent dans predictions.jsonl.

### Résultats des expériences réelles
Chaque scénario est exécuté 3 fois par mode. Les échanges HTTP et TCP sont réels et Suricata les capture pendant l'expérience. Pour normal, « réussite » signifie que les requêtes légitimes passent ; pour les attaques, cela signifie que l'objectif du simulateur a été atteint. Une réussite du scan signifie que les vingt ports ont été découverts.

| Mode | Scénario | Réussites | Alertes | Événements Suricata | Ports ouverts moyens |
|---|---|---:|---:|---:|---:|
| monitor | normal | 3/3 | 0 | 13 | 0.0 |
| monitor | brute_force | 3/3 | 3 | 29 | 0.0 |
| monitor | sqli | 3/3 | 3 | 6 | 0.0 |
| monitor | port_scan | 3/3 | 3 | 61 | 20.0 |
| protect | normal | 3/3 | 0 | 13 | 0.0 |
| protect | brute_force | 0/3 | 3 | 29 | 0.0 |
| protect | sqli | 0/3 | 3 | 6 | 0.0 |
| protect | port_scan | 0/3 | 3 | 61 | 5.0 |

Les critères automatiques de validation donnent : {"monitor_attacks_succeed": true, "protected_attacks_contained": true, "legitimate_requests_pass": true, "real_suricata_telemetry": true, "firewall_response_executed": true, "no_response_errors": true, "correlated_network_and_application": true, "three_threats_in_correlated_incident": true, "no_capture_packet_drops": true}. Les délais de première alerte sont dans summary.json. Le mode protect combine IA, règles et corrections du code : la réduction des attaques ne peut pas être attribuée à l'IA seule.

## 5 Conclusion et limites
Les résultats ci-dessus proviennent des fichiers produits par cette exécution. Les scores du dataset synthétique décrivent la distribution du générateur et ne prouvent pas une généralisation à Internet. Le petit nombre d'expériences ne suffit pas à estimer un taux de faux positifs en production. Les scénarios d'injection et de scan sont volontairement bornés. La capture HTTP est en clair dans le laboratoire ; une généralisation au HTTPS nécessiterait d'autres sources de télémétrie. Le système ne revendique aucune détection garantie des zero-days.

## 6 Perspectives
Ajouter des captures provenant d'un laboratoire indépendant, varier les profils normaux, évaluer des attaques lentes et des variantes non vues, enrichir la corrélation temporelle et séparer la cible, le capteur et le moteur sur plusieurs machines virtuelles. Une ablation IA seule / règles seules / hybride permettra d'isoler l'apport du modèle.

## Reproduction et livrables
Lancer docker compose up --build -d, ouvrir http://127.0.0.1:8501 et attendre la fin de l'évaluation automatique. Pour relancer : docker compose exec -T lab python -m lab.control evaluate. Les résultats sont dans artifacts. Le guide README détaille les commandes, les fichiers et le déroulé de soutenance. Chaque membre doit pouvoir expliquer la simulation, les variables, le choix du modèle et les contre-mesures.

Versions mesurées : {"python": "3.12.16", "suricata": "This is Suricata version 7.0.10 RELEASE", "scikit-learn": "1.5.2", "Flask": "3.0.3", "streamlit": "1.41.1", "numpy": "2.1.3", "pandas": "2.2.3"}.

Sources : documentation Suricata EVE JSON (https://docs.suricata.io/en/latest/output/eve/eve-json-output.html), seuils Suricata (https://docs.suricata.io/en/latest/rules/thresholding.html), GroupShuffleSplit scikit-learn (https://scikit-learn.org/stable/modules/generated/sklearn.model_selection.GroupShuffleSplit.html), prévention SQL OWASP (https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html).
