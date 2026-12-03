"""Generate French evidence report from measured artifacts, never placeholder scores."""
import html
import json
import platform
import subprocess
from pathlib import Path


def build_reports(output):
    output=Path(output)
    ml=json.loads((output/"ml_results.json").read_text()); ex=json.loads((output/"experiments.json").read_text())
    versions={"python":platform.python_version(),"suricata":subprocess.run(["suricata","-V"],capture_output=True,text=True).stdout.strip()}
    from importlib.metadata import version
    versions.update({k:version(k) for k in ["scikit-learn","Flask","streamlit","numpy","pandas"]})
    (output/"versions.json").write_text(json.dumps(versions,indent=2))
    rows=[]
    for mode in ("monitor","protect"):
        for attack in ("normal","brute_force","sqli","port_scan"):
            group=[r for r in ex["results"] if r["mode"]==mode and r["attack"]==attack]
            delay=[r["first_detection_seconds"] for r in group if r["first_detection_seconds"] is not None]
            rows.append(dict(mode=mode,scenario=attack,runs=len(group),successes=sum(r["success"] for r in group),
                             alerts=sum(r["alert_count"] for r in group),suricata_events=sum(r["suricata_events"] for r in group),
                             mean_detection_seconds=sum(delay)/len(delay) if delay else None,
                             mean_open_ports=sum(r.get("open_ports",0) for r in group)/len(group)))
    (output/"summary.json").write_text(json.dumps(rows,indent=2))
    model_rows="\n".join(f"| {name} | {v['validation']['macro_f1']:.3f} | {v['test']['macro_f1']:.3f} | {v['test']['false_positive_rate']:.1%} | {v['prediction_ms_per_window']:.3f} |" for name,v in ml["models"].items())
    live_rows="\n".join(f"| {r['mode']} | {r['scenario']} | {r['successes']}/{r['runs']} | {r['alerts']} | {r['suricata_events']} | {r['mean_open_ports']:.1f} |" for r in rows)
    report=f"""# CyberSentinel — Rapport expérimental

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
Le dataset contient {ml['samples']} fenêtres synthétiques générées à partir d'événements de laboratoire simulés, réparties en quatre classes. Il ne s'agit pas de captures de production ni d'un dataset CIC. Les fichiers synthetic_sessions.jsonl et dataset.csv permettent de retrouver les événements et les variables. Les campagnes sont séparées entre entraînement, validation et test : {ml['split_counts']}. La même fonction extrait les variables à l'entraînement et en ligne. Les étiquettes, les identifiants de campagne, les IP et les signatures Suricata sont exclus des entrées du modèle.

Le choix du modèle utilise uniquement le macro-F1 de validation, puis le taux de fausses alertes en cas d'égalité. Le test est réservé à l'évaluation finale. Modèle retenu : **{ml['selected']}**. Les hyperparamètres sont fixes dans lab/training.py ; aucune optimisation sur le test n'est effectuée.

| Modèle | F1 validation | F1 test | Faux positifs test | ms par fenêtre en lot |
|---|---:|---:|---:|---:|
{model_rows}

Référence à règles : macro-F1 test {ml['rule_baseline']['macro_f1']:.3f}, taux de faux positifs {ml['rule_baseline']['false_positive_rate']:.1%}. Les matrices de confusion et les mesures par classe sont dans ml_results.json. Le temps en lot ne représente pas la latence totale de détection ; les mesures en ligne figurent dans predictions.jsonl.

### Résultats des expériences réelles
Chaque scénario est exécuté {ex['repetitions']} fois par mode. Les échanges HTTP et TCP sont réels et Suricata les capture pendant l'expérience. Pour normal, « réussite » signifie que les requêtes légitimes passent ; pour les attaques, cela signifie que l'objectif du simulateur a été atteint. Une réussite du scan signifie que les vingt ports ont été découverts.

| Mode | Scénario | Réussites | Alertes | Événements Suricata | Ports ouverts moyens |
|---|---|---:|---:|---:|---:|
{live_rows}

Les critères automatiques de validation donnent : {json.dumps(ex['checks'],ensure_ascii=False)}. Les délais de première alerte sont dans summary.json. Le mode protect combine IA, règles et corrections du code : la réduction des attaques ne peut pas être attribuée à l'IA seule.

## 5 Conclusion et limites
Les résultats ci-dessus proviennent des fichiers produits par cette exécution. Les scores du dataset synthétique décrivent la distribution du générateur et ne prouvent pas une généralisation à Internet. Le petit nombre d'expériences ne suffit pas à estimer un taux de faux positifs en production. Les scénarios d'injection et de scan sont volontairement bornés. La capture HTTP est en clair dans le laboratoire ; une généralisation au HTTPS nécessiterait d'autres sources de télémétrie. Le système ne revendique aucune détection garantie des zero-days.

## 6 Perspectives
Ajouter des captures provenant d'un laboratoire indépendant, varier les profils normaux, évaluer des attaques lentes et des variantes non vues, enrichir la corrélation temporelle et séparer la cible, le capteur et le moteur sur plusieurs machines virtuelles. Une ablation IA seule / règles seules / hybride permettra d'isoler l'apport du modèle.

## Reproduction et livrables
Lancer docker compose up --build -d, ouvrir http://127.0.0.1:8501 et attendre la fin de l'évaluation automatique. Pour relancer : docker compose exec -T lab python -m lab.control evaluate. Les résultats sont dans artifacts. Le guide README détaille les commandes, les fichiers et le déroulé de soutenance. Chaque membre doit pouvoir expliquer la simulation, les variables, le choix du modèle et les contre-mesures.

Versions mesurées : {json.dumps(versions,ensure_ascii=False)}.

Sources : documentation Suricata EVE JSON (https://docs.suricata.io/en/latest/output/eve/eve-json-output.html), seuils Suricata (https://docs.suricata.io/en/latest/rules/thresholding.html), GroupShuffleSplit scikit-learn (https://scikit-learn.org/stable/modules/generated/sklearn.model_selection.GroupShuffleSplit.html), prévention SQL OWASP (https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html).
"""
    (output/"Rapport_CyberSentinel.md").write_text(report,encoding="utf-8")
    # Streamlit includes the Markdown library through its dependencies.
    import markdown_it
    rendered=markdown_it.MarkdownIt("commonmark",{"html":False}).enable("table").render(report)
    document="<!doctype html><html lang='fr'><meta charset='utf-8'><title>Rapport CyberSentinel</title><style>body{max-width:980px;margin:48px auto;padding:0 30px;font:16px/1.6 system-ui;color:#182333}h1,h2,h3{line-height:1.2}h2{margin-top:40px}table{border-collapse:collapse;width:100%;font-size:14px}td,th{padding:10px;border:1px solid #ccd3dd;text-align:left}th{background:#edf2f7}img{width:100%}@media print{body{margin:0;font-size:11pt}h2,h3{break-after:avoid}tr{break-inside:avoid}}</style>"+rendered+"<h2>Comparaison et matrice de confusion</h2><img src='ml_comparison.png' alt='Résultats ML mesurés'></html>"
    (output/"Rapport_CyberSentinel.html").write_text(document,encoding="utf-8")
