"""French Streamlit dashboard over the actual evidence files."""
import json
from pathlib import Path
import pandas as pd
import streamlit as st
from lab.control import call

ART=Path(__file__).resolve().parent/"artifacts"
st.set_page_config(page_title="CyberSentinel",page_icon="🛡️",layout="wide")
st.title("CyberSentinel")
st.caption("Laboratoire XDR • Python, Suricata et Machine Learning • Projet 20")


def load(name,default=None):
    try:return json.loads((ART/name).read_text())
    except (OSError,json.JSONDecodeError):return default or {}


@st.fragment(run_every="2s")
def dashboard():
    state=load("state.json");status=load("run_status.json");ml=load("ml_results.json");exp=load("experiments.json")
    left,right=st.columns([4,1])
    with left:
        if status.get("running"):st.info("Expériences en cours — "+state.get("stage","initialisation"))
        elif status.get("error"):st.error(status["error"])
        elif status.get("passed"):st.success("Évaluation terminée : tous les contrôles expérimentaux sont validés.")
        else:st.warning("Consulter les critères expérimentaux ci-dessous.")
    with right:
        if st.button("Relancer les expériences",disabled=status.get("running",False),use_container_width=True):
            try:
                code,data=call("/evaluate",{"repeats":3})
                if code!=202:st.error(data)
                else:st.rerun()
            except OSError as e:st.error(str(e))
    cols=st.columns(4)
    for col,title,value in zip(cols,["Capteur Suricata","Événements observés","Alertes Python","Modèle sélectionné"],
                               [state.get("sensor_status","starting"),state.get("event_count",0),state.get("alert_count",0),ml.get("selected","—")]):col.metric(title,value)
    tabs=st.tabs(["Expériences", "Incidents et réponses", "Machine Learning", "Télémétrie", "Guide et livrables"])
    with tabs[0]:
        st.subheader("Avant et après protection")
        st.caption("Monitor : cible vulnérable et alertes. Protect : modèle + règles + corrections SQL + blocage applicatif/réseau.")
        summary=load("summary.json",[])
        if summary:st.dataframe(pd.DataFrame(summary),use_container_width=True,hide_index=True)
        if exp.get("checks"):st.json(exp["checks"])
        st.info("Pour normal, une réussite est souhaitée. Pour une attaque, une réussite signifie que l'objectif du simulateur a été atteint.")
        if exp.get("results"):
            selection=st.selectbox("Voir une exécution",[r["stage"] for r in exp["results"]])
            st.json(next(r for r in exp["results"] if r["stage"]==selection))
    with tabs[1]:
        st.subheader("Corrélation des événements par source et scénario")
        if state.get("incidents"):st.dataframe(pd.DataFrame(state["incidents"]),use_container_width=True,hide_index=True)
        st.subheader("Contre-mesures appliquées")
        if state.get("responses"):st.dataframe(pd.DataFrame(state["responses"]),use_container_width=True,hide_index=True)
        st.caption("Les règles iptables s'appliquent uniquement au conteneur et expirent après 30 secondes. Le pare-feu Windows reste inchangé.")
    with tabs[2]:
        st.warning("Dataset synthétique de laboratoire : les scores ne représentent pas une performance en production.")
        if ml:
            st.write(f"{ml['samples']} fenêtres ; répartition : {ml['split_counts']}")
            rows=[dict(model=n,validation_f1=v["validation"]["macro_f1"],test_f1=v["test"]["macro_f1"],false_positive_rate=v["test"]["false_positive_rate"],prediction_ms=v["prediction_ms_per_window"]) for n,v in ml["models"].items()]
            st.dataframe(pd.DataFrame(rows),use_container_width=True,hide_index=True)
            st.write("Variables utilisées",ml["features"])
            if (ART/"ml_comparison.png").exists():st.image(str(ART/"ml_comparison.png"),use_container_width=True)
    with tabs[3]:
        st.subheader("Événements récents de l'application et de Suricata")
        events=state.get("events",[])
        sensor=st.selectbox("Source de données",["Toutes","suricata","application"])
        if sensor!="Toutes":events=[e for e in events if e.get("sensor")==sensor]
        if events:st.dataframe(pd.DataFrame(events).sort_values("ts",ascending=False),use_container_width=True,hide_index=True)
        with st.expander("Prédictions et variables récentes"):
            if state.get("predictions"):st.dataframe(pd.DataFrame(state["predictions"][-40:]),use_container_width=True,hide_index=True)
    with tabs[4]:
        st.markdown("""1. Attendre la fin de l'évaluation automatique (environ deux minutes).
2. Comparer les réussites entre **monitor** et **protect**.
3. Ouvrir un résultat SQLi, force brute ou scan et lire les preuves.
4. Examiner la source `127.0.0.6` dans les incidents : elle relie les étapes d'une même simulation.
5. Consulter les scores ML, les faux positifs et leurs limites.
6. Télécharger le rapport et les données pour préparer la soutenance.""")
        for name,label,mime in [("Rapport_CyberSentinel.md","Rapport en Markdown","text/markdown"),("Rapport_CyberSentinel.html","Rapport imprimable","text/html"),("dataset.csv","Dataset et partitions","text/csv"),("ml_results.json","Résultats ML","application/json"),("experiments.json","Résultats des attaques","application/json")]:
            path=ART/name
            if path.exists():st.download_button(label,path.read_bytes(),file_name=name,mime=mime,key=name)
        st.caption("Le fichier HTML utilise ml_comparison.png dans le même dossier pour afficher le graphique.")


dashboard()
