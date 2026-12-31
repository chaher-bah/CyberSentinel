"""French Streamlit dashboard over the actual evidence files."""
import json
from pathlib import Path
import pandas as pd
import streamlit as st
import time

ART=Path(__file__).resolve().parent/"artifacts"
st.set_page_config(page_title="CyberSentinel",page_icon="🛡️",layout="wide")
st.markdown("""<style>
.block-container{padding-top:3.8rem;max-width:1220px}
.banner{background:#123b34;color:#fff;border-radius:14px;padding:18px 26px;margin-bottom:8px}
.banner b{font:700 30px Georgia;margin-right:24px}
.banner span{color:#c9eddd;display:inline-block;font-size:14px}
</style><div class="banner"><b>CyberSentinel</b><span>Projet 20 &nbsp; / &nbsp; Laboratoire XDR &nbsp; · &nbsp; Python, Suricata et apprentissage automatique</span></div>""",unsafe_allow_html=True)


def load(name,default=None):
    try:return json.loads((ART/name).read_text())
    except (OSError,json.JSONDecodeError):return default or {}


LABELS={"sqli":"Injection SQL", "brute_force":"Force brute", "port_scan":"Scan de ports", "normal":"Trafic normal"}
NOTES={"sqli":"Le document privé apparaît en observation. En protection, la recherche est refusée (403).",
       "brute_force":"401 indique un échec de connexion. Les réponses 429 montrent la limitation des tentatives.",
       "port_scan":"Un port filtré ne répond plus aux tentatives de connexion du simulateur.",
       "normal":"Les requêtes légitimes doivent rester accessibles dans les deux modes."}


@st.fragment(run_every="2s")
def live():
    data=load("campusdocs/state.json")
    left,right=st.columns([3,1])
    left.subheader("CampusDocs · En direct")
    right.link_button("Ouvrir CampusDocs ↗","http://127.0.0.1:8502",use_container_width=True)
    if not data:
        st.info("En attente du portail…")
        return
    events=data["events"]
    names={"login":"Connexion","logout":"Déconnexion","search":"Recherche","document":"Lecture","blocked":"Blocage temporaire"}
    rows=[]
    for e in reversed(events):
        if e["sensor"]!="application":continue
        detail=e.get("query",e.get("title",""))
        if "success" in e:detail+=(" · " if detail else "")+("Autorisée" if e["success"] else "Refusée")
        rows.append({"Heure UTC":time.strftime("%H:%M:%S",time.gmtime(e["ts"])),"Action":names.get(e["kind"],e["kind"]),"Détail":detail})
    last=data["predictions"][-1] if data["predictions"] else {}
    remaining=max(0,int(data["blocks"].get("127.0.0.7",0)-time.time()+0.99))
    status="actif" if data["sensor_status"]=="running" else data["sensor_status"]
    st.caption(f"Suricata {status}   ·   {sum(e['sensor']=='suricata' for e in events)} événements réseau récents   ·   Dernière décision ML + règles — {LABELS.get(last.get('decision'),'—')}   ·   {data['alert_count']} alertes")
    if remaining:st.warning(f"Accès bloqué pour encore {remaining} s")
    if rows:st.dataframe(rows[:3],hide_index=True,use_container_width=True)
    else:st.info("Connectez-vous au portail puis recherchez « Python » pour voir les actions ici.")
    with st.expander("Journal du portail · application et Suricata"):
        st.caption("127.0.0.7 est l’adresse du relais local partagé par les visiteurs du portail.")
        if events:st.dataframe(pd.DataFrame(events[::-1]),hide_index=True,use_container_width=True)
        if last:st.json(last)


def compare(exp):
    st.subheader("Scénarios enregistrés")
    st.caption("Choisissez une trace pour comparer les deux modes. La lecture ne génère aucun trafic.")
    results=exp.get("results",[])
    if not results:
        st.info("Aucune trace disponible dans artifacts/experiments.json.")
        return
    a,b=st.columns([4,1])
    choices={v:k for k,v in LABELS.items()}
    selected=a.radio("Scénario",list(choices)+["Tous"],horizontal=True)
    reps=sorted({r["repetition"] for r in results})
    rep=b.selectbox("Essai",reps)
    keys=[choices[selected]] if selected in choices else list(LABELS)
    selection=(selected,rep,exp.get("run_id"))
    if st.button("Relancer la détection sur la sélection",type="primary"):
        from lab.replay import analyze
        records=[r for r in results if r["attack"] in keys and r["repetition"]==rep]
        try:
            with st.spinner("Analyse des événements enregistrés…"):
                st.session_state.replay=(selection,analyze(ART,records))
        except (OSError,ValueError) as error:
            st.session_state.pop("replay",None)
            st.error(str(error))
    replay=st.session_state.get("replay")
    if replay and replay[0]==selection:
        st.caption("Nouvelle analyse hors ligne par le modèle et les règles. Les réponses HTTP et les blocages ci-dessous proviennent des essais d’origine.")
        translated=[]
        for row in replay[1]:
            item=row.copy()
            for field in ("Scénario","Détection"):
                item[field]=LABELS.get(item[field],item[field])
            item["Mode enregistré"]={"protect":"Protection","monitor":"Observation"}[item["Mode enregistré"]]
            translated.append(item)
        st.dataframe(translated,hide_index=True,use_container_width=True)
    for key in keys:
        pair={r["mode"]:r for r in results if r["attack"]==key and r["repetition"]==rep}
        if len(pair)!=2:
            st.warning("Comparaison incomplète pour "+LABELS[key])
            continue
        with st.container(border=True):
            st.markdown("#### "+LABELS[key])
            for col,mode,title in zip(st.columns(2),["monitor","protect"],["Observation seule","Avec protection"]):
                r=pair[mode]
                with col:
                    if "ports" in r:
                        value=f"{r['open_ports']} / {len(r['ports'])} ports ouverts"
                    else:
                        value="HTTP "+" → ".join(str(q["status"]) for q in r["requests"])
                    st.markdown("**"+title+"**")
                    (st.success if r["success"]==(key=="normal") else st.warning)(value)
                    st.caption(f"{r['alert_count']} alerte(s) Python · {r['suricata_events']} événement(s) Suricata")
            st.write(NOTES[key])
            with st.expander("Détail des deux traces · "+LABELS[key]):
                st.json(pair)
    with st.expander("Bilan de toutes les répétitions"):
        summary=load("summary.json",[])
        if summary:st.dataframe(pd.DataFrame(summary),use_container_width=True,hide_index=True)
        if exp.get("checks"):st.json(exp["checks"])


def dashboard():
    state=load("state.json");ml=load("ml_results.json");exp=load("experiments.json")
    live()
    tabs=st.tabs(["Expériences", "Incidents et réponses", "Machine Learning", "Télémétrie", "Guide et livrables"])
    with tabs[0]:
        compare(exp)
    with tabs[1]:
        st.subheader("Corrélation des événements par source et scénario")
        if not state.get("incidents"):
            st.caption("Incidents et réponses de la dernière évaluation enregistrée")
            if exp.get("correlated_incidents"):st.dataframe(pd.DataFrame(exp["correlated_incidents"]),use_container_width=True,hide_index=True)
        if state.get("incidents"):st.dataframe(pd.DataFrame(state["incidents"]),use_container_width=True,hide_index=True)
        st.subheader("Contre-mesures appliquées")
        if not state.get("responses"):
            actions=[a for r in exp.get("results",[]) for a in r["responses"]]
            if actions:st.dataframe(pd.DataFrame(actions),use_container_width=True,hide_index=True)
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
        if not state.get("events"):state=load("campusdocs/state.json")
        events=state.get("events",[])
        sensor=st.selectbox("Source de données",["Toutes","suricata","application"])
        if sensor!="Toutes":events=[e for e in events if e.get("sensor")==sensor]
        if events:st.dataframe(pd.DataFrame(events).sort_values("ts",ascending=False),use_container_width=True,hide_index=True)
        with st.expander("Prédictions et variables récentes"):
            if state.get("predictions"):st.dataframe(pd.DataFrame(state["predictions"][-40:]),use_container_width=True,hide_index=True)
    with tabs[4]:
        st.markdown("""1. Ouvrir CampusDocs, se connecter et rechercher **Python**. Observer le journal en direct.
2. Choisir un scénario enregistré et comparer les réussites entre **monitor** et **protect**.
3. Ouvrir un résultat SQLi, force brute ou scan et lire les preuves.
4. Examiner la source `127.0.0.6` dans les incidents : elle relie les étapes d'une même simulation.
5. Consulter les scores ML, les faux positifs et leurs limites.
6. Télécharger le rapport et les données pour préparer la soutenance.""")
        for name,label,mime in [("Rapport_CyberSentinel.md","Rapport en Markdown","text/markdown"),("Rapport_CyberSentinel.html","Rapport imprimable","text/html"),("dataset.csv","Dataset et partitions","text/csv"),("ml_results.json","Résultats ML","application/json"),("experiments.json","Résultats des attaques","application/json")]:
            path=ART/name
            if path.exists():st.download_button(label,path.read_bytes(),file_name=name,mime=mime,key=name)
        st.caption("Le fichier HTML utilise ml_comparison.png dans le même dossier pour afficher le graphique.")


dashboard()
