"""Reproducible synthetic LAB telemetry, grouped holdout, and model selection.

This measures generalization within the generator, NOT production accuracy.
Ground-truth labels, session IDs, source IPs and signatures never enter features.
"""
import json
import random
import time
from pathlib import Path
import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.tree import DecisionTreeClassifier
from sklearn.model_selection import GroupShuffleSplit
from sklearn.metrics import accuracy_score, classification_report, confusion_matrix, f1_score
from .features import CLASSES, FEATURES, extract, rule_predict

ROOT = Path(__file__).resolve().parents[1]
ART = ROOT / "artifacts"


def generated_sessions(seed=42, campaigns=100):
    rng = random.Random(seed)
    for campaign in range(campaigns):
        for label in CLASSES:
            for replicate in range(3):
                events = []
                def add(kind, **kwargs):
                    events.append(dict(kind=kind, ts=len(events) * rng.uniform(.08, 1.4), **kwargs))
                if label == "normal":
                    for _ in range(rng.randint(1, 10)):
                        add("search", query=rng.choice(["Python", "Network", "SQL guide", "O'Reilly", "select a book", "security", ""]))
                    for _ in range(rng.randint(0, 4)):
                        add("login", success=False)
                    for _ in range(rng.randint(0, 3)):
                        add("login", success=True)
                    for port in rng.sample([8765, 8801, 8802, 8803], rng.randint(0, 3)):
                        add("syn", port=port)
                elif label == "brute_force":
                    for _ in range(rng.randint(4, 18)):
                        add("login", success=False)
                    if rng.random() < .4:
                        add("login", success=True)
                    add("syn", port=8765)
                elif label == "sqli":
                    queries = ["' OR 1=1 --", "' OR 'x'='x' --", "' UNION SELECT 1,'demo',1 --", "' or 2>1 --"]
                    for _ in range(rng.randint(1, 4)):
                        add("search", query=rng.choice(queries))
                    for _ in range(rng.randint(0, 3)):
                        add("search", query=rng.choice(["Python", "Network", "security"]))
                    add("syn", port=8765)
                else:
                    for port in rng.sample(list(range(8800, 8820)), rng.randint(5, 20)):
                        add("syn", port=port)
                    if rng.random() < .3:
                        add("search", query="Python")
                events.sort(key=lambda e:e["ts"])
                yield dict(session_id=f"campaign-{campaign:03}-{label}-{replicate}", campaign=campaign,
                           label=label, events=events, **extract(events))


def metrics(y, predicted):
    y, predicted = np.asarray(y), np.asarray(predicted)
    normal = y == "normal"
    return dict(accuracy=float(accuracy_score(y, predicted)), macro_f1=float(f1_score(y, predicted, average="macro")),
                false_positive_rate=float(np.mean(predicted[normal] != "normal")) if normal.any() else 0,
                confusion_matrix=confusion_matrix(y, predicted, labels=CLASSES).tolist(),
                classes=CLASSES, per_class=classification_report(y, predicted, output_dict=True, zero_division=0))


def train(output=ART):
    output = Path(output); output.mkdir(parents=True, exist_ok=True)
    sessions = list(generated_sessions())
    frame = pd.DataFrame([{k:v for k,v in s.items() if k!="events"} for s in sessions])
    X, y = frame[FEATURES], frame.label
    first = GroupShuffleSplit(n_splits=1, test_size=.2, random_state=42)
    dev, test = next(first.split(X, y, frame.campaign))
    second = GroupShuffleSplit(n_splits=1, test_size=.25, random_state=43)
    tr, va = next(second.split(X.iloc[dev], y.iloc[dev], frame.campaign.iloc[dev]))
    train_idx, val_idx = dev[tr], dev[va]
    train_groups = set(frame.campaign.iloc[train_idx]); val_groups=set(frame.campaign.iloc[val_idx]); test_groups=set(frame.campaign.iloc[test])
    assert not (train_groups & val_groups or train_groups & test_groups or val_groups & test_groups)
    frame["split"]="test"; frame.loc[train_idx,"split"]="train"; frame.loc[val_idx,"split"]="validation"
    frame.to_csv(output / "dataset.csv", index=False)
    with (output/"synthetic_sessions.jsonl").open("w") as f:
        for session in sessions: f.write(json.dumps(session)+"\n")
    models={"DecisionTree":DecisionTreeClassifier(max_depth=6,min_samples_leaf=3,random_state=42,class_weight="balanced"),
            "RandomForest":RandomForestClassifier(n_estimators=120,max_depth=8,min_samples_leaf=2,random_state=42,class_weight="balanced",n_jobs=2)}
    comparisons={}
    for name, model in models.items():
        start=time.perf_counter(); model.fit(X.iloc[train_idx],y.iloc[train_idx]); seconds=time.perf_counter()-start
        comparisons[name]=dict(validation=metrics(y.iloc[val_idx],model.predict(X.iloc[val_idx])),train_seconds=seconds)
    selected=max(comparisons,key=lambda n:(comparisons[n]["validation"]["macro_f1"],-comparisons[n]["validation"]["false_positive_rate"]))
    for name,model in models.items():
        start=time.perf_counter(); pred=model.predict(X.iloc[test]); elapsed=time.perf_counter()-start
        comparisons[name]["test"]=metrics(y.iloc[test],pred)
        comparisons[name]["prediction_ms_per_window"]=1000*elapsed/len(test)
    baseline=metrics(y.iloc[test],[rule_predict(row) for row in X.iloc[test].to_dict("records")])
    model=models[selected]
    bundle=dict(model=model,features=FEATURES,selected=selected,classes=CLASSES)
    joblib.dump(bundle,output/"model.joblib")
    report=dict(dataset_origin="synthetic laboratory event windows",samples=len(frame),seed=42,
                split_counts=frame.split.value_counts().to_dict(),groups_disjoint=True,features=FEATURES,
                selected=selected,selection="validation macro-F1, then lower false-positive rate; test held out",
                models=comparisons,rule_baseline=baseline,
                limitations=["Synthetic telemetry is not a public or production dataset.","Scores measure the generator distribution only.",
                             "Class labels identify scenarios, not verified malicious intent in arbitrary traffic.",
                             "Live blocking uses ML plus rules and secure SQL; its efficacy is not attributable to ML alone."])
    (output/"ml_results.json").write_text(json.dumps(report,indent=2))
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    fig,axes=plt.subplots(1,2,figsize=(12,4.6))
    names=list(comparisons)+["Règles"]
    axes[0].bar(names,[comparisons[n]["test"]["macro_f1"] for n in comparisons]+[baseline["macro_f1"]],color=["#2563eb","#0891b2","#64748b"])
    axes[0].set_ylim(0,1.05); axes[0].set_ylabel("Macro F1 sur le test synthétique")
    cm=np.array(comparisons[selected]["test"]["confusion_matrix"])
    axes[1].imshow(cm,cmap="Blues"); axes[1].set_xticks(range(4),CLASSES,rotation=30,ha="right"); axes[1].set_yticks(range(4),CLASSES)
    for i in range(4):
        for j in range(4): axes[1].text(j,i,str(cm[i,j]),ha="center",va="center",color="white" if cm[i,j]>cm.max()/2 else "black")
    axes[1].set_xlabel("Prédiction"); axes[1].set_ylabel("Scénario réel"); axes[1].set_title(selected)
    fig.tight_layout(); fig.savefig(output/"ml_comparison.png",dpi=160); plt.close(fig)
    return report


if __name__=="__main__": print(json.dumps(train(),indent=2))
