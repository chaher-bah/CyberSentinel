"""Run with Streamlit installed and the original laboratory evidence mounted."""
from streamlit.testing.v1 import AppTest

app=AppTest.from_file("dashboard.py",default_timeout=40).run()
assert not app.exception, app.exception
for i,label in enumerate(app.radio[0].options):
    app.radio[0].set_value(label).run()
    app.button[0].click().run()
    assert not app.exception and not app.error, (app.exception,app.error)
    selected, rows=app.session_state["replay"]
    assert selected[0]==label
    assert len(rows)==(8 if label=="Tous" else 2)
    assert all(row["Prédictions"]>0 for row in rows)
    print(label, [r["Détection"] for r in rows])

for rep in (2,3):
    app.selectbox[0].set_value(rep).run()
    app.button[0].click().run()
    assert not app.error and not app.exception
    selected, rows=app.session_state["replay"]
    assert selected[1]==rep and len(rows)==8
    for row in rows:
        assert row["Détection"]==("Aucune alerte" if row["Scénario"]=="normal" else row["Scénario"])
    print("OK",rep)
