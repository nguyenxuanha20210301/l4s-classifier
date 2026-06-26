#!/usr/bin/env python3
#
# train_tree.py — trains a shallow decision tree on the collected flow features
# and exports it as integer thresholds for in-kernel inference. Reports holdout
# and cross-validated accuracy, prints the learned tree, verifies that the
# integerised tree matches the float tree, and writes the node array used by the
# in-kernel classifier.
#
import json, sys, math
import numpy as np
import pandas as pd
from sklearn.tree import DecisionTreeClassifier, export_text
from sklearn.model_selection import train_test_split, cross_val_score

FEATURES = ["total_bytes", "min_size", "max_size", "sum_iat_ns"]
CSV       = sys.argv[1] if len(sys.argv) > 1 else "data/flows.csv"
OUT       = sys.argv[2] if len(sys.argv) > 2 else "data/tree_params.json"
MAX_DEPTH = int(sys.argv[3]) if len(sys.argv) > 3 else 3

df = pd.read_csv(CSV)
X = df[FEATURES].to_numpy()
y = df["label"].to_numpy()

Xtr, Xte, ytr, yte = train_test_split(X, y, test_size=0.3, stratify=y, random_state=0)
clf = DecisionTreeClassifier(max_depth=MAX_DEPTH, random_state=0).fit(Xtr, ytr)
print(f"test accuracy (30% holdout): {clf.score(Xte, yte):.3f}")
cv = cross_val_score(DecisionTreeClassifier(max_depth=MAX_DEPTH, random_state=0), X, y, cv=5)
print(f"5-fold CV accuracy: mean={cv.mean():.3f} std={cv.std():.3f}")

clf = DecisionTreeClassifier(max_depth=MAX_DEPTH, random_state=0).fit(X, y)
print("\nlearned tree:")
print(export_text(clf, feature_names=FEATURES))

t = clf.tree_
nodes = []
for i in range(t.node_count):
    if t.children_left[i] == t.children_right[i]:
        nodes.append({"feature": -1, "value": int(np.argmax(t.value[i][0]))})
    else:
        nodes.append({
            "feature":   int(t.feature[i]),
            "threshold": int(math.floor(t.threshold[i])),
            "left":      int(t.children_left[i]),
            "right":     int(t.children_right[i]),
        })

def predict_int(nodes, x):
    i = 0
    while nodes[i]["feature"] != -1:
        n = nodes[i]
        i = n["left"] if x[n["feature"]] <= n["threshold"] else n["right"]
    return nodes[i]["value"]

int_pred = np.array([predict_int(nodes, row) for row in X])
print(f"integer-tree accuracy on full data: {(int_pred == y).mean():.3f}  "
      f"(matches float tree: {(int_pred == clf.predict(X)).all()})")

params = {"features": FEATURES, "nodes": nodes}
json.dump(params, open(OUT, "w"), indent=2)
print(f"\nexported {len(nodes)} nodes to {OUT}")
print(json.dumps(params, indent=2))
