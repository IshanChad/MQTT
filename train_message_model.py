# train_message_model.py
import pandas as pd
from sklearn.model_selection import train_test_split
from sklearn.compose import ColumnTransformer
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import OneHotEncoder
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report, confusion_matrix
import joblib
import json

# --- Configuration ---
IN = "message_features.csv"
MODEL = "ids_message_model.joblib"
FEATS = "ids_message_features.json"

# --- Main Script ---
print(f"Reading data from {IN}...")
df = pd.read_csv(IN)

# --- Data Cleaning and Preparation ---
df = df.dropna(subset=["label"])
df["topic_bucket"] = df["topic"].apply(lambda t: t.split("/", 1)[0] if isinstance(t, str) and "/" in t else t)

label_counts = df['label'].value_counts()
labels_to_remove = label_counts[label_counts < 2].index
if not labels_to_remove.empty:
    print(f"\\n[WARNING] The following classes have too few samples and will be removed: {list(labels_to_remove)}")
    df = df[~df['label'].isin(labels_to_remove)]
    print(f"Dataset now has {len(df)} rows after filtering.")

cat_features = ["topic_bucket"]
num_features = ["payload_len", "is_jsonish", "has_value", "delta_abs", "rate_1s", "rate_5s", "is_sys"]

X = df[cat_features + num_features]
y = df["label"]

print(f"\\nTraining model with {len(cat_features) + len(num_features)} features...")

# --- Model Training ---
X_train, X_test, y_train, y_test = train_test_split(X, y, stratify=y, test_size=0.25, random_state=42)

preprocessor = ColumnTransformer([
    ("onehot", OneHotEncoder(handle_unknown="ignore"), cat_features),
    ("num", "passthrough", num_features)
])

pipe = Pipeline([
    ("preprocessor", preprocessor),
    ("classifier", RandomForestClassifier(
        n_estimators=100,
        max_depth=None,
        class_weight="balanced_subsample",
        random_state=42,
        n_jobs=-1
    ))
])

pipe.fit(X_train, y_train)

# --- Evaluation ---
print("\\n--- Model Evaluation ---")
y_pred = pipe.predict(X_test)

print("Confusion Matrix:")
class_names = pipe.classes_
cm = confusion_matrix(y_test, y_pred, labels=class_names)
cm_df = pd.DataFrame(cm, index=class_names, columns=class_names)
print(cm_df)

print("\\nClassification Report:")
report_str = classification_report(y_test, y_pred, digits=3)
print(report_str)

# --- This is the new section to highlight the specific attack ---
print("\\n--- Special Highlight ---")
report_dict = classification_report(y_test, y_pred, output_dict=True)
if "OversizedPayload" in report_dict:
    oversized_metrics = report_dict["OversizedPayload"]
    print("Performance for 'OversizedPayload':")
    print(f"  - Precision: {oversized_metrics['precision']:.3f}")
    print(f"  - Recall:    {oversized_metrics['recall']:.3f}")
    print(f"  - F1-Score:  {oversized_metrics['f1-score']:.3f}")
else:
    print("NOTE: 'OversizedPayload' was not present in the test set for this run.")


# --- Save Model and Features ---
joblib.dump(pipe, MODEL)
with open(FEATS, "w") as f:
    json.dump({"categorical": cat_features, "numerical": num_features}, f)

print(f"\\n[SUCCESS] Saved trained model to => {MODEL}")