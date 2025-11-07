# train_flow_model.py
import pandas as pd
import joblib
from sklearn.model_selection import train_test_split
from sklearn.ensemble import GradientBoostingClassifier
from sklearn.metrics import classification_report, confusion_matrix
import os
import glob
import numpy as np

# --- Configuration ---
# Set the path to the folder containing your biflow CSV files
DATA_FOLDER = "dataset/biflow_features"
MODEL = "ids_biflow_model.joblib"

# --- Main Script ---
print(f"Reading all CSV files from the '{DATA_FOLDER}' directory...")
all_files = glob.glob(os.path.join(DATA_FOLDER, "*.csv"))

if not all_files:
    print(f"[ERROR] No CSV files found in the '{DATA_FOLDER}' directory. Please check the path.")
    exit()

# Load and combine all CSV files into a single DataFrame
df_list = []
for filename in all_files:
    temp_df = pd.read_csv(filename)
    # Create the label from the filename (e.g., 'biflow_normal.csv' -> 'normal')
    label = os.path.basename(filename).replace('biflow_', '').replace('.csv', '')
    temp_df['label'] = label
    df_list.append(temp_df)

df = pd.concat(df_list, ignore_index=True)
print(f"Successfully combined {len(all_files)} files into a single dataset with {len(df)} rows.")


# --- Data Cleaning and Preparation ---
df = df.dropna(subset=["label"])

# Before splitting, remove classes with only one member
label_counts = df['label'].value_counts()
labels_to_remove = label_counts[label_counts < 2].index

if not labels_to_remove.empty:
    print(f"\n[WARNING] The following classes have too few samples and will be removed: {list(labels_to_remove)}")
    df = df[~df['label'].isin(labels_to_remove)]
    print(f"Dataset now has {len(df)} rows after filtering.")

# Define features
features = [c for c in df.columns if c not in ["label", "sec_ip_src", "ip_src", "ip_dst", "prt_src", "prt_dst"]]
X = df[features].apply(pd.to_numeric, errors='coerce').fillna(0)
y = df["label"]


print(f"\nTraining model with {len(features)} features...")

# --- Model Training ---
Xtr, Xte, ytr, yte = train_test_split(X, y, stratify=y, test_size=0.25, random_state=42)

gb = GradientBoostingClassifier(random_state=42)
gb.fit(Xtr, ytr)

# --- Evaluation ---
print("\n--- Model Evaluation ---")
yp = gb.predict(Xte)

print("Confusion Matrix:")
class_names = gb.classes_
cm = confusion_matrix(yte, yp, labels=class_names)
cm_df = pd.DataFrame(cm, index=class_names, columns=class_names)
print(cm_df)

print("\nClassification Report:")
print(classification_report(yte, yp, digits=3))

# --- Save Model ---
joblib.dump({"model": gb, "features": features}, MODEL)
print(f"\n[SUCCESS] Saved trained model to => {MODEL}")