import os
import pandas as pd
from collections import defaultdict
import re

# === Configuration ===
mesh_folder = "/home/luis/Documents/Uni/24_25/ProjetoInformatico/IoT23/mesh"
output_file = "/home/luis/Documents/Uni/24_25/ProjetoInformatico/Datasets/balanced_output_2.xlsx"
samples_per_label = 50
expected_num_fields = 21  # Your data lines have 21 fields

# === Label Normalization ===
def normalize_label(label):
    return (
        str(label)
        .strip()
        .lower()
        .replace("(empty)", "")
        .replace("-", "")
        .strip()
    )

# === Target Labels (normalized) ===
# raw_target_labels = [
#     "malicious attack",
#     "benign",
#     "malicious c&c",
#     "malicious c&cfiledownload",
#     "malicious c&cheartbeat",
#     "malicious c&cheartbeatattack",
#     "malicious c&cheartbeatfiledownload",
#     "malicious c&cmirai",
#     "malicious c&ctorii",
#     "malicious ddos",
#     "malicious filedownload",
#     "malicious okiru",
#     "malicious okiruattack",
#     "malicious partofahorizontalportscan",
# ]
raw_target_labels = [
    "malicious attack",
    "benign",
    "malicious c&c",
    "malicious c&cfiledownload",
    "malicious c&cheartbeat",
    "malicious c&cheartbeatattack",
    "malicious c&cheartbeatfiledownload",
    "malicious c&cmirai",
    "malicious c&c mirai",  # Added variation
    "malicious c&ctorii",
    "malicious ddos",
    "malicious filedownload",
    "malicious okiru",
    "malicious okiruattack",
    "malicious partofahorizontalportscan",
]
target_labels = set(normalize_label(label) for label in raw_target_labels)

# === State Tracking ===
label_counts = defaultdict(int)
label_data = defaultdict(list)

def is_data_line(line):
    return not line.startswith("#") and line.strip() != ""

def all_labels_complete():
    return all(label_counts[label] >= samples_per_label for label in target_labels)

# === Robust Smart Split ===
def smart_split(line):
    # Split into 21 fields: first 20 by tab, last is the rest of the line
    parts = line.strip().split('\t', expected_num_fields - 1)
    return parts if len(parts) == expected_num_fields else None

# === Main Processing Loop ===
total_files = 0
processed_files = 0

for root, dirs, files in os.walk(mesh_folder):
    for file in files:
        if file == "conn.log.labeled":
            total_files += 1
            file_path = os.path.join(root, file)
            print(f"📂 Processing: {file_path}")
            processed_files += 1

            fields = []  # Reset fields for each file

            # Read and extract field headers
            with open(file_path, "r") as f:
                for line in f:
                    if line.startswith("#fields"):
                        fields = re.split(r'\t+', line.strip().replace("#fields\t", ""))
                        break

            if len(fields) != expected_num_fields:
                print(f"⚠️ Skipping — expected {expected_num_fields} fields but got {len(fields)}.")
                continue

            # Parse data
            with open(file_path, "r") as f:
                for line in f:
                    if is_data_line(line):
                        parts = smart_split(line)
                        if parts is None:
                            continue

                        # The last field contains: tunnel_parents, label, detailed-label
                        last_col = parts[-1].strip()
                        last_fields = re.split(r'\s+', last_col)
                        if len(last_fields) >= 3:
                            label_part = last_fields[-2]
                            detailed_part = last_fields[-1]
                            combined_label = normalize_label(f"{label_part} {detailed_part}")
                        else:
                            combined_label = normalize_label(last_col)

                        label = combined_label

                        if label in target_labels and label_counts[label] < samples_per_label:
                            label_data[label].append(parts)
                            label_counts[label] += 1
                            print(f"✅ Added sample for label: {label} (Count: {label_counts[label]})") # Debugging

                            if all_labels_complete():
                                print("🎉 All labels complete. Exiting file processing.")
                                break
                    if all_labels_complete():
                        print("🎉 All labels complete. Exiting file processing.")
                        break
    if all_labels_complete():
        print("🎉 All labels complete. Exiting directory walking.")
        break

# === Compile Final DataFrame ===
final_data = []
for label in target_labels:
    final_data.extend(label_data[label])

if final_data:
    df = pd.DataFrame(final_data, columns=fields)
    df.to_excel(output_file, index=False)
    print(f"✅ Balanced dataset written to: {output_file}")
else:
    print("❌ No data was collected. Check input label formats or input file consistency.")

print(f"Total files found: {total_files}")
print(f"Processed files: {processed_files}")

for label in target_labels:
    print(f"Label '{label}': {label_counts[label]} samples")