import pandas as pd

files = [
    "/home/luis/Documents/Uni/24_25/ProjetoInformatico/Real Datasets/CombineAttacksV1.xlsx",
    "/home/luis/Documents/Uni/24_25/ProjetoInformatico/Real Datasets/CombineAttacksV2.xlsx"
]

# Read all files without headers
dfs = [pd.read_excel(f, header=None) for f in files]

# Optional: ensure all have exactly 22 columns
dfs = [df.iloc[:, :22] for df in dfs]

# Combine
combined_df = pd.concat(dfs, ignore_index=True)

# Save to output file, also without headers
combined_df.to_excel(
    "/home/luis/Documents/Uni/24_25/ProjetoInformatico/Real Datasets/output/CombineAttacksV3.xlsx",
    index=False, header=False
)
