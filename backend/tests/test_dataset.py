import pandas as pd
df = pd.read_csv("datasets/firewall_rules_dataset.csv")
print(df["source_ip_malicious"].value_counts())
print(df.groupby("source_ip_malicious")["risk_label"].value_counts())