import pandas as pd
df = pd.read_csv("datasets/firewall_rules_dataset.csv")
malicious = df[df["source_ip_malicious"] == True]
print(malicious[["action", "disabled", "risk_label"]].to_string())