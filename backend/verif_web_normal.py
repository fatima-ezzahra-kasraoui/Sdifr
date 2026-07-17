import pandas as pd
df = pd.read_csv("datasets/firewall_rules_dataset.csv")

# Cas précis de web_normal : trust -> untrust, allow, source/dest any,
# ET service/application non-sensibles (comme ssl/https)
subset = df[
    (df["from_zone"] == "trust") &
    (df["to_zone"] == "untrust") &
    (df["action"] == "allow") &
    (df["source_any"] == 1) &
    (df["destination_any"] == 1) &
    (df["service"].isin(["service-http", "service-https"])) &
    (df["application"].isin(["web-browsing", "ssl", "any"]))
]
print(f"Nombre d'exemples correspondants (service web) : {len(subset)}")
print(subset["risk_label"].value_counts())

print("\n--- Comparaison : mêmes conditions mais service sensible ---")
subset_sensible = df[
    (df["from_zone"] == "trust") &
    (df["to_zone"] == "untrust") &
    (df["action"] == "allow") &
    (df["source_any"] == 1) &
    (df["destination_any"] == 1) &
    (~df["service"].isin(["service-http", "service-https"]))
]
print(f"Nombre d'exemples (service non-web) : {len(subset_sensible)}")
print(subset_sensible["risk_label"].value_counts())