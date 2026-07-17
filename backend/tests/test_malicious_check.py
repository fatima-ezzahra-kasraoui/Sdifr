import random
import ipaddress
from threat_intel import is_malicious_ip, SAMPLE_FALLBACK

random.seed(1)

def sample_ip(net_str):
    net = ipaddress.ip_network(net_str, strict=False)
    hosts = list(net.hosts()) if net.num_addresses > 1 else [net.network_address]
    return str(random.choice(hosts[:254])) if hosts else str(net.network_address)

n = 500
hits = 0
for _ in range(n):
    net = random.choice(SAMPLE_FALLBACK)
    ip = sample_ip(net)
    result = is_malicious_ip(ip)
    if result:
        hits += 1

print(f"{hits}/{n} IPs échantillonnées depuis SAMPLE_FALLBACK sont détectées comme malveillantes par is_malicious_ip()")