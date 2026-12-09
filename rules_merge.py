"""Adblock规则清洗：拉取多个规则，合并去重、去除不常用规则"""

import re
import os
import requests
from collections import Counter
from datetime import datetime, timezone

SOURCES = {
    "dns": [
        "https://filters.adtidy.org/android/filters/2_optimized.txt",
        "https://filters.adtidy.org/android/filters/224_optimized.txt",
        "https://raw.githubusercontent.com/damengzhu/banad/main/jiekouAD.txt",
        "https://raw.githubusercontent.com/TG-Twilight/AWAvenue-Ads-Rule/main/AWAvenue-Ads-Rule.txt"
    ],
    "ads": [
        "https://filters.adtidy.org/android/filters/2_optimized.txt",
        "https://filters.adtidy.org/android/filters/224_optimized.txt"
    ],
    "prv": [
        "https://filters.adtidy.org/android/filters/3_optimized.txt",
        "https://filters.adtidy.org/android/filters/118_optimized.txt"
    ]
}

REGDOMAIN_FILE = "regdomains.txt"

OUTPUT_FILES = {
    "dns": "adbdns.txt",
    "ads": "adbads.txt",
    "prv": "adbprv.txt"
}

HEADERS = {
    "dns": [
        "! Title: Adblock Domain",
        "! Description: DNS Filter composed of  AdGuard Base & Chinese & AWAvenue-Ads & damengzhu-ad Filters, removed uncommon rules."
    ],
    "ads": [
        "! Title: Adblock Advert",
        "! Description: Ads Filter composed of AdGuard Base & Chinese Filter, removed uncommon rules."
    ],
    "prv": [
        "! Title: Adblock Privacy",
        "! Description: Privacy Filter composed of AdGuard tracking & EasyPrivacy, removed uncommon rules."
    ]
}

# 纯域名规则 ||domain^
RE_DNS = re.compile(r'^\|\|([A-Za-z0-9*.-]+)\^$')
# 顶级域名
RE_DNS_URL = re.compile(r'^\|\|(?:[A-Za-z0-9.-]+\.)+(?!com\b|net\b|org\b|cn\b)(?:/[^\s\|]*)?')
# 特殊域名
RE_DNS_UCM1 = re.compile(r'^\|\|[a-z]?[*\d]')
RE_DNS_UCM2 = re.compile(r'^\|\|[a-z][-.*\d]')
RE_DNS_UCM3 = re.compile(r'^\|\|[a-z]+\d+[a-z]')
RE_DNS_UCM4 = re.compile(r'^\|\|([a-z]+[.-])+\d+[.-]')
RE_DNS_UCM5 = re.compile(r'^\|\|(xn--|paht|thesac|xxx|zcc)')
RE_DNS_UCM6 = re.compile(r'^\|\|(aj|dt|lm|pi?c|ra|adt|agl|ahp|api|akmh|aoyou|bmcdn|bnds|canser|data|)\d')
# URL规则
RE_URL1 = re.compile(r'^\|?[-=:%&?!@*.\w]')
RE_URL2 = re.compile(r'^/[\d\W_]')
RE_URL3 = re.compile(r'^/.+\/$')
# 修饰规则
RE_NoS = re.compile(r'#|\$')


def fetch_content(url):
    """抓取远程规则文件内容"""
    try:
        resp = requests.get(url, timeout=30)
        resp.raise_for_status()
        return resp.text.splitlines()
    except Exception as e:
        print(f"[WARN] fetch failed: {url} -> {e}")
        return []


def read_local_file(path):
    """读取同目录 regdomains.txt """
    path = path.strip().strip('"').strip("'")
    if not os.path.isfile(path):
        print(f"[WARN] file not found: {path}")
        return []
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            return f.read().splitlines()
    except Exception as e:
        print(f"[WARN] read failed: {path} -> {e}")
        return []


def read_regdomain(path=REGDOMAIN_FILE):
    """读取 regdomains.txt，返回注册域名集合"""
    domains = set()
    for line in read_local_file(path):
        line = line.lower().strip()
        if not line or line.startswith("!") or line.startswith("#"):
            continue
        domain = line
        if domain.startswith("||"):
            domain = domain[2:]
        if domain.endswith("^"):
            domain = domain[:-1]
        domain = domain.lower().strip()
        if not domain:
            continue
        domains.add(extract_registered_domain(domain))
    return domains


def extract_registered_domain(domain):
    """提取注册域名：com.cn / net.cn / org.cn /cn.com 视为公共后缀，其余均取最后两段"""
    parts = domain.split(".")
    if len(parts) >= 3 and ".".join(parts[-2:]) in ("com.cn", "net.cn", "org.cn", "cn.com"):
        return ".".join(parts[-3:])
    if len(parts) >= 2:
        return ".".join(parts[-2:])
    return domain


def count_domain_levels(domain):
    """取域名的层级"""
    return len(domain.split("."))


def filter_dns_rules(lines, regdomain_domains=None):
    """DNS 规则清洗：删除注册域名只出现1次且域名层级≥3的规则"""
    if regdomain_domains is None:
        regdomain_domains = set()

    filtered = set()
    for line in lines:
        line = line.lower().strip()
        if not line:
            continue
        if not RE_DNS.match(line):
            continue
        if RE_DNS_UCM1.match(line) or RE_DNS_UCM2.match(line) or RE_DNS_UCM3.match(line) or RE_DNS_UCM4.match(line) or RE_DNS_UCM5.match(line) or RE_DNS_UCM6.match(line):
            continue         
        filtered.add(line)

    # 统计每个注册域名出现的次数
    reg_counter = Counter()
    for rule in filtered:
        m = RE_DNS.match(rule)
        if not m:
            continue
        domain = m.group(1)
        reg_counter[extract_registered_domain(domain)] += 1

    # 删除：注册域名只出现1次 且 域名层级≥3
    result = set()
    for rule in filtered:
        m = RE_DNS.match(rule)
        if not m:
            result.add(rule)
            continue
        domain = m.group(1)
        reg = extract_registered_domain(domain)
        # 删除注册域名在 regdomains.txt 列表中的对应条目
        if reg in regdomain_domains:
            continue
        if reg_counter[reg] == 1 and count_domain_levels(domain) >= 3:
            continue
        result.add(rule)

    return sorted(result)


def filter_url_rules(lines):
    """ads|prv URL 规则过滤：去除纯域名规则和特殊规则"""
    filtered = set()
    for line in lines:
        line = line.lower().strip()
        if not line:
            continue
        if RE_DNS.match(line) or RE_DNS_UCM1.match(line) or RE_DNS_UCM2.match(line) or RE_DNS_UCM3.match(line) or RE_DNS_UCM4.match(line) or RE_DNS_UCM5.match(line) or RE_DNS_UCM6.match(line):
            continue
        if RE_DNS_URL.match(line):
            continue
        if RE_URL1.match(line) or RE_URL2.match(line) or RE_URL3.match(line) or RE_NoS.search(line):
            continue
        filtered.add(line)
    return sorted(filtered)


def write_file(filename, header_lines, rules):
    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    with open(filename, "w", encoding="utf-8") as f:
        for h in header_lines:
            f.write(f"{h}\n")
        f.write(f"! Last Updated: {timestamp}\n")
        f.write(f"! Total Rules: {len(rules)}\n")
        f.write(f"! Expires: 5 days\n")
        for rule in rules:
            f.write(f"{rule}\n")


def process_dns():
    regdomain_domains = read_regdomain()
    print(f"[DNS] loaded {len(regdomain_domains)} pop domains from {REGDOMAIN_FILE}")

    merged = []
    for url in SOURCES["dns"]:
        merged.extend(fetch_content(url))
    rules = filter_dns_rules(merged, regdomain_domains)
    write_file(OUTPUT_FILES["dns"], HEADERS["dns"], rules)
    print(f"[DNS] wrote {len(rules)} rules -> {OUTPUT_FILES['dns']}")


def process_url():
    for category in ("ads", "prv"):
        merged = []
        for url in SOURCES[category]:
            merged.extend(fetch_content(url))
        rules = filter_url_rules(merged)
        write_file(OUTPUT_FILES[category], HEADERS[category], rules)
        print(f"[{category.upper()}] wrote {len(rules)} rules -> {OUTPUT_FILES[category]}")


def main():
    process_dns()
    process_url()


if __name__ == "__main__":
    main()
