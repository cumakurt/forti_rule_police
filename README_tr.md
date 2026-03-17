# forti_rule_police

[![Lisans: AGPL v3](https://img.shields.io/badge/Lisans-AGPL%20v3-blue.svg)](https://www.gnu.org/licenses/agpl-3.0)
[![Python 3.9+](https://img.shields.io/badge/python-3.9+-blue.svg)](https://www.python.org/downloads/)
[![Sürüm](https://img.shields.io/badge/sürüm-1.1.0-blue.svg)](https://github.com/cumakurt/forti_rule_police/releases)

**FortiGate Güvenlik Duvarı Yapılandırma Güvenlik Analiz Aracı**

> 🇬🇧 [For English documentation see README.md](README.md)

FortiGate yapılandırma dosyalarını (`.conf` ve YAML export formatı) otomatik olarak ayrıştıran, tüm güvenlik duvarı kurallarını, bölgeleri ve servisleri kapsamlı şekilde analiz eden ve profesyonel HTML, PDF ve JSON güvenlik raporları üreten kurumsal düzeyde bir Python aracıdır.

---

## Geliştirici

- **Ad:** Cuma KURT
- **E-posta:** [cumakurt@gmail.com](mailto:cumakurt@gmail.com)
- **LinkedIn:** [linkedin.com/in/cuma-kurt-34414917](https://www.linkedin.com/in/cuma-kurt-34414917/)
- **GitHub:** [github.com/cumakurt/forti_rule_police](https://github.com/cumakurt/forti_rule_police)

---

## Özellikler

- **Çift Format Parser** — `.conf` (config/edit/set) ve YAML export formatı desteklenir; format otomatik algılanır
- **FortiOS Parser** — FortiOS 6.x ve 7.x config sözdizimi için tam destek (sertifika, HTML gibi çok satırlı değerler dahil)
- **Risk Skorlama Motoru** — Çarpan metodolojisi ile ağırlıklı skorlama
- **Bölge İzolasyon Analizi** — Bölgeden bölgeye trafik matrisi ve ihlal tespiti
- **İnternet Maruziyeti** — İnternet erişilebilir tüm servisleri ve VIP/DNAT eşlemelerini belirler
- **Hedef IP Analizi** — Belirtilen IP'ler için çift yönlü erişim analizi (`target.txt`)
- **`--only-target` Modu** — Raporları yalnızca hedef IP/subnetlerle eşleşen kurallara filtreler (PCI kapsamı, denetim odaklı)
- **MITRE ATT&CK Eşlemesi** — Bulgular ATT&CK teknikleriyle eşleştirilir
- **HTML Rapor** — Plotly grafikleri ve DataTables ile koyu temalı, etkileşimli SOC tarzı rapor
- **PDF Rapor** — Yönetici özeti ve bulgularla profesyonel, yazdırılabilir A4 rapor
- **Trafik Akış Grafikleri** — NetworkX tabanlı bölge bağlantı analizi

---

## Ekran Görüntüleri

| CLI Analizi | HTML Rapor | Risk Bulguları |
|:---:|:---:|:---:|
| ![CLI Analizi](img/1.png) | ![HTML Rapor](img/2.png) | ![Risk Bulguları](img/3.png) |

| Bölge Matrisi | PDF Rapor | Hedef Analizi |
|:---:|:---:|:---:|
| ![Bölge Matrisi](img/4png) | ![PDF Rapor](img/5.png) | ![Hedef Analizi](img/6.png) |

| Yinelenen Kurallar | Yönetici Özeti |
|:---:|:---:|
| ![Yinelenen Kurallar](img/7.png) | ![Yönetici Özeti](img/8.png) |

---

## Proje Yapısı

```
forti_rule_police/
├── forti_rule_police.py           # CLI giriş noktası (Click + Rich)
├── requirements.txt               # Bağımlılıklar
├── target.txt                     # Çift yönlü analiz için hedef IP'ler
├── img/                           # Dokümantasyon ekran görüntüleri
│
├── config/
│   └── settings.py                # Uygulama sabitleri ve yapılandırma
│
├── models/                        # Veri modelleri (dataclass)
│   ├── policy.py                  # FirewallPolicy
│   ├── zone.py                    # Interface, Zone
│   ├── address.py                 # Address, AddressGroup
│   ├── service.py                 # Service, ServiceGroup, VirtualIP
│   └── risk.py                    # RiskFinding, RiskLevel
│
├── utils/                         # Ortak yardımcılar
│   ├── logger.py                  # Yapılandırılmış JSON logger (SIEM uyumlu)
│   ├── ip_utils.py                # IP/CIDR yardımcıları
│   └── port_utils.py              # Port/servis referans veritabanı
│
├── parser/                        # FortiOS config parser'ları
│   ├── config_parser.py           # Ana FortiOS blok parser
│   ├── policy_parser.py           # Firewall policy çıkarıcı
│   ├── zone_parser.py             # Interface/zone çıkarıcı
│   ├── address_parser.py          # Address nesnesi çıkarıcı
│   ├── service_parser.py          # Service nesnesi çıkarıcı
│   └── nat_parser.py              # VIP/NAT kural çıkarıcı
│
├── analyzer/                      # Analiz motorları
│   ├── risk_analyzer.py           # Risk skorlama motoru
│   ├── zone_analyzer.py           # Bölge izolasyon analizi
│   ├── traffic_flow_analyzer.py   # NetworkX trafik akış grafikleri
│   ├── internet_exposure_analyzer.py  # İnternet maruziyet analizi
│   └── target_analyzer.py         # Hedef IP çift yönlü analizi
│
├── reporter/                      # Rapor üreticileri
│   ├── html_reporter.py           # Jinja2 + Plotly HTML rapor
│   ├── pdf_reporter.py            # ReportLab PDF rapor
│   └── templates/
│       └── report_base.html       # Koyu SOC temalı HTML şablonu
│
└── output/                        # Üretilen raporlar
    └── *.html / *.pdf
```

---

## Kurulum

```bash
git clone https://github.com/cumakurt/forti_rule_police.git
cd forti_rule_police

python3 -m venv venv
source venv/bin/activate      # Linux/macOS
# venv\Scripts\activate       # Windows

pip install -r requirements.txt
```

---

## Kullanım

```bash
# Temel analiz — hem HTML hem PDF
python forti_rule_police.py --config firewall.conf

# Hedef IP analizi ile
python forti_rule_police.py --config firewall.conf --targets target.txt

# Sadece hedef dosyadaki IP/subnetleri içeren kurallar için rapor (--targets zorunlu)
python forti_rule_police.py --config firewall.conf --targets target.txt --only-target

# Özel çıktı dizini
python forti_rule_police.py --config firewall.conf --targets target.txt --output ./reports/

# Sadece HTML
python forti_rule_police.py --config firewall.conf --format html

# Sadece PDF
python forti_rule_police.py --config firewall.conf --format pdf

# Sadece JSON (makine okunabilir, SIEM/API)
python forti_rule_police.py --config firewall.conf --format json

# Tüm formatlar (varsayılan: html + pdf + json)
python forti_rule_police.py --config firewall.conf --format all

# Belirli VDOM (çoklu VDOM ortamları)
python forti_rule_police.py --config firewall.conf --vdom production

# Detaylı loglama
python forti_rule_police.py --config firewall.conf --verbose

# Tam yardım
python forti_rule_police.py --help
```

---

## Hedef IP Analizi (`target.txt`)

`target.txt.example` dosyasını `target.txt` olarak kopyalayıp IP adresleri veya CIDR alt ağları ekleyin — satır başına bir tane. Yorumlar `#` ile başlar.

```txt
# Web Sunucuları
192.168.10.10
192.168.10.11

# Veritabanı Alt Ağı
10.20.30.0/24

# Yönetim Sunucusu
172.16.1.100
```

Analiz aracı her hedef için şunları belirler:
- **Gelen trafik** — bu IP'ye hangi kuralların, nereden, hangi portlar/servisler üzerinden erişime izin verdiği
- **Giden trafik** — bu IP'nin diğer hedeflere erişmesine hangi kuralların izin verdiği
- **İnternet erişilebilirliği** — sunucunun WAN'dan erişilebilir olup olmadığı
- **Yanal hareket riski** — DMZ veya diğer güvenilmeyen bölgelerin bu sunucuya erişip erişemeyeceği

### `--only-target` Modu

`--only-target` parametresi `--targets` ile birlikte kullanıldığında, araç **filtrelenmiş bir rapor** üretir: yalnızca kaynak veya hedef adresi hedef dosyadaki IP/subnetlerle örtüşen güvenlik duvarı kuralları rapora dahil edilir. Tüm bulgular, bölge ihlalleri, maruz servisler, yinelenen kurallar ve trafik akışları bu kurallarla sınırlandırılır.

```bash
python forti_rule_police.py --config firewall.conf --targets target.txt --only-target
```

Belirli sunucular, PCI kapsamı veya denetim hedefleri için odaklanmış güvenlik değerlendirmesi yaparken kullanın.

---

## Risk Skorlama Metodolojisi

```
Risk_Skoru = temel_ağırlık × Σ(çarpanlar)

Temel Ağırlıklar:
  ANY-ANY Kabul:               9.0
  Yönetim İnternet Maruziyeti: 9.5
  İnternet → İç Ağ (UTM yok):  7.0
  DMZ → LAN:                   7.5
  DMZ → Yönetim:               9.0
  Loglama Yok:                 5.0
  Güvensiz Protokol:           4.0

Çarpanlar:
  srcaddr = all:       ×2.0
  dstaddr = all:       ×1.5
  service = ALL:       ×1.8
  logtraffic = kapalı: ×1.4
  UTM Yok (İnternet):  ×1.2

Skor → Seviye:
  0.0 – 2.9   → INFO
  3.0 – 4.9   → LOW
  5.0 – 6.9   → MEDIUM
  7.0 – 8.9   → HIGH
  9.0+        → CRITICAL
```

---

## Yapılan Güvenlik Kontrolleri

| Kontrol | Açıklama |
|---------|----------|
| ANY-ANY kural tespiti | Kısıtlamasız bypass kurallarını yakalar |
| İnternet → Yönetim | Yönetim arayüzü maruziyeti |
| İnternet → İç Ağ | Doğrudan WAN'dan LAN erişimi |
| DMZ → LAN izolasyonu | Bölge izolasyon ihlalleri |
| Loglama yok | Görünürlük boşlukları |
| UTM/IPS yok | Korumasız İnternet trafiği |
| Güvensiz protokoller | Telnet, FTP, HTTP, SNMPv1/v2 |
| VIP/DNAT çözümleme | Gerçek iç IP maruziyet eşlemesi |
| Devre dışı kurallar | Kalıntı saldırı yüzeyi |

---

## MITRE ATT&CK Kapsamı

| Bulgu | Teknik |
|-------|--------|
| İnternet RDP erişimi | T1021.001, T1133 |
| İnternet SSH erişimi | T1021.004, T1133 |
| DMZ → LAN | T1021, T1210 |
| ANY-ANY kural | T1190 |
| Loglama devre dışı | T1562.004 |
| Telnet/FTP kullanımı | T1040 |
| HTTP yönetimi | T1040, T1557 |

---

## Desteklenen FortiOS Sürümleri

- FortiOS 6.x
- FortiOS 7.x (7.4 dahil)
- Çoklu VDOM yapılandırmaları desteklenir

---

## Değişiklik Günlüğü

### v1.1.0 (Mart 2026)

- **`--only-target`** — Raporları yalnızca hedef dosyadaki IP/subnetlerle eşleşen kurallara filtreler; `all`/`any` wildcard'ları hariç tutar
- **WAN algılama düzeltmesi** — `port1`'in varsayılan WAN sayılması kaldırıldı; artık yalnızca config `role` alanı kullanılır
- **`.conf` çok satırlı ayrıştırma** — Sertifikalar, HTML buffer'ları ve diğer çok satırlı tırnaklı değerler doğru ayrıştırılır
- **Parser sağlamlığı** — `.conf` dosyaları ayrıştırılırken shlex fallback uyarıları giderildi

### v1.0.0 (Mart 2026)

- İlk sürüm: risk skorlama, bölge izolasyonu, internet maruziyeti, hedef analizi, HTML/PDF/JSON raporlar

---

## Katkıda Bulunma

Katkılar memnuniyetle karşılanır. Lütfen bir [Issue](https://github.com/cumakurt/forti_rule_police/issues) açın veya Pull Request gönderin. Yönergeler için [CONTRIBUTING.md](CONTRIBUTING.md) dosyasına bakın.

---

## Referanslar

- [FortiGate CLI Referansı — FortiOS 7.4](https://docs.fortinet.com/product/fortigate/7.4)
- [NIST SP 800-41: Güvenlik Duvarı Kılavuzu](https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-41r1.pdf)
- [CIS FortiGate Benchmark](https://www.cisecurity.org/benchmark/fortigate)
- [MITRE ATT&CK Framework](https://attack.mitre.org)
- [SANS Güvenlik Duvarı Kontrol Listesi](https://www.sans.org/score/firewallchecklist)

---

---

## Lisans

Bu proje **GNU Affero Genel Kamu Lisansı v3.0** (AGPL-3.0) altında lisanslanmıştır.  
Detaylar için [LICENSE](LICENSE) dosyasına bakın.

- **Kullanabilir**, değiştirebilir ve dağıtabilirsiniz
- **Ağ hizmeti sunarken** değiştirilmiş sürümlerin kaynak kodunu açıklamak **zorundasınız**
- Lisans ve telif hakkı bildirimlerini **korumanız gerekir**

---

*Sürüm: 1.1.0 | Mart 2026*
