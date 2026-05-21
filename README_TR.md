# rsa-ctf-gui

CTF yarışmaları için RSA saldırı aracı. `n`, `e`, `c` değerlerini yapıştır, saldırıları çalıştır.

![Python](https://img.shields.io/badge/Python-3.8%2B-blue?logo=python)
![License](https://img.shields.io/badge/License-MIT-green)
![Platform](https://img.shields.io/badge/Platform-Kali%20Linux%20%7C%20Parrot%20OS-informational)

🇬🇧 [English README](README.md)

---

## Ne yapar?

Tek bir pencereden 16 farklı RSA saldırısı dener. Hangilerini denemek istediğini seçersin ya da hepsini başlatıp Sonuç sekmesini beklersin.

Desteklenen saldırılar:

- `e=1` trivial kontrol
- Küçük `e` / nth root
- Wiener (küçük `d`)
- Fermat (yakın asal çarpanlar)
- 100k'ya kadar trial division
- FactorDB sorgusu
- Pollard p-1 ve Pollard Rho
- Multi-prime RSA (`n = p × q × r × …`)
- Bilinen `d`'den çarpanlama
- Boneh-Durfee (SageMath gerekli)
- Ortak modulus (aynı `n`, iki farklı `(e, c)` çifti)
- Hastad yayın saldırısı (aynı düz metin, `e` alıcı)
- Birden fazla modulus arasında GCD
- Franklin-Reiter ilişkili mesaj saldırısı (`m₂ = a·m₁ + b`)
- RsaCtfTool (50+ ek saldırı)

Girdi formatı decimal, hex (`0x…`), ham hex veya base64 olabilir — araç otomatik algılar.

Bunların yanında bir parametre analizörü var: `n` ve `e` değerlerine bakarak saldırıları çalıştırmadan önce hangilerinin işe yarayabileceğini söylüyor.

---

## Gereksinimler

- Python 3.8+
- PyQt5, pycryptodome, gmpy2, sympy (bkz. `requirements.txt`)
- [RsaCtfTool](https://github.com/RsaCtfTool/RsaCtfTool) — opsiyonel ama şiddetle önerilir
- SageMath — yalnızca Boneh-Durfee için gerekli

---

## Kurulum

```bash
git clone https://github.com/MirlexY/rsa-ctf-gui.git
cd rsa-ctf-gui
chmod +x install.sh
./install.sh
```

Script bağımlılıkları, masaüstü kısayolunu ve isteğe bağlı olarak RsaCtfTool'u kurar. Kali Linux ve Parrot OS'ta test edilmiştir.

Manuel kurulum tercih edersen:

```bash
pip3 install --user -r requirements.txt
python3 rsa_ctf_gui.py
```

---

## Kullanım

```bash
python3 rsa_ctf_gui.py
```

Ya da `.desktop` kısayoluna çift tıkla.

**Temel akış:**
1. **Girdi sekmesi** — `n`, `e`, `c` değerlerini yapıştır. Format önemli değil.
2. **Saldırılar sekmesi** — istersen önce Analiz Et'e bas, sonra Saldırıları Başlat.
3. **Sonuç sekmesi** — bir saldırı başarılıysa çözülen metin burada çıkar.

**Çoklu şifreli metin saldırıları** için Girdi sekmesinin altındaki tabloya ekstra değerler girmek gerekiyor:

| Saldırı | Ne girilmeli |
|---------|-------------|
| Hastad | Her alıcı için farklı `(n, c)` çifti — `e` adet satır |
| Ortak Modulus | Aynı `n`, farklı `e` ve `c` ile 2 satır |
| Ortak Çarpan | Sadece `n` sütununu doldur |
| Franklin-Reiter | FR bölümünde `c₂`, `a`, `b` alanlarını doldur |

Sağ üstteki butonla TR / EN dil değiştirilebilir.

---

## Proje yapısı

```
rsa_ctf_gui.py          ana uygulama
requirements.txt        bağımlılıklar
install.sh              Kali / Parrot kurulum scripti
RSA-CTF-Solver.desktop  masaüstü kısayolu
screenshots/            ekran görüntüleri
README.md               İngilizce README
README_TR.md            bu dosya
LICENSE                 MIT
CONTRIBUTING.md         yeni saldırı ekleme rehberi
.github/                issue şablonları
```

---

## Katkıda bulunmak

[CONTRIBUTING.md](CONTRIBUTING.md) dosyasına bak. Yeni bir saldırı eklemek için ne yazman ve nereye kaydetmen gerektiği adım adım anlatılıyor.

---

## Sorumluluk reddi

Yalnızca CTF yarışmaları, yetkili sızma testleri ve eğitim amaçlı kullanım içindir. Sahip olmadığın sistemlere karşı kullanma.

---

MIT © [MirlexY](https://github.com/MirlexY)
