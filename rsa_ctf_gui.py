#!/usr/bin/env python3
"""RSA CTF Solver v2 — Comprehensive RSA Attack Tool
GitHub: https://github.com/MirlexY/rsa-ctf-gui
License: MIT
"""

import sys, os, subprocess, json, re, base64
from math import gcd, isqrt
from pathlib import Path
import urllib.request
import gmpy2
from sympy import isprime
from Crypto.PublicKey import RSA
from PyQt5.QtWidgets import *
from PyQt5.QtCore import *
from PyQt5.QtGui import *

VERSION = "2.0.0"

RSACTFTOOL_SEARCH_PATHS = [
    str(Path.home() / ".local" / "bin" / "RsaCtfTool"),
    "/usr/local/bin/RsaCtfTool",
    "/usr/bin/RsaCtfTool",
    str(Path.home() / "RsaCtfTool" / "RsaCtfTool.py"),
    str(Path.home() / "tools" / "RsaCtfTool" / "RsaCtfTool.py"),
]

def _find_rsactftool():
    for p in RSACTFTOOL_SEARCH_PATHS:
        if os.path.exists(p):
            return p
    return None

RSACTFTOOL_BIN = _find_rsactftool()

# ─── Internationalisation ────────────────────────────────────────────

CURRENT_LANG = 'tr'

I18N = {
    'tr': {
        'window_title':        "RSA CTF Çözücü v2",
        'header':              "🔐  RSA CTF Çözücü v2",
        'lang_toggle':         "🌐 EN",
        'tab_input':           "📥  Girdi",
        'tab_attacks':         "⚔️  Saldırılar",
        'tab_results':         "📊  Sonuç",
        'grp_format':          "Sayı Formatı",
        'fmt_auto':            "🔍 Otomatik Algıla (önerilen)",
        'fmt_dec':             "Decimal",
        'fmt_hex':             "Hexadecimal",
        'grp_params':          "RSA Parametreleri",
        'lbl_n':               "n  (Modulus):",
        'lbl_e':               "e  (Genel üs):",
        'lbl_d':               "d  (Özel üs — opsiyonel):",
        'lbl_c':               "c  (Şifreli metin):",
        'ph_n':                "Modulus n değerini buraya yapıştırın… (decimal, hex veya base64)",
        'ph_e':                "65537",
        'ph_d':                "Bilinmiyorsa boş bırakın",
        'ph_c':                "Şifreli metin c değerini buraya yapıştırın…",
        'grp_files':           "Dosya Yükleme",
        'btn_pem':             "🔑 PEM / Key Dosyası Yükle",
        'btn_ct':              "📄 Şifreli Metin Dosyası Yükle",
        'lbl_pem_none':        "PEM seçilmedi",
        'lbl_ct_none':         "Dosya seçilmedi",
        'grp_extra':           "Hastad / Ortak Modulus / Ortak Çarpan — Ek (n, e, c) Çiftleri",
        'extra_info':          "• Hastad: e adet satır ekle (e=3 ise 3 satır)\n"
                               "• Ortak Modulus: 2 satır, farklı e ve c\n"
                               "• Ortak Çarpan: sadece n sütununu doldur",
        'btn_add_row':         "+ Satır Ekle",
        'btn_del_row':         "– Satır Sil",
        'grp_fr':              "Franklin-Reiter — İlişkili Mesaj (m₂ = a×m₁ + b)",
        'lbl_fr_c2':           "c₂ (ikinci şifreli metin):",
        'ph_fr_c2':            "İkinci ciphertext değeri",
        'lbl_fr_a':            "a (çarpan, varsayılan=1):",
        'lbl_fr_b':            "b (sabit, varsayılan=0):",
        'fr_info':             "c₁ için ana alandaki c değeri kullanılır. m₂ = a×m₁ + b ilişkisi varsa çalışır.",
        'grp_analysis':        "🔍 Parametre Analizi",
        'analysis_ph':         "Parametreleri girdikten sonra analiz yaptırın.",
        'btn_analyze':         "🔍 Analiz Et — Hangi saldırıyı denemeliyim?",
        'grp_attacks':         "Saldırı Türleri",
        'btn_select_all':      "Tümünü Seç",
        'btn_deselect':        "Temizle",
        'btn_start':           "🚀  SALDIRILARI BAŞLAT",
        'btn_stop':            "⏹  Durdur",
        'lbl_view':            "Görünüm:",
        'view_simple':         "Basit",
        'view_detail':         "Detaylı Rapor",
        'ph_results':          "Saldırı sonuçları burada görünecek…",
        'btn_copy':            "📋 Kopyala",
        'btn_export':          "💾 Dışa Aktar",
        'btn_clear_r':         "🗑️ Temizle",
        'status_ready':        "Hazır",
        'status_copied':       "Kopyalandı",
        'status_stopping':     "Durduruluyor…",
        'msg_no_n':            "n değeri boş olamaz",
        'msg_no_e':            "e değeri boş olamaz",
        'msg_n_e_req':         "n ve e girilmeli",
        'msg_select_atk':      "En az bir saldırı seçin!",
        'msg_pem_err':         "PEM yüklenemedi: {}",
        'msg_file_err':        "Dosya yüklenemedi: {}",
        'msg_input_err':       "Girdi Hatası",
        'msg_warning':         "Uyarı",
        'msg_error':           "Hata",
        'dlg_pem':             "PEM Dosyası Seç",
        'dlg_ct':              "Şifreli Metin Dosyası Seç",
        'dlg_export':          "Sonuçları Kaydet",
        'export_default':      "rsa_ctf_results.txt",
        'prog_running':        "{} çalışıyor…",
        'prog_ok':             "{}: başarılı ✅",
        'prog_fail':           "{}: başarısız ❌",
        'fin_ok':              "Tamamlandı — {} başarılı",
        'fin_fail':            "Tamamlandı — sonuç bulunamadı",
        'badge_ok':            "✅ {} saldırı başarılı!",
        'badge_fail':          "❌ Başarılı sonuç yok",
        'html_title':          "RSA Çözüm Sonuçları",
        'html_dtitle':         "RSA CTF — Detaylı Rapor",
        'html_method':         "Yöntem",
        'html_decoded':        "Çözülen Metin",
        'html_msg_int':        "Mesaj (int)",
        'html_msg_hex':        "Mesaj (hex)",
        'html_factors':        "Çarpanlar",
        'html_found':          "Bulunanlar",
        'html_status':         "Durum",
        'html_ok':             "Başarılı",
        'html_fail_lbl':       "Başarısız",
        'html_no_result':      "❌ Hiçbir saldırı başarılı olmadı.",
        'html_tips':           ("<li>🔍 Önce <b>Analiz Et</b> butonunu deneyin</li>"
                                "<li>FactorDB ve RsaCtfTool her zaman seçili olsun</li>"
                                "<li>Hastad / FR / Ortak Modulus için ek değerler girilmeli</li>"),
        'analysis_err':        "Analiz hatası: {}",
        'analysis_none':       "Analiz sonucu yok.",
        'rsactftool_missing':  ("⚠️ RsaCtfTool bulunamadı — kurulum için README'ye bakın"),
        'rsactftool_found':    "✅ RsaCtfTool: {}",
        'n_bits':              "n büyüklüğü: {} bit — {}",
        'n_strong':            "güçlü",
        'n_medium':            "orta",
        'n_weak':              "⚠️ zayıf (<1024 bit)",
    },
    'en': {
        'window_title':        "RSA CTF Solver v2",
        'header':              "🔐  RSA CTF Solver v2",
        'lang_toggle':         "🌐 TR",
        'tab_input':           "📥  Input",
        'tab_attacks':         "⚔️  Attacks",
        'tab_results':         "📊  Results",
        'grp_format':          "Number Format",
        'fmt_auto':            "🔍 Auto Detect (recommended)",
        'fmt_dec':             "Decimal",
        'fmt_hex':             "Hexadecimal",
        'grp_params':          "RSA Parameters",
        'lbl_n':               "n  (Modulus):",
        'lbl_e':               "e  (Public exponent):",
        'lbl_d':               "d  (Private exponent — optional):",
        'lbl_c':               "c  (Ciphertext):",
        'ph_n':                "Paste modulus n here… (decimal, hex or base64)",
        'ph_e':                "65537",
        'ph_d':                "Leave empty if unknown",
        'ph_c':                "Paste ciphertext c here…",
        'grp_files':           "File Upload",
        'btn_pem':             "🔑 Load PEM / Key File",
        'btn_ct':              "📄 Load Ciphertext File",
        'lbl_pem_none':        "No PEM selected",
        'lbl_ct_none':         "No file selected",
        'grp_extra':           "Hastad / Common Modulus / Common Factor — Extra (n, e, c) Pairs",
        'extra_info':          "• Hastad: add e rows (for e=3, add 3 rows)\n"
                               "• Common Modulus: 2 rows with different e and c\n"
                               "• Common Factor: fill only the n column",
        'btn_add_row':         "+ Add Row",
        'btn_del_row':         "– Remove Row",
        'grp_fr':              "Franklin-Reiter — Related Message (m₂ = a×m₁ + b)",
        'lbl_fr_c2':           "c₂ (second ciphertext):",
        'ph_fr_c2':            "Second ciphertext value",
        'lbl_fr_a':            "a (multiplier, default=1):",
        'lbl_fr_b':            "b (constant, default=0):",
        'fr_info':             "c₁ is taken from the main c field. Works when m₂ = a×m₁ + b holds.",
        'grp_analysis':        "🔍 Parameter Analysis",
        'analysis_ph':         "Enter parameters then click Analyze.",
        'btn_analyze':         "🔍 Analyze — Which attack should I try?",
        'grp_attacks':         "Attack Types",
        'btn_select_all':      "Select All",
        'btn_deselect':        "Clear",
        'btn_start':           "🚀  START ATTACKS",
        'btn_stop':            "⏹  Stop",
        'lbl_view':            "View:",
        'view_simple':         "Simple",
        'view_detail':         "Detailed Report",
        'ph_results':          "Attack results will appear here…",
        'btn_copy':            "📋 Copy",
        'btn_export':          "💾 Export",
        'btn_clear_r':         "🗑️ Clear",
        'status_ready':        "Ready",
        'status_copied':       "Copied",
        'status_stopping':     "Stopping…",
        'msg_no_n':            "n value cannot be empty",
        'msg_no_e':            "e value cannot be empty",
        'msg_n_e_req':         "n and e are required",
        'msg_select_atk':      "Select at least one attack!",
        'msg_pem_err':         "PEM load failed: {}",
        'msg_file_err':        "File load failed: {}",
        'msg_input_err':       "Input Error",
        'msg_warning':         "Warning",
        'msg_error':           "Error",
        'dlg_pem':             "Select PEM File",
        'dlg_ct':              "Select Ciphertext File",
        'dlg_export':          "Save Results",
        'export_default':      "rsa_ctf_results.txt",
        'prog_running':        "{} running…",
        'prog_ok':             "{}: success ✅",
        'prog_fail':           "{}: failed ❌",
        'fin_ok':              "Done — {} successful",
        'fin_fail':            "Done — no result found",
        'badge_ok':            "✅ {} attack(s) succeeded!",
        'badge_fail':          "❌ No successful result",
        'html_title':          "RSA Solution Results",
        'html_dtitle':         "RSA CTF — Detailed Report",
        'html_method':         "Method",
        'html_decoded':        "Decoded Text",
        'html_msg_int':        "Message (int)",
        'html_msg_hex':        "Message (hex)",
        'html_factors':        "Factors",
        'html_found':          "Found",
        'html_status':         "Status",
        'html_ok':             "Success",
        'html_fail_lbl':       "Failed",
        'html_no_result':      "❌ No attack succeeded.",
        'html_tips':           ("<li>🔍 Try the <b>Analyze</b> button first</li>"
                                "<li>Keep FactorDB and RsaCtfTool always selected</li>"
                                "<li>Extra values required for Hastad / FR / Common Modulus</li>"),
        'analysis_err':        "Analysis error: {}",
        'analysis_none':       "No analysis results.",
        'rsactftool_missing':  ("⚠️ RsaCtfTool not found — see README for installation"),
        'rsactftool_found':    "✅ RsaCtfTool: {}",
        'n_bits':              "n size: {} bits — {}",
        'n_strong':            "strong",
        'n_medium':            "medium",
        'n_weak':              "⚠️ weak (<1024 bits)",
    },
}

ATTACK_NAMES = {
    'tr': {
        "e_equals_one":    "e=1 Kontrolü (trivial)",
        "small_e":         "Küçük e — nth root / Cube root",
        "wiener":          "Wiener (küçük d)",
        "fermat":          "Fermat Çarpanlara Ayırma (p≈q)",
        "small_prime":     "Küçük Asal Trial Division",
        "factordb":        "FactorDB Sorgusu",
        "pollard_p1":      "Pollard p-1",
        "pollard_rho":     "Pollard Rho",
        "multi_prime":     "Multi-prime RSA (n=p×q×r…)",
        "known_d":         "Bilinen d'den Faktörizasyon",
        "boneh_durfee":    "Boneh-Durfee (büyük d, SageMath)",
        "common_modulus":  "Ortak Modulus",
        "hastad":          "Hastad Yayın Saldırısı",
        "common_factors":  "Çoklu n — GCD Ortak Çarpan",
        "franklin_reiter": "Franklin-Reiter (İlişkili Mesaj)",
        "rsactftool":      "RsaCtfTool (tüm saldırılar)",
    },
    'en': {
        "e_equals_one":    "e=1 Check (trivial)",
        "small_e":         "Small e — nth root / Cube root",
        "wiener":          "Wiener (small d)",
        "fermat":          "Fermat Factoring (p≈q)",
        "small_prime":     "Small Prime Trial Division",
        "factordb":        "FactorDB Query",
        "pollard_p1":      "Pollard p-1",
        "pollard_rho":     "Pollard Rho",
        "multi_prime":     "Multi-prime RSA (n=p×q×r…)",
        "known_d":         "Factorisation from Known d",
        "boneh_durfee":    "Boneh-Durfee (large d, SageMath)",
        "common_modulus":  "Common Modulus",
        "hastad":          "Hastad Broadcast Attack",
        "common_factors":  "Multi-n — GCD Common Factor",
        "franklin_reiter": "Franklin-Reiter (Related Message)",
        "rsactftool":      "RsaCtfTool (all attacks)",
    },
}

ATTACK_TIPS = {
    'tr': {
        "e_equals_one":    "e=1 verilmişse c doğrudan mesajdır",
        "small_e":         "e=3,5,7 gibi küçükse ve mesaj küçükse",
        "wiener":          "d < n^0.25/3 ise continued fractions ile d bulunur",
        "fermat":          "|p - q| küçükse (p ve q birbirine yakın)",
        "small_prime":     "n'nin 100k'dan küçük asal çarpanı varsa",
        "factordb":        "n daha önce çarpanlarına ayrılmışsa — internet gerekir",
        "pollard_p1":      "p-1'in tüm asal çarpanları küçükse (B-smooth)",
        "pollard_rho":     "Genel amaçlı, orta boyutlu n için",
        "multi_prime":     "n = p×q×r gibi 3+ asal çarpanlıysa",
        "known_d":         "d değeri biliniyorsa p ve q'yu olasılıksal bulur",
        "boneh_durfee":    "d < n^0.292 için — SageMath gerekli",
        "common_modulus":  "Aynı n, farklı e, aynı mesaj → 2 satır ekle",
        "hastad":          "Aynı mesaj e farklı alıcıya şifrelenmiş → e satır ekle",
        "common_factors":  "Birden fazla n arasında ortak asal çarpan var mı?",
        "franklin_reiter": "m2 = a×m1 + b ilişkisi varsa; c2, a, b gerekir",
        "rsactftool":      "50+ saldırıyı otomatik dener — her zaman seçili bırak",
    },
    'en': {
        "e_equals_one":    "If e=1 is given, c is the message directly",
        "small_e":         "When e is small (3,5,7) and the message is small",
        "wiener":          "Finds d via continued fractions when d < n^0.25/3",
        "fermat":          "When |p - q| is small (p and q are close)",
        "small_prime":     "When n has a prime factor smaller than 100k",
        "factordb":        "If n was factored before — requires internet",
        "pollard_p1":      "When all prime factors of p-1 are small (B-smooth)",
        "pollard_rho":     "General-purpose, good for medium-sized n",
        "multi_prime":     "When n = p×q×r with 3+ prime factors",
        "known_d":         "Probabilistically finds p, q when d is known",
        "boneh_durfee":    "For d < n^0.292 — requires SageMath",
        "common_modulus":  "Same n, different e, same message → add 2 rows",
        "hastad":          "Same message encrypted to e recipients → add e rows",
        "common_factors":  "Is there a common prime factor among multiple n values?",
        "franklin_reiter": "When m2 = a×m1 + b; requires c2, a, b",
        "rsactftool":      "Tries 50+ attacks automatically — keep always selected",
    },
}

def t(key):
    return I18N.get(CURRENT_LANG, I18N['tr']).get(key, key)

def atk_name(key):
    return ATTACK_NAMES.get(CURRENT_LANG, ATTACK_NAMES['tr']).get(key, key)

def atk_tip(key):
    return ATTACK_TIPS.get(CURRENT_LANG, ATTACK_TIPS['tr']).get(key, "")

# ─── Helper Functions ────────────────────────────────────────────────

def long_to_bytes(n):
    if n == 0:
        return b'\x00'
    length = (n.bit_length() + 7) // 8
    return n.to_bytes(length, 'big')

def extended_gcd(a, b):
    old_r, r = a, b
    old_s, s = 1, 0
    while r != 0:
        q = old_r // r
        old_r, r = r, old_r - q * r
        old_s, s = s, old_s - q * s
    return old_r, old_s, (old_r - old_s * a) // b if b else 0

def mod_inverse(a, m):
    g, x, _ = extended_gcd(a % m, m)
    if g != 1:
        raise ValueError("No modular inverse")
    return x % m

def try_decode(m):
    if m is None:
        return None
    try:
        b = long_to_bytes(int(m))
        try:
            return b.decode('utf-8')
        except Exception:
            return b.decode('latin-1', errors='replace')
    except Exception:
        return None

def decrypt_with_factors(factors, e, c, n=None):
    try:
        if isinstance(factors, (list, tuple)) and len(factors) >= 2:
            phi = 1
            nn = 1
            for f in factors:
                phi *= (f - 1)
                nn *= f
            n_used = nn
        else:
            p, q = factors if isinstance(factors, (list, tuple)) else (factors, n // factors)
            phi = (p - 1) * (q - 1)
            n_used = p * q
        d = mod_inverse(e, phi)
        return pow(c, d, n_used)
    except Exception:
        return None

# ─── Auto-format Detection ───────────────────────────────────────────

def auto_parse(text: str):
    text = text.strip().replace('\n', '').replace(' ', '')
    if not text:
        return None, "empty"

    if text.lower().startswith('0x'):
        try:
            return int(text, 16), "hex (0x)"
        except ValueError as exc:
            raise ValueError(f"Invalid hex value: {text[:32]}") from exc

    if re.fullmatch(r'[A-Za-z0-9+/]+=*', text) and len(text) % 4 == 0 and not text.isdigit():
        try:
            decoded = base64.b64decode(text)
            return int.from_bytes(decoded, 'big'), "base64"
        except Exception:
            pass

    if re.fullmatch(r'[0-9a-fA-F]+', text) and len(text) % 2 == 0 and not text.isdigit():
        try:
            return int(text, 16), "hex"
        except Exception:
            pass

    try:
        return int(text), "decimal"
    except ValueError as exc:
        raise ValueError(f"Cannot parse number: {text[:48]}") from exc

# ─── Parameter Analysis ──────────────────────────────────────────────

def analyze_params(n, e, c=None):
    tips = []
    n_bits = n.bit_length()
    e_bits = e.bit_length()

    strength = t('n_strong') if n_bits >= 2048 else (t('n_medium') if n_bits >= 1024 else t('n_weak'))
    tips.append(("ℹ️", t('n_bits').format(n_bits, strength)))
    tips.append(("ℹ️", f"e = {e}  ({e_bits} bit)"))

    if e == 1:
        tips.append(("🎯 EXACT" if CURRENT_LANG == 'en' else "🎯 KESİN",
                      "e=1 — ciphertext is the message directly" if CURRENT_LANG == 'en'
                      else "e=1 — ciphertext doğrudan mesajdır, decode et"))
    if e <= 5:
        tips.append(("🔴 HIGH" if CURRENT_LANG == 'en' else "🔴 YÜKSEK",
                      f"Small e ({e}) — try small_e / Hastad attacks" if CURRENT_LANG == 'en'
                      else f"Küçük e ({e}) — small_e / Hastad saldırıları dene"))
    if c is not None and e <= 7:
        root, exact = gmpy2.iroot(c, e)
        if exact:
            tips.append(("🎯 EXACT" if CURRENT_LANG == 'en' else "🎯 KESİN",
                          "m^e < n — Small-e attack works (direct root)" if CURRENT_LANG == 'en'
                          else "m^e < n — Küçük e saldırısı çalışır (direkt kök)"))
        else:
            tips.append(("🟡 MEDIUM" if CURRENT_LANG == 'en' else "🟡 ORTA",
                          "m^e >= n — Small-e may still work (iterative)" if CURRENT_LANG == 'en'
                          else "m^e >= n — Küçük e yine de çalışabilir (iteratif)"))
    if e_bits > n_bits * 0.85:
        tips.append(("🔴 HIGH" if CURRENT_LANG == 'en' else "🔴 YÜKSEK",
                      "e is nearly n-sized → d may be small → try Wiener / Boneh-Durfee" if CURRENT_LANG == 'en'
                      else "e neredeyse n büyüklüğünde → d küçük olabilir → Wiener / Boneh-Durfee dene"))
    elif e > 10**6:
        tips.append(("🟡 MEDIUM" if CURRENT_LANG == 'en' else "🟡 ORTA",
                      "Large e → worth trying Wiener" if CURRENT_LANG == 'en'
                      else "e büyük → Wiener denemeye değer"))
    if n_bits < 512:
        tips.append(("🔴 HIGH" if CURRENT_LANG == 'en' else "🔴 YÜKSEK",
                      "n is very small — Trial division / Pollard rho will solve quickly" if CURRENT_LANG == 'en'
                      else "n çok küçük — Trial division / Pollard rho kısa sürede çözebilir"))
    elif n_bits < 1024:
        tips.append(("🟡 MEDIUM" if CURRENT_LANG == 'en' else "🟡 ORTA",
                      "n is small-medium — try Pollard rho / p-1" if CURRENT_LANG == 'en'
                      else "n küçük-orta — Pollard rho / p-1 dene"))

    always = "🟢 ALWAYS" if CURRENT_LANG == 'en' else "🟢 HER ZAMAN"
    tips.append((always, "FactorDB — n may have been factored before" if CURRENT_LANG == 'en'
                 else "FactorDB — n daha önce çarpanlarına ayrılmış olabilir"))
    tips.append((always, "RsaCtfTool — tries all known attacks automatically" if CURRENT_LANG == 'en'
                 else "RsaCtfTool — tüm bilinen saldırıları otomatik dener"))

    return tips

# ─── RSA Attacks ─────────────────────────────────────────────────────

class RSAAttacks:

    @staticmethod
    def e_equals_one(c):
        return {"success": True, "message": c, "desc": "e=1: c = m (no encryption)"}

    @staticmethod
    def small_e(n, e, c):
        root, exact = gmpy2.iroot(c, e)
        if exact:
            m = int(root)
            if pow(m, e, n) == c % n or pow(m, e) == c:
                return {"success": True, "message": m, "desc": "m^e < n — direct root"}
        for i in range(1, 5000):
            candidate = c + i * n
            root, exact = gmpy2.iroot(candidate, e)
            if exact:
                m = int(root)
                if pow(m, e, n) == c % n:
                    return {"success": True, "message": m, "desc": f"nth root (c + {i}×n)"}
        return {"success": False, "desc": "Small-e attack failed"}

    @staticmethod
    def wiener(n, e):
        def cf(a, b):
            while b:
                yield a // b
                a, b = b, a % b
        def convergents(cf_gen):
            n0, n1, d0, d1 = 0, 1, 1, 0
            for q in cf_gen:
                n0, n1 = n1, q * n1 + n0
                d0, d1 = d1, q * d1 + d0
                yield n1, d1
        for k, d in convergents(cf(e, n)):
            if k == 0:
                continue
            if (e * d - 1) % k != 0:
                continue
            phi = (e * d - 1) // k
            b = n - phi + 1
            disc = b * b - 4 * n
            if disc < 0:
                continue
            sq = gmpy2.isqrt(disc)
            if sq * sq == disc:
                p = (b + int(sq)) // 2
                q = b - p
                if p > 0 and q > 0 and p * q == n:
                    return {"success": True, "d": int(d), "p": int(p), "q": int(q),
                            "desc": "Wiener continued fractions succeeded"}
        return {"success": False, "desc": "Wiener failed (d may be large)"}

    @staticmethod
    def fermat(n, max_iter=1_000_000):
        a = int(gmpy2.isqrt(n)) + 1
        b2 = gmpy2.mpz(a * a - n)
        for i in range(max_iter):
            bsq = gmpy2.isqrt(b2)
            if bsq * bsq == b2:
                p, q = int(a + bsq), int(a - bsq)
                if p * q == n and p > 1 and q > 1:
                    return {"success": True, "p": p, "q": q,
                            "desc": f"Fermat ({i} iterations)"}
            a += 1
            b2 = gmpy2.mpz(a * a - n)
        return {"success": False, "desc": "Fermat failed (p and q are not close)"}

    @staticmethod
    def small_prime(n, limit=100_000):
        limit = min(limit, isqrt(n) + 1)
        for p in [2, 3]:
            if n % p == 0:
                return {"success": True, "p": p, "q": n // p,
                        "desc": f"Small prime: p = {p}"}
        p, step, i = 5, [2, 4], 0
        while p <= limit:
            if n % p == 0:
                return {"success": True, "p": p, "q": n // p,
                        "desc": f"Small prime: p = {p}"}
            p += step[i % 2]
            i += 1
        return {"success": False, "desc": "No small prime factor found"}

    @staticmethod
    def factordb(n):
        try:
            url = f"http://factordb.com/api?query={n}"
            req = urllib.request.Request(url, headers={"User-Agent": "RSACtfGui/2.0"})
            with urllib.request.urlopen(req, timeout=15) as resp:
                data = json.loads(resp.read())
            status = data.get("status", "")
            factors = data.get("factors", [])
            if factors and status in ("FF", "P", "CF"):
                all_p = []
                for f, exp in factors:
                    all_p.extend([int(f)] * int(exp))
                if len(all_p) == 2:
                    return {"success": True, "p": all_p[0], "q": all_p[1],
                            "desc": f"FactorDB ({status})"}
                if len(all_p) > 2:
                    return {"success": True, "factors": all_p,
                            "desc": f"FactorDB: {len(all_p)} factors ({status})"}
            return {"success": False, "desc": f"FactorDB: {status}"}
        except Exception as ex:
            return {"success": False, "desc": f"FactorDB error: {ex}"}

    @staticmethod
    def pollard_p1(n, B=100_000):
        """Pollard p-1 using sympy.isprime for fast prime detection."""
        a = gmpy2.mpz(2)
        for p in range(2, B + 1):
            if not isprime(p):
                continue
            pk = p
            while pk <= B:
                a = gmpy2.powmod(a, p, n)
                pk *= p
        g = gcd(int(a) - 1, n)
        if 1 < g < n:
            return {"success": True, "p": g, "q": n // g,
                    "desc": f"Pollard p-1 (B={B})"}
        return {"success": False, "desc": "Pollard p-1 failed"}

    @staticmethod
    def pollard_rho(n):
        if n % 2 == 0:
            return {"success": True, "p": 2, "q": n // 2, "desc": "Even number (p=2)"}
        def f(x, c):
            return (x * x + c) % n
        for c in range(1, 30):
            x, y, d = 2, 2, 1
            cnt = 0
            while d == 1 and cnt < 200_000:
                x = f(x, c)
                y = f(f(y, c), c)
                d = gcd(abs(x - y), n)
                cnt += 1
            if 1 < d < n:
                return {"success": True, "p": d, "q": n // d,
                        "desc": f"Pollard rho (c={c})"}
        return {"success": False, "desc": "Pollard rho failed"}

    @staticmethod
    def known_d(n, e, d):
        import random
        k = e * d - 1
        while k % 2 == 0:
            k //= 2
        for _ in range(100):
            g = random.randint(2, n - 2)
            x = pow(g, k, n)
            if x in (1, n - 1):
                continue
            for _ in range(1000):
                y = x * x % n
                if y == 1:
                    p = gcd(x - 1, n)
                    if 1 < p < n:
                        return {"success": True, "p": p, "q": n // p,
                                "desc": "Factorisation from known d"}
                    break
                if y == n - 1:
                    break
                x = y
        return {"success": False, "desc": "Factorisation from known d failed"}

    @staticmethod
    def common_modulus(n, e1, e2, c1, c2):
        g, a, b = extended_gcd(e1, e2)
        if g != 1:
            return {"success": False, "desc": "e1 and e2 are not coprime"}
        try:
            if a < 0:
                m = (pow(pow(c1, -1, n), -a, n) * pow(c2, b, n)) % n
            elif b < 0:
                m = (pow(c1, a, n) * pow(pow(c2, -1, n), -b, n)) % n
            else:
                m = (pow(c1, a, n) * pow(c2, b, n)) % n
            return {"success": True, "message": m, "desc": "Common modulus succeeded"}
        except Exception as ex:
            return {"success": False, "desc": f"Common modulus error: {ex}"}

    @staticmethod
    def hastad(n_list, c_list, e):
        if len(n_list) < e:
            return {"success": False,
                    "desc": f"Need at least {e} values of n, got {len(n_list)}"}
        n_list, c_list = n_list[:e], c_list[:e]
        M = 1
        for ni in n_list:
            M *= ni
        result = 0
        for ni, ci in zip(n_list, c_list):
            Mi = M // ni
            yi = pow(Mi, -1, ni)
            result = (result + ci * Mi * yi) % M
        m, exact = gmpy2.iroot(result, e)
        if exact:
            return {"success": True, "message": int(m), "desc": "Hastad broadcast succeeded"}
        return {"success": False, "desc": "Hastad: nth root is not exact"}

    @staticmethod
    def boneh_durfee(n, e):
        try:
            result = subprocess.run(["sage", "--version"], capture_output=True, timeout=5)
            if result.returncode != 0:
                raise FileNotFoundError
        except (FileNotFoundError, subprocess.TimeoutExpired):
            return {"success": False, "desc": "SageMath not installed"}
        if not RSACTFTOOL_BIN:
            return {"success": False, "desc": "RsaCtfTool not found"}
        try:
            r = subprocess.run(
                [RSACTFTOOL_BIN, "-n", str(n), "-e", str(e), "--attack", "boneh_durfee"],
                capture_output=True, text=True, timeout=60)
            out = r.stdout + r.stderr
            if "d =" in out or "p =" in out:
                return {"success": True, "output": out, "desc": "Boneh-Durfee output found"}
            return {"success": False, "desc": "Boneh-Durfee: no factor found"}
        except Exception as ex:
            return {"success": False, "desc": f"Boneh-Durfee error: {ex}"}

    @staticmethod
    def common_factors(n_list):
        found = []
        for i in range(len(n_list)):
            for j in range(i + 1, len(n_list)):
                g = gcd(n_list[i], n_list[j])
                if g > 1:
                    found.append((i, j, g))
        if found:
            return {"success": True, "found": found,
                    "desc": f"{len(found)} common factor pair(s)"}
        return {"success": False, "desc": "No common factor found"}

    @staticmethod
    def rsactftool(n, e, c, key_file=None):
        if not RSACTFTOOL_BIN:
            return {"success": False,
                    "desc": "RsaCtfTool not found — see README for installation"}
        try:
            cmd = [RSACTFTOOL_BIN, "--attack", "all"]
            if key_file and os.path.exists(key_file):
                cmd += ["--publickey", key_file]
            else:
                cmd += ["-n", str(n), "-e", str(e)]
            if c is not None:
                cmd += ["--decrypt", str(c)]
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
            return {"success": True, "output": r.stdout + r.stderr,
                    "desc": "RsaCtfTool all attacks"}
        except subprocess.TimeoutExpired:
            return {"success": False, "desc": "RsaCtfTool timed out"}
        except Exception as ex:
            return {"success": False, "desc": f"RsaCtfTool error: {ex}"}

    @staticmethod
    def multi_prime(n, e, c):
        factors = []
        remaining = n

        def try_factor(x):
            for fn in [
                lambda v: RSAAttacks.small_prime(v),
                lambda v: RSAAttacks.pollard_rho(v),
                lambda v: RSAAttacks.pollard_p1(v),
                lambda v: RSAAttacks.fermat(v, max_iter=50_000),
                lambda v: RSAAttacks.factordb(v),
            ]:
                r = fn(x)
                if r.get("success") and "p" in r:
                    return r["p"]
            return None

        while remaining > 1 and len(factors) < 8:
            if isprime(remaining):
                factors.append(int(remaining))
                break
            p = try_factor(remaining)
            if p is None:
                break
            factors.append(int(p))
            remaining //= p

        if len(factors) < 3:
            return {"success": False,
                    "desc": f"Multi-prime: not enough factors ({len(factors)} found)"}
        try:
            phi = 1
            nn = 1
            for f in factors:
                phi *= (f - 1)
                nn *= f
            d = mod_inverse(e, phi)
            m = pow(c, d, nn)
            names = ', '.join(str(f)[:15] for f in factors[:3])
            return {"success": True, "message": m, "factors": factors,
                    "desc": f"Multi-prime RSA: {len(factors)} prime factors ({names}…)"}
        except Exception as ex:
            return {"success": False, "desc": f"Multi-prime decryption error: {ex}"}

    @staticmethod
    def franklin_reiter(n, e, c1, c2, a=1, b=0):
        # Guard: polynomial operations are O(e²) — skip for very large e
        if e > 1024:
            return {"success": False,
                    "desc": f"Franklin-Reiter: e={e} too large for polynomial GCD (limit: 1024)"}

        def padd(p, q):
            r = list(p) + [0] * max(0, len(q) - len(p))
            for i, v in enumerate(q):
                if i < len(r):
                    r[i] = (r[i] + v) % n
                else:
                    r.append(v % n)
            while len(r) > 1 and r[-1] == 0:
                r.pop()
            return r

        def pmul(p, q):
            if not p or not q:
                return [0]
            r = [0] * (len(p) + len(q) - 1)
            for i, cp in enumerate(p):
                for j, cq in enumerate(q):
                    r[i + j] = (r[i + j] + cp * cq) % n
            return r

        def pdivmod(p, q):
            p = list(p)
            lc = q[-1]
            g = gcd(lc, n)
            if 1 < g < n:
                raise ValueError(f"Factor found: {g}")
            lc_inv = pow(lc, -1, n)
            deg_diff = len(p) - len(q)
            if deg_diff < 0:
                return [0], p
            quot = [0] * (deg_diff + 1)
            for i in range(deg_diff, -1, -1):
                coeff = (p[i + len(q) - 1] * lc_inv) % n
                quot[i] = coeff
                for j, qc in enumerate(q):
                    p[i + j] = (p[i + j] - coeff * qc) % n
            rem = p[:len(q) - 1]
            while len(rem) > 1 and rem[-1] == 0:
                rem.pop()
            return quot, rem

        def pgcd(f, g):
            while any(v != 0 for v in g):
                try:
                    _, r = pdivmod(f, g)
                    f, g = g, r
                except ValueError as ex:
                    factor = int(str(ex).split(":")[-1].strip())
                    return None, factor
            return f, None

        def ppow_mod(base, exp, modpoly):
            result = [1]
            bpoly = list(base)
            while exp > 0:
                if exp & 1:
                    result = pmul(result, bpoly)
                    _, result = pdivmod(result, modpoly)
                bpoly = pmul(bpoly, bpoly)
                _, bpoly = pdivmod(bpoly, modpoly)
                exp >>= 1
            return result

        try:
            f1 = [(-c1) % n] + [0] * (e - 1) + [1]
            axb = [(b) % n, (a) % n]
            f2 = [1]
            for _ in range(e):
                f2 = pmul(f2, axb)
            f2[0] = (f2[0] - c2) % n

            result, factor = pgcd(f1, f2)

            if factor is not None:
                q = n // factor
                m = decrypt_with_factors([factor, q], e, c1)
                return {"success": True, "message": m, "p": factor, "q": q,
                        "desc": "Franklin-Reiter: n factored during GCD"}

            if result is not None and len(result) == 2:
                m1 = ((-result[0]) * pow(result[1], -1, n)) % n
                return {"success": True, "message": m1,
                        "desc": "Franklin-Reiter related-message attack succeeded"}

            return {"success": False,
                    "desc": "Franklin-Reiter: GCD not linear — check a,b parameters"}

        except Exception as ex:
            return {"success": False, "desc": f"Franklin-Reiter error: {ex}"}


# ─── Worker Thread ───────────────────────────────────────────────────

class AttackWorker(QThread):
    progress  = pyqtSignal(str, int)
    attack_done = pyqtSignal(str, dict)
    finished  = pyqtSignal()

    def __init__(self, params):
        super().__init__()
        self.params = params
        self._stop = False

    def stop(self):
        self._stop = True

    def run(self):
        p = self.params
        n, e, c, d = p.get("n"), p.get("e"), p.get("c"), p.get("d")
        selected = p.get("selected_attacks", [])
        total = len(selected)
        done = 0
        atk = RSAAttacks()

        def emit(key, r):
            nonlocal done
            done += 1
            pct = int(done / total * 100) if total else 100
            name = atk_name(key)
            s = t('prog_ok').format(name) if r.get("success") else t('prog_fail').format(name)
            self.progress.emit(s, pct)
            if r.get("success") and c is not None and "message" not in r:
                if "p" in r and "q" in r:
                    r["message"] = decrypt_with_factors([r["p"], r["q"]], e, c)
                elif "factors" in r:
                    r["message"] = decrypt_with_factors(r["factors"], e, c)
            if r.get("message") is not None and "decoded" not in r:
                r["decoded"] = try_decode(r["message"])
            self.attack_done.emit(key, r)

        steps = [
            ("e_equals_one",    lambda: atk.e_equals_one(c) if e == 1 else {"success": False, "desc": "e≠1"}),
            ("small_e",         lambda: atk.small_e(n, e, c) if c is not None else {"success": False, "desc": "c not provided"}),
            ("wiener",          lambda: atk.wiener(n, e)),
            ("fermat",          lambda: atk.fermat(n)),
            ("small_prime",     lambda: atk.small_prime(n)),
            ("factordb",        lambda: atk.factordb(n)),
            ("pollard_p1",      lambda: atk.pollard_p1(n)),
            ("pollard_rho",     lambda: atk.pollard_rho(n)),
            ("multi_prime",     lambda: atk.multi_prime(n, e, c) if c is not None else {"success": False, "desc": "c not provided"}),
            ("known_d",         lambda: atk.known_d(n, e, d) if d else {"success": False, "desc": "d not provided"}),
            ("boneh_durfee",    lambda: atk.boneh_durfee(n, e)),
            ("common_modulus",  lambda: self._common_modulus(atk, n, e)),
            ("hastad",          lambda: self._hastad(atk, e)),
            ("common_factors",  lambda: self._common_factors(atk, n)),
            ("franklin_reiter", lambda: self._franklin_reiter(atk, n, e)),
            ("rsactftool",      lambda: atk.rsactftool(n, e, c, p.get("key_file"))),
        ]

        for key, fn in steps:
            if self._stop:
                break
            if key not in selected:
                continue
            self.progress.emit(
                t('prog_running').format(atk_name(key)),
                int(done / total * 100) if total else 0,
            )
            try:
                r = fn()
            except Exception as ex:
                r = {"success": False, "desc": f"Error: {ex}"}
            emit(key, r)

        self.finished.emit()

    def _common_modulus(self, atk, n, e):
        cm = self.params.get("common_modulus", {})
        if all(cm.get(k) for k in ("e1", "e2", "c1", "c2")):
            return atk.common_modulus(n, cm["e1"], cm["e2"], cm["c1"], cm["c2"])
        return {"success": False, "desc": "Common modulus: need 2 different (e, c) pairs in extra rows"}

    def _hastad(self, atk, e):
        h = self.params.get("hastad", {})
        nl, cl = h.get("n_list", []), h.get("c_list", [])
        if nl and cl:
            return atk.hastad(nl, cl, e)
        return {"success": False, "desc": "Hastad: (n, c) pairs required in extra rows"}

    def _common_factors(self, atk, n):
        h = self.params.get("hastad", {})
        nl = h.get("n_list", [])
        all_n = [n] + nl if nl else [n]
        if len(all_n) > 1:
            return atk.common_factors(all_n)
        return {"success": False, "desc": "Common factors: multiple n values required"}

    def _franklin_reiter(self, atk, n, e):
        fr = self.params.get("franklin_reiter", {})
        c2 = fr.get("c2")
        a  = fr.get("a", 1)
        b  = fr.get("b", 0)
        c1 = self.params.get("c")
        if c1 is None or c2 is None:
            return {"success": False,
                    "desc": "Franklin-Reiter: c1 (main field) and c2 (FR section) required"}
        return atk.franklin_reiter(n, e, c1, c2, a, b)


# ─── Main GUI ────────────────────────────────────────────────────────

class RSACtfGui(QMainWindow):
    def __init__(self):
        super().__init__()
        self.worker = None
        self.all_results = {}
        self.key_file_path = None
        self._ui_refs = {}   # widget references for retranslate_ui
        self._setup_ui()
        self._check_rsactftool()

    def _check_rsactftool(self):
        if RSACTFTOOL_BIN:
            self.status.setText(t('rsactftool_found').format(RSACTFTOOL_BIN))
        else:
            self.status.setText(t('rsactftool_missing'))

    def _setup_ui(self):
        self.setWindowTitle(t('window_title'))
        self.setMinimumSize(640, 480)
        self.setStyleSheet(DARK_STYLE)

        central = QWidget()
        self.setCentralWidget(central)
        root = QVBoxLayout(central)
        root.setContentsMargins(10, 6, 10, 6)

        # Header row with language toggle
        hdr_row = QHBoxLayout()
        self._ui_refs['header'] = QLabel(t('header'))
        self._ui_refs['header'].setAlignment(Qt.AlignCenter)
        self._ui_refs['header'].setStyleSheet(
            "font-size: 22px; font-weight: bold; color: #00ff88; padding: 8px;")
        hdr_row.addWidget(self._ui_refs['header'], 1)

        self._ui_refs['lang_btn'] = QPushButton(t('lang_toggle'))
        self._ui_refs['lang_btn'].setFixedWidth(68)
        self._ui_refs['lang_btn'].setStyleSheet(
            "font-size: 12px; padding: 5px 8px; border-radius: 5px;"
            "background: #21262d; border: 1px solid #58a6ff; color: #58a6ff;")
        self._ui_refs['lang_btn'].clicked.connect(self._toggle_lang)
        hdr_row.addWidget(self._ui_refs['lang_btn'])
        root.addLayout(hdr_row)

        self.tabs = QTabWidget()
        root.addWidget(self.tabs)
        self._build_input_tab()
        self._build_attacks_tab()
        self._build_results_tab()

        bar = QHBoxLayout()
        self.prog = QProgressBar()
        self.prog.setVisible(False)
        self.prog.setMaximumHeight(14)
        bar.addWidget(self.prog, 1)
        self.status = QLabel(t('status_ready'))
        self.status.setStyleSheet("color: #888; font-size: 11px;")
        bar.addWidget(self.status)
        root.addLayout(bar)

    # ── Language Toggle ──────────────────────────────────────────────

    def _toggle_lang(self):
        global CURRENT_LANG
        CURRENT_LANG = 'en' if CURRENT_LANG == 'tr' else 'tr'
        self._retranslate_ui()

    def _retranslate_ui(self):
        self.setWindowTitle(t('window_title'))
        self._ui_refs['header'].setText(t('header'))
        self._ui_refs['lang_btn'].setText(t('lang_toggle'))

        # Tabs
        self.tabs.setTabText(0, t('tab_input'))
        self.tabs.setTabText(1, t('tab_attacks'))
        self.tabs.setTabText(2, t('tab_results'))

        # Input tab
        self._ui_refs['grp_format'].setTitle(t('grp_format'))
        self._ui_refs['fmt_auto'].setText(t('fmt_auto'))
        self._ui_refs['fmt_dec'].setText(t('fmt_dec'))
        self._ui_refs['fmt_hex'].setText(t('fmt_hex'))
        self._ui_refs['grp_params'].setTitle(t('grp_params'))
        self._ui_refs['lbl_n'].setText(t('lbl_n'))
        self._ui_refs['lbl_e'].setText(t('lbl_e'))
        self._ui_refs['lbl_d'].setText(t('lbl_d'))
        self._ui_refs['lbl_c'].setText(t('lbl_c'))
        self.n_edit.setPlaceholderText(t('ph_n'))
        self.e_edit.setPlaceholderText(t('ph_e'))
        self.d_edit.setPlaceholderText(t('ph_d'))
        self.c_edit.setPlaceholderText(t('ph_c'))
        self._ui_refs['grp_files'].setTitle(t('grp_files'))
        self._ui_refs['btn_pem'].setText(t('btn_pem'))
        self._ui_refs['btn_ct'].setText(t('btn_ct'))
        self._ui_refs['grp_extra'].setTitle(t('grp_extra'))
        self._ui_refs['extra_info'].setText(t('extra_info'))
        self._ui_refs['btn_add_row'].setText(t('btn_add_row'))
        self._ui_refs['btn_del_row'].setText(t('btn_del_row'))
        self._ui_refs['grp_fr'].setTitle(t('grp_fr'))
        self._ui_refs['lbl_fr_c2'].setText(t('lbl_fr_c2'))
        self.fr_c2.setPlaceholderText(t('ph_fr_c2'))
        self._ui_refs['lbl_fr_a'].setText(t('lbl_fr_a'))
        self._ui_refs['lbl_fr_b'].setText(t('lbl_fr_b'))
        self._ui_refs['fr_info'].setText(t('fr_info'))

        # Attacks tab
        self._ui_refs['analysis_box'].setTitle(t('grp_analysis'))
        if not self.all_results:
            self._ui_refs['analysis_text'].setText(t('analysis_ph'))
        self._ui_refs['btn_analyze'].setText(t('btn_analyze'))
        self._ui_refs['grp_attacks'].setTitle(t('grp_attacks'))
        for key, cb in self.chk.items():
            cb.setText(atk_name(key))
            cb.setToolTip(atk_tip(key))
        self._ui_refs['btn_select_all'].setText(t('btn_select_all'))
        self._ui_refs['btn_deselect'].setText(t('btn_deselect'))
        self._ui_refs['start_btn'].setText(t('btn_start'))
        self._ui_refs['stop_btn'].setText(t('btn_stop'))

        # Results tab
        self._ui_refs['lbl_view'].setText(t('lbl_view'))
        self._ui_refs['view_simple'].setText(t('view_simple'))
        self._ui_refs['view_detail'].setText(t('view_detail'))
        self.result_box.setPlaceholderText(t('ph_results'))
        self._ui_refs['btn_copy'].setText(t('btn_copy'))
        self._ui_refs['btn_export'].setText(t('btn_export'))
        self._ui_refs['btn_clear_r'].setText(t('btn_clear_r'))

        # Refresh results with new language if present
        if self.all_results:
            self._refresh()

        # Status bar
        self._check_rsactftool()

    # ── Input Tab ────────────────────────────────────────────────────

    def _build_input_tab(self):
        w = QWidget()
        lay = QVBoxLayout(w)
        lay.setSpacing(8)

        fmt = QGroupBox(t('grp_format'))
        self._ui_refs['grp_format'] = fmt
        fl = QHBoxLayout(fmt)
        self._ui_refs['fmt_auto'] = QRadioButton(t('fmt_auto'))
        self._ui_refs['fmt_dec']  = QRadioButton(t('fmt_dec'))
        self._ui_refs['fmt_hex']  = QRadioButton(t('fmt_hex'))
        self.fmt_auto = self._ui_refs['fmt_auto']
        self.fmt_dec  = self._ui_refs['fmt_dec']
        self.fmt_hex  = self._ui_refs['fmt_hex']
        self.fmt_auto.setChecked(True)
        fl.addWidget(self.fmt_auto)
        fl.addWidget(self.fmt_dec)
        fl.addWidget(self.fmt_hex)
        fl.addStretch()
        self.fmt_info = QLabel("")
        self.fmt_info.setStyleSheet("color: #58a6ff; font-size: 11px;")
        fl.addWidget(self.fmt_info)
        lay.addWidget(fmt)

        kgrp = QGroupBox(t('grp_params'))
        self._ui_refs['grp_params'] = kgrp
        klay = QGridLayout(kgrp)
        klay.setColumnStretch(1, 1)

        self.n_edit = QTextEdit()
        self.n_edit.setMaximumHeight(55)
        self.n_edit.setPlaceholderText(t('ph_n'))
        self.e_edit = QLineEdit()
        self.e_edit.setPlaceholderText(t('ph_e'))
        self.d_edit = QLineEdit()
        self.d_edit.setPlaceholderText(t('ph_d'))
        self.c_edit = QTextEdit()
        self.c_edit.setMaximumHeight(55)
        self.c_edit.setPlaceholderText(t('ph_c'))

        lbl_n = QLabel(t('lbl_n'))
        lbl_e = QLabel(t('lbl_e'))
        lbl_d = QLabel(t('lbl_d'))
        lbl_c = QLabel(t('lbl_c'))
        self._ui_refs.update({'lbl_n': lbl_n, 'lbl_e': lbl_e, 'lbl_d': lbl_d, 'lbl_c': lbl_c})

        for row, (lbl, wdg) in enumerate([(lbl_n, self.n_edit), (lbl_e, self.e_edit),
                                           (lbl_d, self.d_edit), (lbl_c, self.c_edit)]):
            klay.addWidget(lbl, row, 0, Qt.AlignTop)
            klay.addWidget(wdg, row, 1)
        lay.addWidget(kgrp)

        fgrp = QGroupBox(t('grp_files'))
        self._ui_refs['grp_files'] = fgrp
        flay = QHBoxLayout(fgrp)
        self.pem_label = QLabel(t('lbl_pem_none'))
        self.ct_label  = QLabel(t('lbl_ct_none'))
        btn_pem = QPushButton(t('btn_pem'))
        btn_pem.clicked.connect(self._load_pem)
        btn_ct  = QPushButton(t('btn_ct'))
        btn_ct.clicked.connect(self._load_ct)
        self._ui_refs['btn_pem'] = btn_pem
        self._ui_refs['btn_ct']  = btn_ct
        flay.addWidget(btn_pem)
        flay.addWidget(self.pem_label)
        flay.addSpacing(20)
        flay.addWidget(btn_ct)
        flay.addWidget(self.ct_label)
        flay.addStretch()
        lay.addWidget(fgrp)

        hgrp = QGroupBox(t('grp_extra'))
        self._ui_refs['grp_extra'] = hgrp
        hlay = QVBoxLayout(hgrp)
        info = QLabel(t('extra_info'))
        info.setStyleSheet("color: #aaa; font-size: 10px;")
        self._ui_refs['extra_info'] = info
        hlay.addWidget(info)
        self.extra_table = QTableWidget(0, 3)
        self.extra_table.setHorizontalHeaderLabels(["n", "e", "c"])
        self.extra_table.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
        self.extra_table.setMaximumHeight(120)
        hlay.addWidget(self.extra_table)
        btn_row = QHBoxLayout()
        btn_add = QPushButton(t('btn_add_row'))
        btn_add.clicked.connect(self._add_row)
        btn_del = QPushButton(t('btn_del_row'))
        btn_del.clicked.connect(self._del_row)
        self._ui_refs['btn_add_row'] = btn_add
        self._ui_refs['btn_del_row'] = btn_del
        btn_row.addWidget(btn_add)
        btn_row.addWidget(btn_del)
        btn_row.addStretch()
        hlay.addLayout(btn_row)
        lay.addWidget(hgrp)

        frgrp = QGroupBox(t('grp_fr'))
        self._ui_refs['grp_fr'] = frgrp
        frlay = QGridLayout(frgrp)
        lbl_fr_c2 = QLabel(t('lbl_fr_c2'))
        self._ui_refs['lbl_fr_c2'] = lbl_fr_c2
        frlay.addWidget(lbl_fr_c2, 0, 0)
        self.fr_c2 = QLineEdit()
        self.fr_c2.setPlaceholderText(t('ph_fr_c2'))
        frlay.addWidget(self.fr_c2, 0, 1)
        lbl_fr_a = QLabel(t('lbl_fr_a'))
        self._ui_refs['lbl_fr_a'] = lbl_fr_a
        frlay.addWidget(lbl_fr_a, 1, 0)
        self.fr_a = QLineEdit("1")
        frlay.addWidget(self.fr_a, 1, 1)
        lbl_fr_b = QLabel(t('lbl_fr_b'))
        self._ui_refs['lbl_fr_b'] = lbl_fr_b
        frlay.addWidget(lbl_fr_b, 2, 0)
        self.fr_b = QLineEdit("0")
        frlay.addWidget(self.fr_b, 2, 1)
        fr_info = QLabel(t('fr_info'))
        fr_info.setStyleSheet("color: #aaa; font-size: 10px;")
        fr_info.setWordWrap(True)
        self._ui_refs['fr_info'] = fr_info
        frlay.addWidget(fr_info, 3, 0, 1, 2)
        lay.addWidget(frgrp)

        lay.addStretch()
        self.tabs.addTab(w, t('tab_input'))

    # ── Attacks Tab ──────────────────────────────────────────────────

    def _build_attacks_tab(self):
        w = QWidget()
        lay = QVBoxLayout(w)
        lay.setSpacing(6)

        analysis_box = QGroupBox(t('grp_analysis'))
        self._ui_refs['analysis_box'] = analysis_box
        alay = QVBoxLayout(analysis_box)
        analysis_text = QLabel(t('analysis_ph'))
        analysis_text.setStyleSheet("color: #aaa; font-size: 11px;")
        analysis_text.setWordWrap(True)
        self._ui_refs['analysis_text'] = analysis_text
        self.analysis_text = analysis_text
        alay.addWidget(analysis_text)
        btn_analyze = QPushButton(t('btn_analyze'))
        btn_analyze.clicked.connect(self._do_analysis)
        self._ui_refs['btn_analyze'] = btn_analyze
        alay.addWidget(btn_analyze)
        lay.addWidget(analysis_box)

        agrp = QGroupBox(t('grp_attacks'))
        self._ui_refs['grp_attacks'] = agrp
        agrid = QGridLayout(agrp)
        agrid.setSpacing(4)
        self.chk = {}
        for idx, key in enumerate(ATTACK_NAMES['tr'].keys()):
            cb = QCheckBox(atk_name(key))
            cb.setChecked(True)
            cb.setToolTip(atk_tip(key))
            self.chk[key] = cb
            agrid.addWidget(cb, idx // 2, idx % 2)
        lay.addWidget(agrp)

        sel_row = QHBoxLayout()
        btn_all = QPushButton(t('btn_select_all'))
        btn_all.clicked.connect(lambda: [c.setChecked(True) for c in self.chk.values()])
        btn_des = QPushButton(t('btn_deselect'))
        btn_des.clicked.connect(lambda: [c.setChecked(False) for c in self.chk.values()])
        self._ui_refs['btn_select_all'] = btn_all
        self._ui_refs['btn_deselect']   = btn_des
        sel_row.addWidget(btn_all)
        sel_row.addWidget(btn_des)
        sel_row.addStretch()
        lay.addLayout(sel_row)

        start_btn = QPushButton(t('btn_start'))
        start_btn.setStyleSheet(
            "font-size: 15px; padding: 10px; background: #1a7a3c; border-color: #2ea057;")
        start_btn.clicked.connect(self._start)
        self._ui_refs['start_btn'] = start_btn
        self.start_btn = start_btn
        lay.addWidget(start_btn)

        stop_btn = QPushButton(t('btn_stop'))
        stop_btn.setVisible(False)
        stop_btn.setStyleSheet("background: #7a1a1a;")
        stop_btn.clicked.connect(self._stop)
        self._ui_refs['stop_btn'] = stop_btn
        self.stop_btn = stop_btn
        lay.addWidget(stop_btn)

        lay.addStretch()
        self.tabs.addTab(w, t('tab_attacks'))

    # ── Results Tab ──────────────────────────────────────────────────

    def _build_results_tab(self):
        w = QWidget()
        lay = QVBoxLayout(w)

        top = QHBoxLayout()
        lbl_view = QLabel(t('lbl_view'))
        self._ui_refs['lbl_view'] = lbl_view
        top.addWidget(lbl_view)
        view_simple = QRadioButton(t('view_simple'))
        view_detail = QRadioButton(t('view_detail'))
        view_simple.setChecked(True)
        view_simple.toggled.connect(self._refresh)
        self._ui_refs['view_simple'] = view_simple
        self._ui_refs['view_detail'] = view_detail
        self.view_simple = view_simple
        self.view_detail = view_detail
        top.addWidget(view_simple)
        top.addWidget(view_detail)
        top.addStretch()
        self.success_badge = QLabel()
        self.success_badge.setStyleSheet("font-weight: bold; font-size: 13px;")
        top.addWidget(self.success_badge)
        lay.addLayout(top)

        self.result_box = QTextEdit()
        self.result_box.setReadOnly(True)
        self.result_box.setFont(QFont("Monospace", 10))
        self.result_box.setPlaceholderText(t('ph_results'))
        lay.addWidget(self.result_box)

        btns = QHBoxLayout()
        btn_copy   = QPushButton(t('btn_copy'))
        btn_export = QPushButton(t('btn_export'))
        btn_clear  = QPushButton(t('btn_clear_r'))
        btn_copy.clicked.connect(self._copy)
        btn_export.clicked.connect(self._export)
        btn_clear.clicked.connect(self._clear)
        self._ui_refs['btn_copy']    = btn_copy
        self._ui_refs['btn_export']  = btn_export
        self._ui_refs['btn_clear_r'] = btn_clear
        btns.addWidget(btn_copy)
        btns.addWidget(btn_export)
        btns.addWidget(btn_clear)
        btns.addStretch()
        lay.addLayout(btns)

        self.tabs.addTab(w, t('tab_results'))

    # ── Helpers ──────────────────────────────────────────────────────

    def _parse(self, text):
        if self.fmt_auto.isChecked():
            val, fmt = auto_parse(text)
            self.fmt_info.setText(f"  detected: {fmt}" if CURRENT_LANG == 'en'
                                  else f"  algılanan: {fmt}")
            return val
        text = text.strip().replace('\n', '').replace(' ', '')
        if not text:
            return None
        if self.fmt_hex.isChecked():
            return int(text.lstrip('0x').lstrip('0X'), 16)
        return int(text)

    def _load_pem(self):
        path, _ = QFileDialog.getOpenFileName(
            self, t('dlg_pem'), "", "PEM Files (*.pem *.pub *.key);;All (*)")
        if not path:
            return
        try:
            with open(path) as f:
                data = f.read()
            key = RSA.import_key(data)
            self.n_edit.setPlainText(str(key.n))
            self.e_edit.setText(str(key.e))
            if key.has_private():
                self.d_edit.setText(str(key.d))
            self.key_file_path = path
            self.pem_label.setText(os.path.basename(path))
        except Exception as ex:
            QMessageBox.warning(self, t('msg_error'), t('msg_pem_err').format(ex))

    def _load_ct(self):
        path, _ = QFileDialog.getOpenFileName(self, t('dlg_ct'), "", "All (*)")
        if not path:
            return
        try:
            with open(path, "rb") as f:
                data = f.read()
            stripped = data.strip()
            try:
                c = int(stripped.decode(), 16)
            except Exception:
                c = int.from_bytes(data, "big")
            self.c_edit.setPlainText(str(c))
            self.ct_label.setText(os.path.basename(path))
        except Exception as ex:
            QMessageBox.warning(self, t('msg_error'), t('msg_file_err').format(ex))

    def _add_row(self):
        r = self.extra_table.rowCount()
        self.extra_table.insertRow(r)

    def _del_row(self):
        r = self.extra_table.currentRow()
        if r >= 0:
            self.extra_table.removeRow(r)

    def _collect_params(self):
        try:
            n_text = self.n_edit.toPlainText().strip()
            e_text = self.e_edit.text().strip()
            if not n_text:
                raise ValueError(t('msg_no_n'))
            if not e_text:
                raise ValueError(t('msg_no_e'))
            n = self._parse(n_text)
            e = self._parse(e_text)
            if n is None or e is None:
                raise ValueError("Invalid n or e")
            c_text = self.c_edit.toPlainText().strip()
            c = self._parse(c_text) if c_text else None
            d_text = self.d_edit.text().strip()
            d = self._parse(d_text) if d_text else None

            extra_n, extra_e, extra_c = [], [], []
            for row in range(self.extra_table.rowCount()):
                ni = self.extra_table.item(row, 0)
                ei = self.extra_table.item(row, 1)
                ci = self.extra_table.item(row, 2)
                if ni and ni.text().strip():
                    extra_n.append(self._parse(ni.text()))
                    extra_e.append(self._parse(ei.text()) if (ei and ei.text().strip()) else e)
                    extra_c.append(self._parse(ci.text()) if (ci and ci.text().strip()) else None)

            cm = {}
            if len(extra_n) >= 2 and len(extra_e) >= 2 and len(extra_c) >= 2:
                cm = {"e1": extra_e[0], "e2": extra_e[1],
                      "c1": extra_c[0], "c2": extra_c[1]}

            fr = {}
            c2_text = self.fr_c2.text().strip()
            if c2_text:
                fr["c2"] = self._parse(c2_text)
                fr["a"]  = self._parse(self.fr_a.text()) if self.fr_a.text().strip() else 1
                fr["b"]  = self._parse(self.fr_b.text()) if self.fr_b.text().strip() else 0

            selected = [k for k, cb in self.chk.items() if cb.isChecked()]
            return {
                "n": n, "e": e, "c": c, "d": d,
                "selected_attacks": selected,
                "key_file": self.key_file_path,
                "hastad": {"n_list": extra_n,
                           "c_list": [ci for ci in extra_c if ci is not None]},
                "common_modulus": cm,
                "franklin_reiter": fr,
            }
        except (ValueError, TypeError) as ex:
            QMessageBox.warning(self, t('msg_input_err'), str(ex))
            return None

    def _do_analysis(self):
        try:
            n_text = self.n_edit.toPlainText().strip()
            e_text = self.e_edit.text().strip()
            if not n_text or not e_text:
                QMessageBox.warning(self, t('msg_warning'), t('msg_n_e_req'))
                return
            n = self._parse(n_text)
            e = self._parse(e_text)
            if n is None or e is None:
                return
            c_text = self.c_edit.toPlainText().strip()
            c = self._parse(c_text) if c_text else None
            tips = analyze_params(n, e, c)
            lines = []
            for icon, msg in tips:
                lines.append(f"<span style='color:#ffcc00'><b>{icon}</b></span>  {msg}")
            self._ui_refs['analysis_text'].setText(
                "<br>".join(lines) if lines else t('analysis_none'))
            self._ui_refs['analysis_text'].setTextFormat(Qt.RichText)
        except Exception as ex:
            self._ui_refs['analysis_text'].setText(t('analysis_err').format(ex))

    # ── Attack Control ───────────────────────────────────────────────

    def _start(self):
        params = self._collect_params()
        if not params:
            return
        if not params["selected_attacks"]:
            QMessageBox.warning(self, t('msg_warning'), t('msg_select_atk'))
            return

        self.all_results.clear()
        self.result_box.clear()
        self.success_badge.setText("")
        self.start_btn.setVisible(False)
        self.stop_btn.setVisible(True)
        self.prog.setVisible(True)
        self.prog.setValue(0)
        self.tabs.setCurrentIndex(2)

        self.worker = AttackWorker(params)
        self.worker.progress.connect(self._on_progress)
        self.worker.attack_done.connect(self._on_done)
        self.worker.finished.connect(self._on_finished)
        self.worker.start()

    def _stop(self):
        if self.worker:
            self.worker.stop()
        self.status.setText(t('status_stopping'))

    def _on_progress(self, msg, pct):
        self.status.setText(msg)
        self.prog.setValue(pct)

    def _on_done(self, key, result):
        self.all_results[key] = result
        self._refresh()

    def _on_finished(self):
        self.start_btn.setVisible(True)
        self.stop_btn.setVisible(False)
        self.prog.setVisible(False)
        successes = sum(1 for r in self.all_results.values() if r.get("success"))
        if successes:
            self.success_badge.setStyleSheet("color: #00ff88; font-weight: bold;")
            self.success_badge.setText(t('badge_ok').format(successes))
            self.status.setText(t('fin_ok').format(successes))
        else:
            self.success_badge.setStyleSheet("color: #ff4444; font-weight: bold;")
            self.success_badge.setText(t('badge_fail'))
            self.status.setText(t('fin_fail'))

    # ── Result Formatting ────────────────────────────────────────────

    def _refresh(self):
        if not self.all_results:
            return
        html = self._fmt_simple() if self.view_simple.isChecked() else self._fmt_detail()
        self.result_box.setHtml(html)

    def _fmt_simple(self):
        p = [f"<body style='background:#0d1117;color:#e6edf3;font-family:sans-serif'>",
             f"<h2 style='color:#00ff88'>🔐 {t('html_title')}</h2>"]
        found = 0
        for key, r in self.all_results.items():
            if not r.get("success"):
                continue
            found += 1
            p.append(f"<h3 style='color:#00ff88;border-bottom:1px solid #30363d'>"
                     f"✅ {atk_name(key)}</h3>")
            p.append(f"<p><b>{t('html_method')}:</b> {r.get('desc', '')}</p>")
            dec = r.get("decoded")
            if dec:
                p.append(f"<p><b>{t('html_decoded')}:</b></p>"
                         f"<pre style='background:#161b22;padding:10px;border-radius:4px;"
                         f"border-left:3px solid #00ff88;color:#ffdd00'>{dec}</pre>")
            m = r.get("message")
            if m is not None and not dec:
                p.append(f"<p><b>{t('html_msg_int')}:</b> <code>{m}</code></p>")
            for k in ("p", "q", "d"):
                if k in r:
                    v = str(r[k])
                    p.append(f"<p><b>{k}:</b> <code>{v[:80]}{'…' if len(v)>80 else ''}</code></p>")
            if "factors" in r:
                p.append(f"<p><b>{t('html_factors')} ({len(r['factors'])}):</b> "
                         f"{', '.join(str(f)[:20]+'…' for f in r['factors'][:4])}</p>")
            if "output" in r:
                out = r["output"].replace("<", "&lt;").replace(">", "&gt;")
                p.append(f"<pre style='background:#161b22;padding:8px;font-size:10px;"
                         f"max-height:250px;overflow-y:auto'>{out[:3000]}</pre>")
        if not found:
            p.append(f"<p style='color:#ff4444'>{t('html_no_result')}</p>"
                     f"<ul style='color:#aaa'>{t('html_tips')}</ul>")
        p.append("</body>")
        return "".join(p)

    def _fmt_detail(self):
        p = [f"<body style='background:#0d1117;color:#e6edf3;font-family:sans-serif'>",
             f"<h2 style='color:#00ff88'>🔐 {t('html_dtitle')}</h2>"]
        for key, r in self.all_results.items():
            ok = r.get("success")
            col = "#00ff88" if ok else "#555"
            icon = "✅" if ok else "❌"
            p.append(f"<h3 style='color:{col}'>{icon} {atk_name(key)}</h3>")
            status_lbl = t('html_ok') if ok else t('html_fail_lbl')
            p.append(f"<p><b>{t('html_status')}:</b> {status_lbl} — {r.get('desc', '')}</p>")
            if ok:
                dec = r.get("decoded")
                if dec:
                    p.append(f"<p><b>{t('html_decoded')}:</b></p>"
                             f"<pre style='background:#161b22;padding:10px;border-radius:4px;"
                             f"border-left:3px solid #00ff88;color:#ffdd00'>{dec}</pre>")
                m = r.get("message")
                if m is not None:
                    ms = str(m)
                    p.append(f"<p><b>{t('html_msg_int')}:</b> <code>"
                             f"{ms[:120]}{'…' if len(ms)>120 else ''}</code></p>")
                    try:
                        hx = hex(m)
                        p.append(f"<p><b>{t('html_msg_hex')}:</b> <code>"
                                 f"{hx[:120]}{'…' if len(hx)>120 else ''}</code></p>")
                    except Exception:
                        pass
                for k in ("p", "q", "d"):
                    if k in r:
                        v = str(r[k])
                        p.append(f"<p><b>{k}:</b> <code>"
                                 f"{v[:100]}{'…' if len(v)>100 else ''}</code></p>")
                if "factors" in r:
                    p.append(f"<p><b>{t('html_factors')}:</b> {r['factors']}</p>")
                if "found" in r:
                    p.append(f"<p><b>{t('html_found')}:</b> {r['found']}</p>")
                if "output" in r:
                    out = r["output"].replace("<", "&lt;").replace(">", "&gt;")
                    p.append(f"<pre style='background:#161b22;padding:8px;font-size:10px;"
                             f"max-height:300px;overflow-y:auto'>{out[:4000]}</pre>")
            p.append("<hr style='border-color:#30363d'>")
        p.append("</body>")
        return "".join(p)

    def _copy(self):
        QApplication.clipboard().setText(self.result_box.toPlainText())
        self.status.setText(t('status_copied'))

    def _export(self):
        path, _ = QFileDialog.getSaveFileName(
            self, t('dlg_export'), t('export_default'),
            "Text (*.txt);;HTML (*.html);;All (*)")
        if path:
            with open(path, "w", encoding="utf-8") as f:
                f.write(self.result_box.toHtml() if path.endswith(".html")
                        else self.result_box.toPlainText())
            self.status.setText(f"Saved: {path}" if CURRENT_LANG == 'en'
                                else f"Kaydedildi: {path}")

    def _clear(self):
        self.all_results.clear()
        self.result_box.clear()
        self.success_badge.setText("")


# ─── Style ───────────────────────────────────────────────────────────

DARK_STYLE = """
QMainWindow, QWidget { background:#0d1117; color:#e6edf3; font-size:12px; }
QGroupBox {
    border:1px solid #30363d; border-radius:6px;
    margin-top:10px; padding-top:10px;
    font-weight:bold; color:#58a6ff; font-size:11px;
}
QGroupBox::title { subcontrol-origin:margin; left:8px; padding:0 4px; }
QTextEdit, QLineEdit {
    background:#161b22; border:1px solid #30363d; border-radius:4px;
    padding:4px 6px; color:#e6edf3; font-family:'Courier New',monospace; font-size:11px;
}
QTextEdit:focus, QLineEdit:focus { border:1px solid #58a6ff; }
QPushButton {
    background:#21262d; border:1px solid #30363d;
    border-radius:6px; padding:5px 12px; color:#e6edf3;
}
QPushButton:hover { background:#30363d; border-color:#58a6ff; color:#fff; }
QPushButton:pressed { background:#1f6feb; }
QTabWidget::pane { border:1px solid #30363d; border-radius:6px; margin-top:-1px; }
QTabBar::tab {
    background:#161b22; border:1px solid #30363d;
    padding:7px 18px; border-radius:4px 4px 0 0;
    margin-right:3px; color:#8b949e;
}
QTabBar::tab:selected { background:#1f6feb; color:#fff; }
QTabBar::tab:hover:!selected { background:#21262d; color:#e6edf3; }
QCheckBox { spacing:7px; }
QCheckBox::indicator {
    width:14px; height:14px; border:1px solid #30363d;
    border-radius:3px; background:#161b22;
}
QCheckBox::indicator:checked { background:#1f6feb; border-color:#58a6ff; }
QRadioButton { spacing:6px; }
QRadioButton::indicator {
    width:13px; height:13px; border:1px solid #30363d;
    border-radius:7px; background:#161b22;
}
QRadioButton::indicator:checked { background:#1f6feb; border-color:#58a6ff; }
QProgressBar {
    border:1px solid #30363d; border-radius:4px; background:#161b22;
    text-align:center; color:#e6edf3; height:14px;
}
QProgressBar::chunk {
    background:qlineargradient(x1:0,y1:0,x2:1,y2:0,stop:0 #1f6feb,stop:1 #00ff88);
    border-radius:3px;
}
QTableWidget { background:#161b22; border:1px solid #30363d; gridline-color:#21262d; }
QTableWidget::item { padding:3px; }
QHeaderView::section { background:#21262d; border:1px solid #30363d; padding:4px; color:#8b949e; }
QScrollBar:vertical { background:#161b22; width:10px; border-radius:5px; }
QScrollBar::handle:vertical { background:#30363d; border-radius:5px; min-height:20px; }
QToolTip {
    background:#161b22; color:#e6edf3;
    border:1px solid #58a6ff; padding:4px; border-radius:4px;
}
"""

if __name__ == "__main__":
    app = QApplication(sys.argv)
    app.setStyle("Fusion")
    win = RSACtfGui()
    win.show()
    win.showMaximized()
    sys.exit(app.exec_())
