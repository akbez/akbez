#!/usr/bin/env python3
"""
mini_sec_toolkit.py
Basit, eğitim amaçlı bir siber güvenlik araç çantası (lab/test için).
Kullanım: python3 mini_sec_toolkit.py
NOT: Bazı fonksiyonlar root/sudo gerektirebilir veya ek kütüphaneler (paramiko, requests, bs4) isteyebilir.
"""

import sys
import socket
import hashlib
import threading
import time

# Optional imports handled gracefully
try:
    import paramiko
except Exception:
    paramiko = None

try:
    import requests
    from bs4 import BeautifulSoup
except Exception:
    requests = None
    BeautifulSoup = None

# ---------- UTILITIES ----------
def banner():
    print("="*60)
    print("Mini Sec Toolkit — Eğitim & Lab Amaçlı".center(60))
    print("="*60)

def get_input(prompt):
    try:
        return input(prompt)
    except KeyboardInterrupt:
        print("\nÇıkılıyor.")
        sys.exit(0)

# ---------- PORT SCANNER ----------
def port_scanner(target, ports, timeout=1.0, threads=100):
    """Basit TCP connect port tarayıcı (multi-thread)."""
    print(f"[i] Tarama hedefi: {target}")
    open_ports = []
    lock = threading.Lock()
    q = ports.copy()

    def worker():
        while True:
            with lock:
                if not q:
                    return
                port = q.pop()
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(timeout)
            try:
                res = s.connect_ex((target, port))
                if res == 0:
                    print(f"[+] Port {port} açık")
                    open_ports.append(port)
            except Exception:
                pass
            finally:
                s.close()

    ths = []
    for _ in range(min(threads, max(1, len(ports)))):
        t = threading.Thread(target=worker, daemon=True)
        t.start()
        ths.append(t)
    for t in ths:
        t.join()
    print(f"[i] Açık portlar: {sorted(open_ports)}")
    return sorted(open_ports)

# ---------- SSH BRUTE (WORDLIST) ----------
def ssh_brute(target, username, wordlist_path, port=22, timeout=5):
    """Paramiko ile çok basit SSH parola denemesi. paramiko yüklü olmalı."""
    if paramiko is None:
        print("[!] Paramiko yüklü değil. `pip install paramiko`")
        return None
    if not paramiko:
        return None
    ssh = paramiko.SSHClient()
    ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    try:
        with open(wordlist_path, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                pwd = line.strip()
                if not pwd:
                    continue
                try:
                    ssh.connect(target, port=port, username=username, password=pwd, timeout=timeout)
                    print(f"[+] Şifre bulundu: {pwd}")
                    ssh.close()
                    return pwd
                except paramiko.AuthenticationException:
                    print(f"[-] Hatalı: {pwd}")
                except Exception as e:
                    print(f"[!] Hata: {e}")
                    time.sleep(0.5)
    except FileNotFoundError:
        print("[!] Wordlist bulunamadı.")
    return None

# ---------- BASİT WEB CRAWLER (LINK BULMA) ----------
def web_crawler(start_url, max_links=50):
    """requests + BeautifulSoup gerekli. Belirli bir sitedeki linkleri listeler."""
    if requests is None or BeautifulSoup is None:
        print("[!] requests veya bs4 yüklü değil. `pip install requests beautifulsoup4`")
        return []
    discovered = set()
    to_visit = [start_url]
    while to_visit and len(discovered) < max_links:
        url = to_visit.pop(0)
        try:
            r = requests.get(url, timeout=5)
            soup = BeautifulSoup(r.text, "html.parser")
            for a in soup.find_all("a", href=True):
                href = a['href']
                if href.startswith("http"):
                    if href not in discovered:
                        discovered.add(href)
                        to_visit.append(href)
                        print("[*] Bulundu:", href)
                        if len(discovered) >= max_links:
                            break
        except Exception as e:
            print(f"[!] İstek hatası {url}: {e}")
    print(f"[i] Toplam bulunan link: {len(discovered)}")
    return list(discovered)

# ---------- HASH KIRMA (MD5) ----------
def md5_cracker(hash_to_crack, wordlist_path):
    """Sözlük tabanlı MD5 kırıcı (küçük wordlistler için)."""
    try:
        with open(wordlist_path, "r", encoding="utf-8", errors="ignore") as f:
            for w in f:
                w = w.strip()
                if hashlib.md5(w.encode()).hexdigest() == hash_to_crack.lower():
                    print(f"[+] Hash çözüldü: {w}")
                    return w
    except FileNotFoundError:
        print("[!] Wordlist bulunamadı.")
    print("[-] Çözülemedi.")
    return None

# ---------- PACKET SNIFFER (Basit) ----------
def packet_sniffer(limit=10):
    """Basit raw socket tabanlı paket dinleyici. Linux'ta sudo gerektirir."""
    print("[i] Paket dinleyici root gerektirir. ctrl+c ile çıkış.")
    try:
        s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(3))
    except Exception as e:
        print("[!] Raw socket açılamadı:", e)
        return
    count = 0
    try:
        while count < limit:
            raw_data, addr = s.recvfrom(65535)
            print(f"[{count+1}] Paket uzunluğu: {len(raw_data)} bytes — Kaynak: {addr}")
            count += 1
    except KeyboardInterrupt:
        print("\nÇıkılıyor.")
    except Exception as e:
        print("[!] Hata:", e)
    finally:
        s.close()

# ---------- MENÜ ----------
def menu():
    while True:
        banner()
        print("1) Port Tarama")
        print("2) SSH Brute (wordlist)")
        print("3) Web Crawler (link bulma)")
        print("4) MD5 Hash Kırma (wordlist)")
        print("5) Packet Sniffer (root gerekli)")
        print("0) Çıkış")
        choice = get_input("Seçim: ").strip()
        if choice == "1":
            tgt = get_input("Hedef IP/Hostname: ").strip()
            ports_input = get_input("Portlar (virgülle ayrılmış, örn: 21,22,80 veya aralık 1-1024): ").strip()
            ports = []
            if "-" in ports_input:
                a,b = ports_input.split("-")
                ports = list(range(int(a), int(b)+1))
            else:
                ports = [int(p.strip()) for p in ports_input.split(",") if p.strip().isdigit()]
            port_scanner(tgt, ports)
            get_input("Devam etmek için ENTER...")
        elif choice == "2":
            if paramiko is None:
                print("[!] paramiko yüklü değil. `pip install paramiko`")
                get_input("ENTER ile geri")
                continue
            tgt = get_input("Hedef IP: ").strip()
            user = get_input("Kullanıcı adı: ").strip()
            wordlist = get_input("Wordlist dosya yolu: ").strip()
            ssh_brute(tgt, user, wordlist)
            get_input("Devam etmek için ENTER...")
        elif choice == "3":
            if requests is None or BeautifulSoup is None:
                print("[!] requests/bs4 eksik. `pip install requests beautifulsoup4`")
                get_input("ENTER ile geri")
                continue
            url = get_input("Başlangıç URL'si (http://...): ").strip()
            web_crawler(url)
            get_input("Devam etmek için ENTER...")
        elif choice == "4":
            h = get_input("MD5 hash: ").strip()
            wl = get_input("Wordlist yolu: ").strip()
            md5_cracker(h, wl)
            get_input("Devam etmek için ENTER...")
        elif choice == "5":
            lim = get_input("Kaç paket gösterilsin (örn 10): ").strip()
            try:
                lim = int(lim)
            except:
                lim = 10
            packet_sniffer(lim)
            get_input("Devam etmek için ENTER...")
        elif choice == "0":
            print("Güle güle.")
            break
        else:
            print("Geçersiz seçim.")

if __name__ == "__main__":
    menu()
