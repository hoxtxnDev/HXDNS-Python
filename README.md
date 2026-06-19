```
                     ▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓
                  ▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓
                ▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓
              ▓▓▓▓▓▓▓▓▓▓▓▓▓▓░░░░░░░░░▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓
             ▓▓▓▓▓▓▓▓▓▓▓▓▓▓░░░░░░░░░░░░░▓▓▓▓▓▓▓▓▓▓▓▓▓
            ▓▓▓▓▓▓▓▓▓▓▓▓▓▓░░░░░░░░░░░░░░░▓▓▓▓▓▓▓▓▓▓▓▓▓
           ▓▓▓▓▓▓▓▓▓▓▓▓▓▓░░░███░░░░░███░░▓▓▓▓▓▓▓▓▓▓▓▓▓
           ▓▓▓▓▓▓▓▓▓▓▓▓▓▓░░░░░░░░░░░░░░░░▓▓▓▓▓▓▓▓▓▓▓▓▓
            ▓▓▓▓▓▓▓▓▓▓▓▓▓░░░░░░░░░░░░░░░▓▓▓▓▓▓▓▓▓▓▓▓▓
             ▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓░░░░░░░░░▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓
              ▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓
                ▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓
                  ▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓
                       ▒▒▒▒▒▒▒▒▒▒▒▒▒▒▒
                       ▒▒  HXDNS  ▒▒
                       ▒▒▒▒▒▒▒▒▒▒▒▒▒▒▒

              👁️  DNS Recon Tool  👁️
         Multi-threaded · Stdlib only · RFC 1035
```

---

## 📋 **Table of Contents** / Índice

| EN | ES |
|---|---|
| 1. [Features](#-features) | 1. [Características](#-features) |
| 2. [Installation](#-installation) | 2. [Instalación](#-installation) |
| 3. [Usage](#-usage) | 3. [Uso](#-usage) |
| 4. [Examples](#-examples) | 4. [Ejemplos](#-examples) |
| 5. [Output](#-output) | 5. [Salida](#-output) |
| 6. [Testing](#-testing) | 6. [Pruebas](#-testing) |
| 7. [Compatibility](#-compatibility) | 7. [Compatibilidad](#-compatibility) |
| 8. [Disclaimer](#%EF%B8%8F-disclaimer) | 8. [Descargo](#%EF%B8%8F-disclaimer) |

---

## 🚀 **Features** · Características

| # | EN | ES |
|---|----|----|
| 1 | Subdomain enumeration via wordlist brute-force | Enumeración de subdominios por diccionario |
| 2 | Full record resolution: A, AAAA, MX, NS, TXT, CNAME, SOA | Resolución completa de registros DNS |
| 3 | Zone transfer (AXFR) against all NS servers | Transferencia de zona AXFR |
| 4 | Reverse PTR lookup for discovered IPs | Búsqueda inversa PTR |
| 5 | Concurrent resolution via `ThreadPoolExecutor` | Resolución concurrente por hilos |
| 6 | Structured JSON output for pipelines | Salida JSON estructurada |
| 7 | Zero external dependencies (stdlib only) | Cero dependencias externas |
| 8 | Semantic exit codes | Códigos de salida semánticos |

---

## 📦 **Installation** · Instalación

```bash
# Clone / Clonar
git clone https://github.com/hoxtxnDev/hxdns.git
cd hxdns

# No dependencies needed! Just run.
# Sin dependencias. Solo ejecutar.
python hxdns.py --help
```

> ✅ **Zero dependencies.** Only Python 3.8+ required.  
> ✅ **Cero dependencias.** Solo Python 3.8+ requerido.

---

## 🔧 **Usage** · Uso

```
python hxdns.py -d <DOMAIN> [OPTIONS]
```

### Arguments / Argumentos

| Argument | EN | ES | Default |
|----------|----|----|---------|
| `-d` `--domain` | Target domain or IP | Dominio o IP objetivo | **required** |
| `-w` `--wordlist` | Subdomain wordlist path | Ruta al diccionario | `None` |
| `--resolvers` | Comma-separated DNS servers | Servidores DNS separados por coma | `8.8.8.8,1.1.1.1,9.9.9.9` |
| `--threads` | Concurrent threads | Hilos concurrentes | `50` |
| `--timeout` | Query timeout in seconds | Timeout por consulta | `2.0` |
| `--reverse` | Enable PTR reverse lookup | Activar PTR inverso | `False` |
| `--output` | Output format: `text` or `json` | Formato de salida | `text` |
| `-v` `--verbose` | Verbose output to stderr | Salida detallada a stderr | `False` |

---

## 💻 **Examples** · Ejemplos

### Basic scan · Escaneo básico

```bash
python hxdns.py -d example.com
```

### With wordlist · Con diccionario

```bash
python hxdns.py -d example.com -w subdomains.txt --threads 100
```

### JSON output · Salida JSON

```bash
python hxdns.py -d example.com --resolvers 8.8.8.8,1.1.1.1 --output json
```

### Reverse PTR · PTR inverso

```bash
python hxdns.py -d 192.168.1.1 --reverse
```

### Full scan · Escaneo completo

```bash
python hxdns.py -d example.com \
  -w /usr/share/wordlists/subdomains.txt \
  --threads 200 \
  --timeout 3 \
  --resolvers 8.8.8.8,1.1.1.1,9.9.9.9 \
  --reverse \
  --output json \
  -v
```

---

## 📄 **Output** · Salida

### Text format (default)

```
+----------------------------------------------------+
|                    hxdns  v1.0.0                   |
|           DNS Reconnaissance - Seguridad DNS       |
|              (c) 2026 @hoxtxnDev - MIT             |
+----------------------------------------------------+

  [*] Target / Objetivo  : example.com
  [*] Wordlist           : -

  > A (2)
    example.com                              93.184.216.34
    example.com                              2606:2800:220:1:248:1893:25c8:1946

  > MX (1)
    example.com                              0 .

  > NS (2)
    example.com                              a.iana-servers.net
    example.com                              b.iana-servers.net

  > SOA (1)
    example.com                              ns.icann.org noc.dns.icann.org

  > Subdomains (3):
    * www.example.com
    * mail.example.com
    * ftp.example.com

-------------------------------------------------------
  [+] Scan complete: 12.45s - 9 records
```

### JSON format

```json
{
  "target": "example.com",
  "records": [
    {
      "hostname": "example.com",
      "record_type": "A",
      "value": "93.184.216.34",
      "source": "resolution"
    }
  ],
  "subdomains": ["www.example.com", "mail.example.com"],
  "axfr_success": [],
  "errors": [],
  "duration_s": 12.45,
  "total_records": 8
}
```

### Exit codes · Códigos de salida

| Code | Meaning (EN) | Significado (ES) |
|------|--------------|------------------|
| `0`  | Findings present | Hallazgos encontrados |
| `1`  | Fatal error — nothing resolved | Error fatal — nada resuelto |
| `2`  | Clean run, no results | Escaneo limpio sin resultados |
| `130`| Interrupted by user (Ctrl+C) | Interrumpido por el usuario |

---

## 🧪 **Testing** · Pruebas

### Syntax check / Verificación de sintaxis

```bash
python -c "import py_compile; py_compile.compile('hxdns.py', doraise=True)"
```

### Quick smoke test / Prueba rápida

```bash
# JSON output (fast, no wordlist)
python hxdns.py -d example.com --timeout 2 --output json

# Text output with verbose
python hxdns.py -d example.com --timeout 2 -v
```

### Test with wordlist (if available)

```bash
# Create a minimal test wordlist
echo -e "www\nmail\nftp\napi" > test_words.txt

# Run brute-force
python hxdns.py -d example.com -w test_words.txt --threads 10
```

### Known working domains for testing

| Domain | Purpose |
|--------|---------|
| `example.com` | ICANN reserved — safe for testing |
| `google.com` | Real-world DNS (has all record types) |
| `127.0.0.1` | Reverse PTR (localhost) |

### Exit code testing / Prueba de códigos de salida

```bash
python hxdns.py -d example.com --timeout 2
echo "Exit: $?"
```

---

## 🔌 **Compatibility** · Compatibilidad

| Platform | Status | Notes |
|----------|--------|-------|
| **Python 3.8+** | ✅ Full | All features work |
| **Python 3.7** | ⚠️ Limited | Remove `from __future__ import annotations` |
| **Windows** | ✅ Full | Tested on 10/11 — Server 2019+ |
| **Linux** | ✅ Full | Tested on Ubuntu 20.04+, Debian, Arch |
| **macOS** | ✅ Full | Tested on 12+ (Monterey) |
| **Docker** | ✅ Full | See Docker section below |
| **Termux (Android)** | ✅ Full | Python 3.11+ via `pkg install python` |
| **WSL** | ✅ Full | Windows Subsystem for Linux |
| **BSD** | ✅ Likely | Not tested, but stdlib should work |

### Docker

```dockerfile
FROM python:3.12-alpine
COPY hxdns.py /usr/local/bin/hxdns
RUN chmod +x /usr/local/bin/hxdns
ENTRYPOINT ["hxdns"]
```

```bash
docker build -t hxdns .
docker run --rm hxdns -d example.com
```

### ASCII-safe output

All output uses only **ASCII characters** for maximum terminal compatibility.  
Works on any terminal emulator — including `cmd.exe`, PowerShell, `xterm`, `PuTTY`, serial consoles.

---

## ⚠️ **Disclaimer** · Descargo de responsabilidad

```
╔══════════════════════════════════════════════════════════════════╗
║                          DISCLAIMER                            ║
║                      DESCARGO DE RESPONSABILIDAD                ║
╠══════════════════════════════════════════════════════════════════╣
║                                                                ║
║  EN: This tool is intended for authorized security testing     ║
║  and educational purposes only. The author takes no            ║
║  responsibility for any misuse or damage caused by this        ║
║  tool. Unauthorized scanning of systems you do not own or      ║
║  have explicit permission to test is illegal in many           ║
║  jurisdictions.                                                ║
║                                                                ║
║  ES: Esta herramienta es únicamente para pruebas de            ║
║  seguridad autorizadas y fines educativos. El autor no se      ║
║  hace responsable por el mal uso o daños causados por esta     ║
║  herramienta. Escanear sistemas sin autorización explícita     ║
║  es ilegal en muchas jurisdicciones.                           ║
║                                                                ║
║  By using this software you agree to:                          ║
║  · Use it only on systems you own or have permission to test   ║
║  · Comply with all applicable laws and regulations             ║
║  · Not use it for any malicious or harmful purposes            ║
║                                                                ║
║  Al usar este software aceptas:                                ║
║  · Usarlo solo en sistemas propios o con permiso explícito     ║
║  · Cumplir con todas las leyes y regulaciones aplicables       ║
║  · No usarlo para fines maliciosos o dañinos                   ║
║                                                                ║
╚══════════════════════════════════════════════════════════════════╝
```

---

## 📚 **Version History** / Historial de versiones

| Version | Date | Changes |
|---------|------|---------|
| **v1.0.0** | 2026-06-18 | Initial release — all core features |

---

## 🤝 **Contribute** · Contribuir

**hxdns** is open-source and welcomes contributions of all kinds:

| Area | EN | ES |
|------|----|-----|
| 🐛 **Bugs** | Open an issue with reproduction steps | Abre un issue con pasos para reproducir |
| 💡 **Ideas** | Feature requests via GitHub Issues | Solicitudes de funcionalidad |
| 🔧 **Code** | PRs reviewed within 72h | PRs revisados dentro de 72h |
| 📖 **Docs** | Translations, examples, typos | Traducciones, ejemplos, erratas |
| 🧪 **Testing** | Add test cases for edge scenarios | Añadir casos de prueba |

```bash
# Contribute in 3 steps / Contribuye en 3 pasos
git clone https://github.com/hoxtxnDev/hxdns.git
cd hxdns
# ... hack, hack, hack ...
git commit -m "feat: your contribution"
git push origin main
```

> 💬 **Questions?** Open a [Discussion](https://github.com/hoxtxnDev/hxdns/discussions)  
> 💬 **¿Preguntas?** Abre un [Discussion](https://github.com/hoxtxnDev/hxdns/discussions)

---

<div align="center">

**hxdns** · © 2026 **[@hoxtxnDev](https://github.com/hoxtxnDev)** · MIT License  
Made with 👁️ for the security community

⭐ **Star · Fork · PR — every contribution matters**  
⭐ **Estrella · Fork · PR — cada contribución cuenta**

</div>
