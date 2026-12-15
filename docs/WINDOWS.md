# Setup unter Windows (CA, TSA-Zertifikat, Dienst, Client)

## 1. Voraussetzungen auf dem Windows-Host

- **Python 3.9+** von https://www.python.org (beim Installieren „Add python.exe to PATH“ aktivieren)
- **OpenSSL für Windows** (z. B. `winget install -e --id ShiningLight.OpenSSL` oder https://slproweb.com/products/Win32OpenSSL.html)
- Projekt holen und Abhängigkeiten installieren:

```powershell
pip install asn1crypto cryptography
git clone https://github.com/fwededvdev/python-tsa.git
cd python-tsa
pip install .
```

## 2. Eigene CA und TSA-Zertifikat erstellen

### Variante A: mit dem mitgelieferten Skript (empfohlen)

```powershell
python scripts\make_tsa_cert.py --outdir C:\tsa\pki --tsa-cn tsa.example.org --tsa-dns tsa.example.org
```

Legt in `C:\tsa\pki` ab: `ca.crt`, `ca.key`, `tsa.crt`, `tsa.key`, `tsa-chain.crt`.
Das TSA-Zertifikat enthält das kritische EKU `id-kp-timeStamping` (1.3.6.1.5.5.7.3.8).

### Variante B: nativ mit OpenSSL

```powershell
# CA
openssl req -x509 -newkey rsa:3072 -keyout ca.key -out ca.crt -days 3650 -nodes ^
  -subj "/CN=Firma TSA Root CA" ^
  -addext "basicConstraints=critical,CA:TRUE" ^
  -addext "keyUsage=critical,keyCertSign,cRLSign"

# TSA-Schluessel + CSR
openssl req -newkey rsa:3072 -keyout tsa.key -out tsa.csr -nodes -subj "/CN=tsa.example.org"

# Erweiterungen fuer das TSA-Zertifikat
@"
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=critical,1.3.6.1.5.5.7.3.8
subjectAltName=DNS:tsa.example.org
"@ | Out-File -Encoding ascii tsa-ext.cnf

# Zertifikat von der CA signieren lassen
openssl x509 -req -in tsa.csr -CA ca.crt -CAkey ca.key -CAcreateserial -out tsa.crt -days 825 -extfile tsa-ext.cnf
```

## 3. TSA-Dienst starten (Windows)

```powershell
tsa-server --cert C:\tsa\pki\tsa.crt --key C:\tsa\pki\tsa.key --chain C:\tsa\pki\ca.crt `
           --serial-file C:\tsa\serial.txt --host 0.0.0.0 --port 8080
```

Als Windows-Dienst z. B. mit **NSSM** einrichten:

```powershell
winget install -e --id NSSM.NSSM
nssm install tsa-server "C:\Python312\python.exe" "-m tsa_server.server --cert C:\tsa\pki\tsa.crt --key C:\tsa\pki\tsa.key --chain C:\tsa\pki\ca.crt --serial-file C:\tsa\serial.txt --host 0.0.0.0 --port 8080"
nssm start tsa-server
```

Firewall: Port 8080 (TCP) eingehend freigeben. Für TLS einen Reverse Proxy (IIS/ARR oder nginx) davor schalten.

## 4. Client-Konfiguration umstellen (statt freetsa.org)

```json
"tsa": {
  "enabled": true,
  "url": "http://<tsa-host>:8080/",
  "timeout_seconds": 10,
  "root_path": "C:\\tsa\\pki\\ca.crt"
}
```

- `url`: Endpoint eures Dienstes (POST auf beliebigen Pfad, `application/timestamp-query`).
- `root_path`: **CA-Zertifikat**, das das TSA-Zertifikat ausgestellt hat (`ca.crt`) — nicht die freetsa-Root.

## 5. Verifikation (openssl ts)

```powershell
openssl ts -query -data datei.bin -sha256 -out req.der
curl -s -H "Content-Type: application/timestamp-query" --data-binary @req.der http://<tsa-host>:8080/ -o reply.der
openssl ts -verify -queryfile req.der -in reply.der -CAfile C:\tsa\pki\ca.crt -untrusted C:\tsa\pki\tsa.crt
# erwartet: Verification: OK
```
