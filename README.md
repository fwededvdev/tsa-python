# python-tsa

RFC-3161-kompatibler **Time-Stamp Authority (TSA) Service** in Python — kompatibel zum
Wire-Protokoll von [freetsa.org](https://freetsa.org) (gleiche HTTP-Schnittstelle,
`application/timestamp-query` / `application/timestamp-reply`). Signiert wird mit einem
**Zertifikat, das von der eigenen CA ausgestellt wurde** (EKU `id-kp-timeStamping`,
1.3.6.1.5.5.7.3.8).

Clients wie `openssl ts` funktionieren direkt, z. B.:

```sh
openssl ts -query -data file.bin -sha256 -out req.der
curl -s -H "Content-Type: application/timestamp-query" \
     --data-binary @req.der http://localhost:8080/ -o reply.der
openssl ts -verify -queryfile req.der -in reply.der -CAfile ca.crt -untrusted tsa.crt
```

## Voraussetzungen

- Python >= 3.9
- Pakete: `asn1crypto`, `cryptography` (`pip install -r requirements.txt`)

## Eigene CA und TSA-Zertifikat erstellen

```sh
python3 scripts/make_tsa_cert.py --outdir ./pki --tsa-cn tsa.example.org --tsa-dns tsa.example.org
```

legt in `./pki/` ab: `ca.crt`, `ca.key`, `tsa.crt`, `tsa.key`, `tsa-chain.crt`.

## Service starten

```sh
pip install .
tsa-server --cert ./pki/tsa.crt --key ./pki/tsa.key --chain ./pki/ca.crt \
           --serial-file /var/lib/tsa-server/serial --host 0.0.0.0 --port 8080 \
           --policy 1.3.6.1.4.1.<eigener-ARC>.1
```

| Option | Bedeutung |
|---|---|
| `--cert` | TSA-Zertifikat (PEM), von eigener CA ausgestellt |
| `--key` | privater Schlüssel zum Zertifikat (RSA oder EC) |
| `--chain` | optionale PEM-Kette (Zwischen-/CA-Zertifikate), wird im Token eingebettet |
| `--serial-file` | Datei mit fortlaufendem Seriennummern-Zähler |
| `--policy` | Policy-OID, die in den Tokens angekündigt wird |
| `--host` / `--port` | Bind-Adresse (Default `0.0.0.0:8080`) |

Unterstützte Hash-Algorithmen: SHA-1, SHA-224, SHA-256, SHA-384, SHA-512
(aus der `messageImprint` der Anfrage übernommen; MD5/MD2 werden mit
`badAlg` abgelehnt). Nonce und `certReq` werden unterstützt.

## Tests

```sh
pip install -e .
python -m unittest discover -s tests -v
```

Die Tests erzeugen eine Test-CA, signieren Tokens und verifizieren sie mit dem
`openssl ts`-CLI (Interop-Test über HTTP).

## Debian-Paket

Im Verzeichnis `debian/` liegt ein vollständiges Packaging. **Jeder Git-Tag `v*.*.*`
baut automatisch ein `.deb` und veröffentlicht es als GitHub-Release**
(siehe `.github/workflows/release.yml`):

```sh
git tag v0.1.0 && git push origin v0.1.0
```

Lokaler Build (auf einem Debian-System mit `debhelper`, `dh-python`,
`pybuild-plugin-pyproject`):

```sh
dpkg-buildpackage -us -uc -b
```

Das Paket `tsa-server` installiert:

- `/usr/bin/tsa-server` (Konsolen-Einstiegspunkt)
- systemd-Unit `tsa-server.service` (Konfiguration über `/etc/default/tsa-server`)
- Zertifikatsverzeichnis `/etc/tsa-server/` und State-Dir `/var/lib/tsa-server/`

Konfiguration unter `/etc/default/tsa-server`:

```
TSA_CERT=/etc/tsa-server/tsa.crt
TSA_KEY=/etc/tsa-server/tsa.key
TSA_CHAIN=/etc/tsa-server/ca.crt
TSA_SERIAL=/var/lib/tsa-server/serial
TSA_HOST=0.0.0.0
TSA_PORT=8080
TSA_POLICY=1.3.6.1.4.1.99999.1.1
```

Danach: `systemctl enable --now tsa-server`.

## Lizenz

MIT, siehe [LICENSE](LICENSE).
