# Cloudflare UFW Sync

[![Tests](https://github.com/somethingwithproof/cloudflare-ufw-sync/actions/workflows/tests.yml/badge.svg?branch=main)](https://github.com/somethingwithproof/cloudflare-ufw-sync/actions/workflows/tests.yml)
[![Quality Gate](https://sonarcloud.io/api/project_badges/measure?project=somethingwithproof_cloudflare-ufw-sync&metric=alert_status)](https://sonarcloud.io/summary/new_code?id=somethingwithproof_cloudflare-ufw-sync)
[![Release](https://img.shields.io/github/v/release/somethingwithproof/cloudflare-ufw-sync)](https://github.com/somethingwithproof/cloudflare-ufw-sync/releases)
[![Python](https://img.shields.io/python/required-version-toml?tomlFilePath=https://raw.githubusercontent.com/somethingwithproof/cloudflare-ufw-sync/main/pyproject.toml)](../../../pyproject.toml)
[![License](https://img.shields.io/badge/license-MIT-blue)](../../../LICENSE)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/somethingwithproof/cloudflare-ufw-sync/badge)](https://scorecard.dev/viewer/?uri=github.com/somethingwithproof/cloudflare-ufw-sync)

**Languages:** [English](../../../README.md) · [Deutsch](../de/README.md) · [Español](../es/README.md) · [Français](../fr/README.md) · [Italiano](../it/README.md) · [Português (BR)](../pt-BR/README.md) · [Nederlands](../nl/README.md) · [Русский](../ru/README.md) · [Українська](../uk/README.md) · [日本語](../ja/README.md) · [한국어](../ko/README.md) · [简体中文](../zh-CN/README.md) · [繁體中文](../zh-TW/README.md) · [العربية](../ar/README.md) · [हिन्दी](../hi/README.md) · [Polski](../pl/README.md) · [Türkçe](../tr/README.md) · [Svenska](../sv/README.md) · [Tiếng Việt](../vi/README.md) · [Bahasa Indonesia](../id/README.md)

<details><summary>More languages (25 African &amp; Asian locales)</summary>

[Afrikaans](../af-ZA/README.md) · [አማርኛ](../am-ET/README.md) · [العربية (مصر)](../ar-EG/README.md) · [العربية (المغرب)](../ar-MA/README.md) · [বাংলা](../bn/README.md) · [فارسی](../fa/README.md) · [Filipino](../fil/README.md) · [Français (Maroc)](../fr-MA/README.md) · [Français (Sénégal)](../fr-SN/README.md) · [Hausa](../ha-NG/README.md) · [עברית](../he/README.md) · [Igbo](../ig-NG/README.md) · [Malagasy](../mg-MG/README.md) · [मराठी](../mr/README.md) · [Bahasa Melayu](../ms/README.md) · **Kinyarwanda** · [Soomaali](../so-SO/README.md) · [Kiswahili](../sw-KE/README.md) · [தமிழ்](../ta/README.md) · [తెలుగు](../te/README.md) · [ไทย](../th/README.md) · [اردو](../ur/README.md) · [isiXhosa](../xh-ZA/README.md) · [Yorùbá](../yo-NG/README.md) · [isiZulu](../zu-ZA/README.md)

</details>

Guhuza aderesi za IP za Cloudflare na UFW.

## Incamake

`cloudflare-ufw-sync` ihuza ibyiciro bya IP bya Cloudflare n'amategeko yawe ya UFW (Uncomplicated Firewall). Iyi porogaramu icunga amategeko yayo ya UFW yagenwe; gukumira ko abantu bagera kuri seriveri y'ibanze (origin) mu buryo butaziguye binashingira ku mabwiriza fatizo n'andi mategeko yose yemerera kwinjira. Guhuza aderesi ubwabyo ntibihamya ko kwinjira kuri seriveri y'ibanze mu buryo butaziguye byahagaritswe.

## Imiterere

![Igishushanyo cy'imiterere](../../../architecture.png)

## Ubushobozi

- 🔄 Guhuza mu buryo bwikora ibyiciro bya IP bya Cloudflare n'amategeko ya UFW
- 🔒 Gucunga amategeko ya UFW mu mutekano hamwe no kugenzura neza uburenganzira
- 🛠️ Ishyigikira ibyiciro bya aderesi za IPv4 na IPv6 byombi
- 🔍 Kubika amakuru arambuye y'ibikorwa (logging) mu bugenzuzi no gukemura ibibazo
- 🔧 Igenamiterere rishobora guhindurwa uko ubyifuza
- 🧪 Urutonde rw'amasuzuma (test suite)

## Gushyiramo

### Uhereye kuri kode

```bash
git clone https://github.com/somethingwithproof/cloudflare-ufw-sync.git
cd cloudflare-ufw-sync
pip install .
```

## Igenamiterere

Kora dosiye y'igenamiterere kuri `/etc/cloudflare-ufw-sync/config.yml` cyangwa `~/.config/cloudflare-ufw-sync/config.yml`:

```yaml
cloudflare:
  api_key: your-api-key  # Optional: Only needed if using authenticated endpoints
  ip_types:
    - v4  # IPv4 addresses
    - v6  # IPv6 addresses

ufw:
  default_policy: deny
  port: 443  # The port to allow access to
  proto: tcp  # Protocol passed to ufw (for example tcp or udp)
  comment: "Cloudflare IP"  # Comment for UFW rules

sync:
  interval: 86400  # Sync interval in seconds (default: 1 day)
```

## Imikoreshereze

### Umurongo w'amabwiriza

```bash
# Run a sync operation
sudo cloudflare-ufw-sync sync

# Run in daemon mode
sudo cloudflare-ufw-sync daemon

# View current status
sudo cloudflare-ufw-sync status
```

### Nka serivisi

Hari dosiye ya serivisi ya systemd yateguwe yo gukoresha iri huza nka serivisi:

```bash
sudo install -d -m 0755 /var/log/cloudflare-ufw-sync
sudo cp scripts/cloudflare-ufw-sync.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable cloudflare-ufw-sync
sudo systemctl start cloudflare-ufw-sync
```

## Gushyira mu ndimi

Ubufasha ku murongo w'amabwiriza, incamake z'imiterere, n'ubutumwa bw'imikorere bishyigikira indimi 48 (`en`, `de`, `es`, `fr`, `it`, `pt-BR`, `nl`, `ru`, `uk`, `ja`, `ko`, `zh-CN`, `zh-TW`, `ar`, `hi`, `pl`, `tr`, `sv`, `vi`, `id`, `af-ZA`, `am-ET`, `ar-EG`, `ar-MA`, `fr-MA`, `fr-SN`, `ha-NG`, `ig-NG`, `mg-MG`, `rw-RW`, `so-SO`, `sw-KE`, `xh-ZA`, `yo-NG`, `zu-ZA`, `bn`, `fa`, `he`, `mr`, `ta`, `te`, `th`, `ur`, `ms`, `fil`, `bs`, `hr`, `sr`) nta yindi mishinga y'inyongera ikenewe. Ihitamo ry'ururimi risuzuma `--lang`, hagakurikiraho `LC_ALL`, `LC_MESSAGES`, na `LANG`, hanyuma rigasubira kuri `en`.

```bash
sudo cloudflare-ufw-sync --lang de status
LANG=fr_FR.UTF-8 cloudflare-ufw-sync --help
```

## Iterambere

### Gusuzuma ukoresheje Docker

Niba wifuza ahantu hatandukanye n'ahandi, ushobora kubaka no gukora amasuzuma yose muri Docker gusa.

```bash
# Build the dev image (includes dev dependencies and package in editable mode)
docker build -t cloudflare-ufw-sync:dev .

# Run tests with pytest (quiet mode, stop on first failure)
docker run --rm -t --entrypoint pytest cloudflare-ufw-sync:dev -q --maxfail=1 --disable-warnings
```

Iyi niyo miterere nyayo ikoreshwa muri CI n'abacunga umushinga igihe basuzuma impinduka kuri mudasobwa zabo.

### Ibikorwa bya Make

Kugira ngo bikorohere, hari ibikorwa bike bya make bihura n'imikorere ya Docker:

```bash
# Build the dev image
make docker-build

# Run the test suite inside the container
make docker-test

# Run tox (lint + mypy per tox.ini) inside the container
make docker-tox
```

### Imyiteguro

```bash
# Clone the repository
git clone https://github.com/somethingwithproof/cloudflare-ufw-sync.git
cd cloudflare-ufw-sync

# Set up a virtual environment
python -m venv venv
source venv/bin/activate

# Install dev dependencies
pip install -e ".[dev]"
```

### Gusuzuma no kugenzura kode ukoresheje Tox

Uyu mushinga urimo dosiye ya `tox.ini` ishyiraho uburyo bwo gusuzuma, kugenzura imyandikire ya kode (linting), no kugenzura ubwoko bw'amakuru (type checking). Ibi bituma ubasha gukora kuri mudasobwa yawe amasuzuma amwe n'akorwa muri CI mbere yo kwemeza impinduka zawe.

```bash
# Install tox
pip install tox

# Run tests, lint and type checks on supported Python
tox -e py312,lint,mypy

# Run tests on Python 3.12, the minimum supported version
tox -e py312

# Run only linting checks
tox -e lint

# Run only type checking
tox -e mypy

# Format code
tox -e format
```

### Gusuzuma ku giti cyawe

Niba wifuza gukora amasuzuma no kugenzura kode mu buryo busanzwe:

```bash
# Run tests
pytest

# Run linting
ruff check .
ruff format --check .

# Run type checking
mypy src
```

## Uruhushya

Uyu mushinga ufite uruhushya rwa MIT License - reba dosiye ya [LICENSE](../../../LICENSE) kugira ngo ubone ibisobanuro birambuye.

## Umutekano

Reba [SECURITY.md](../../../SECURITY.md) kugira ngo umenye politiki y'umutekano n'uburyo bwo kumenyekanisha intege nke z'umutekano.

## Gutanga umusanzu

Umusanzu wawe urahawe ikaze! Nyamuneka wumve wisanzuye wohereze Pull Request.
