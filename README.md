# 📦 SBOM Toolkit — Terraform Infra

![SBOM](https://img.shields.io/badge/SBOM-CycloneDX%20%7C%20SPDX-blue?style=for-the-badge)
![Terraform](https://img.shields.io/badge/IaC-Terraform-844FBA?style=for-the-badge&logo=terraform)
![DevSecOps](https://img.shields.io/badge/DevSecOps-automated-success?style=for-the-badge)
![License](https://img.shields.io/badge/license-MIT-lightgrey?style=for-the-badge)

Geração automatizada de **Software Bill of Materials (SBOM)** para infraestrutura provisionada via Terraform, nos padrões **CycloneDX** e **SPDX**, com assinatura criptográfica e verificação de vulnerabilidades integradas ao pipeline de CI/CD.

## 🎯 Por que isso existe

IaC também é software — providers e módulos Terraform são dependências como qualquer pacote npm ou pip, e carregam o mesmo tipo de risco de supply chain. Este toolkit garante rastreabilidade total: **o que está rodando**, **de onde veio** e **se tem vulnerabilidade conhecida**.

## 🗂️ Estrutura

```
.
├── .github/workflows/
│   └── sbom.yml                  # Pipeline: gera, assina e publica o SBOM
├── scripts/
│   └── generate_sbom.py          # Parser do .terraform.lock.hcl → CycloneDX/SPDX
├── sbom/
│   ├── terraform-infra.cdx.json  # SBOM formato CycloneDX 1.5
│   └── terraform-infra.spdx.json # SBOM formato SPDX 2.3
└── docs/
    └── SBOM.md                   # Metodologia, política e roadmap
```

## 🚀 Como usar

### Gerar localmente

```bash
terraform init -backend=false
python scripts/generate_sbom.py \
  --lockfile .terraform.lock.hcl \
  --project-name terraform-infra \
  --project-version 1.0.0 \
  --out-dir sbom/
```

### Validar o SBOM gerado

```bash
# CycloneDX
cyclonedx validate --input-file sbom/terraform-infra.cdx.json

# SPDX
pip install spdx-tools --break-system-packages
pyspdxtools -i sbom/terraform-infra.spdx.json
```

### Pipeline automático

O workflow [`sbom.yml`](.github/workflows/sbom.yml) roda a cada push em `main`, a cada release e sob demanda. Ele:

1. Roda `terraform init` para resolver o lockfile de providers
2. Gera o SBOM com o script Python (`scripts/generate_sbom.py`)
3. Faz um cross-check com [Syft](https://github.com/anchore/syft)
4. Escaneia vulnerabilidades com [Grype](https://github.com/anchore/grype)
5. Assina o SBOM com [Cosign](https://github.com/sigstore/cosign) (keyless, via Sigstore)
6. Commita o SBOM atualizado e anexa aos releases

## 🔐 Verificando a assinatura

```bash
cosign verify-blob \
  --signature sbom/terraform-infra.cdx.json.sig \
  --certificate sbom/terraform-infra.cdx.json.pem \
  --certificate-identity-regexp "https://github.com/seu-usuario/.*" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  sbom/terraform-infra.cdx.json
```

## 📚 Documentação completa

Veja [`docs/SBOM.md`](docs/SBOM.md) para a metodologia, política de atualização e roadmap.

## 📄 Licença

MIT — veja [LICENSE](LICENSE).
