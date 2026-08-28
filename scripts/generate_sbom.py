#!/usr/bin/env python3
"""
generate_sbom.py
-----------------
Gera um SBOM (CycloneDX 1.5 e SPDX 2.3) a partir do arquivo
`.terraform.lock.hcl` de um projeto Terraform.

Uso:
    python scripts/generate_sbom.py \
        --lockfile .terraform.lock.hcl \
        --project-name terraform-infra \
        --project-version 1.0.0 \
        --out-dir sbom/

Requisitos:
    Nenhuma dependência externa (usa apenas a stdlib).

Autor: Seu Nome
Licença: MIT
"""

from __future__ import annotations

import argparse
import datetime
import json
import re
import sys
import uuid
from dataclasses import dataclass, field
from pathlib import Path

PROVIDER_BLOCK_RE = re.compile(
    r'provider\s+"registry\.terraform\.io/([^/]+)/([^"]+)"\s*\{(.*?)\}',
    re.DOTALL,
)
VERSION_RE = re.compile(r'version\s*=\s*"([^"]+)"')

# Licenças conhecidas por publisher (heurística simples; ajuste conforme
# necessário para providers de terceiros que não sejam MPL-2.0).
KNOWN_LICENSES = {
    "hashicorp": "MPL-2.0",
}
DEFAULT_LICENSE = "NOASSERTION"


@dataclass
class Provider:
    group: str
    name: str
    version: str
    license: str = field(default="")

    def __post_init__(self) -> None:
        if not self.license:
            self.license = KNOWN_LICENSES.get(self.group, DEFAULT_LICENSE)

    @property
    def purl(self) -> str:
        return f"pkg:terraform/{self.group}/{self.name}@{self.version}"

    @property
    def registry_url(self) -> str:
        return f"https://registry.terraform.io/providers/{self.group}/{self.name}/{self.version}"


def parse_lockfile(path: Path) -> list[Provider]:
    """Extrai providers e versões do .terraform.lock.hcl"""
    text = path.read_text(encoding="utf-8")
    providers = []
    for match in PROVIDER_BLOCK_RE.finditer(text):
        group, name, block = match.groups()
        version_match = VERSION_RE.search(block)
        if not version_match:
            continue
        providers.append(Provider(group=group, name=name, version=version_match.group(1)))
    return providers


def build_cyclonedx(providers: list[Provider], project_name: str, project_version: str) -> dict:
    timestamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    root_ref = f"{project_name}-root"

    components = []
    depends_on = []
    for p in providers:
        components.append(
            {
                "type": "library",
                "bom-ref": p.purl,
                "group": p.group,
                "name": p.name,
                "version": p.version,
                "purl": p.purl,
                "licenses": [{"license": {"id": p.license}}] if p.license != "NOASSERTION" else [],
                "externalReferences": [{"type": "website", "url": p.registry_url}],
            }
        )
        depends_on.append(p.purl)

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": timestamp,
            "tools": [{"vendor": "custom", "name": "generate_sbom.py", "version": "1.0.0"}],
            "component": {
                "type": "application",
                "bom-ref": root_ref,
                "name": project_name,
                "version": project_version,
            },
        },
        "components": components,
        "dependencies": [{"ref": root_ref, "dependsOn": depends_on}],
    }


def build_spdx(providers: list[Provider], project_name: str, project_version: str) -> dict:
    timestamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    doc_id = uuid.uuid4()
    root_id = "SPDXRef-Package-root"

    packages = [
        {
            "SPDXID": root_id,
            "name": project_name,
            "versionInfo": project_version,
            "downloadLocation": "NOASSERTION",
            "filesAnalyzed": False,
            "licenseConcluded": "NOASSERTION",
            "licenseDeclared": "NOASSERTION",
            "copyrightText": "NOASSERTION",
            "primaryPackagePurpose": "APPLICATION",
        }
    ]
    relationships = [
        {"spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "DESCRIBES", "relatedSpdxElement": root_id}
    ]

    for p in providers:
        pkg_id = f"SPDXRef-Package-{p.group}-{p.name}".replace(".", "-")
        packages.append(
            {
                "SPDXID": pkg_id,
                "name": f"{p.group}/{p.name}",
                "versionInfo": p.version,
                "downloadLocation": p.registry_url,
                "filesAnalyzed": False,
                "licenseConcluded": p.license,
                "licenseDeclared": p.license,
                "copyrightText": "NOASSERTION",
                "externalRefs": [
                    {
                        "referenceCategory": "PACKAGE-MANAGER",
                        "referenceType": "purl",
                        "referenceLocator": p.purl,
                    }
                ],
            }
        )
        relationships.append(
            {"spdxElementId": root_id, "relationshipType": "DEPENDS_ON", "relatedSpdxElement": pkg_id}
        )

    return {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": f"{project_name}-sbom",
        "documentNamespace": f"https://sbom.local/{project_name}/{project_version}-{doc_id}",
        "creationInfo": {
            "created": timestamp,
            "creators": ["Tool: generate_sbom.py-1.0.0"],
            "licenseListVersion": "3.24",
        },
        "packages": packages,
        "relationships": relationships,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Gera SBOM (CycloneDX + SPDX) a partir do .terraform.lock.hcl")
    parser.add_argument("--lockfile", type=Path, default=Path(".terraform.lock.hcl"))
    parser.add_argument("--project-name", type=str, required=True)
    parser.add_argument("--project-version", type=str, default="0.0.0")
    parser.add_argument("--out-dir", type=Path, default=Path("sbom"))
    args = parser.parse_args()

    if not args.lockfile.exists():
        print(f"[erro] lockfile não encontrado: {args.lockfile}", file=sys.stderr)
        print("Rode 'terraform init' no seu projeto antes de gerar o SBOM.", file=sys.stderr)
        return 1

    providers = parse_lockfile(args.lockfile)
    if not providers:
        print("[aviso] nenhum provider encontrado no lockfile.", file=sys.stderr)

    args.out_dir.mkdir(parents=True, exist_ok=True)

    cdx = build_cyclonedx(providers, args.project_name, args.project_version)
    spdx = build_spdx(providers, args.project_name, args.project_version)

    cdx_path = args.out_dir / f"{args.project_name}.cdx.json"
    spdx_path = args.out_dir / f"{args.project_name}.spdx.json"

    cdx_path.write_text(json.dumps(cdx, indent=2, ensure_ascii=False), encoding="utf-8")
    spdx_path.write_text(json.dumps(spdx, indent=2, ensure_ascii=False), encoding="utf-8")

    print(f"[ok] {len(providers)} providers encontrados")
    print(f"[ok] CycloneDX salvo em: {cdx_path}")
    print(f"[ok] SPDX salvo em:      {spdx_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
