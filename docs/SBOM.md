# Metodologia e Política de SBOM

## O que é

Um **SBOM (Software Bill of Materials)** é um inventário formal e legível por máquina de todos os componentes que compõem um software — no caso deste repositório, os *providers* e *módulos* Terraform que compõem a infraestrutura. É o equivalente, para infraestrutura, de uma lista de ingredientes: permite auditar origem, licença e vulnerabilidades de cada peça.

## Formatos adotados

| Formato | Versão | Uso principal |
|---|---|---|
| [CycloneDX](https://cyclonedx.org/) | 1.5 | Integração com scanners de vulnerabilidade (Grype, Dependency-Track, Trivy) |
| [SPDX](https://spdx.dev/) | 2.3 | Conformidade legal/licenciamento, padrão ISO/IEC 5962:2021 |

Manter os dois formatos evita lock-in em uma única ferramenta e cobre tanto o caso de uso de segurança quanto o de compliance.

## Como o SBOM é gerado

1. **Fonte da verdade**: o arquivo `.terraform.lock.hcl`, que já fixa versões exatas de cada provider resolvido pelo Terraform.
2. **Parser** (`scripts/generate_sbom.py`): lê o lockfile e converte cada provider em um componente CycloneDX/SPDX, incluindo `purl` ([Package URL](https://github.com/package-url/purl-spec)) no formato `pkg:terraform/<group>/<name>@<version>`.
3. **Cross-check com Syft**: o pipeline roda o [Syft](https://github.com/anchore/syft) de forma independente sobre o mesmo diretório, gerando um segundo SBOM que serve de validação cruzada contra o gerado pelo script próprio.
4. **Assinatura**: o SBOM final é assinado com [Cosign](https://github.com/sigstore/cosign) no modo *keyless* (via Sigstore/Fulcio), amarrando a assinatura à identidade do workflow do GitHub Actions — sem gerenciar chaves privadas manualmente.

## Política de atualização

- SBOM é regenerado automaticamente a cada push em `main` que altere arquivos `.tf` ou o lockfile.
- SBOM é regenerado e anexado a cada **release** publicado.
- Vulnerabilidades de severidade `high` ou `critical` são reportadas no log do workflow (não bloqueiam o build por padrão — ajuste `fail-build: true` em `sbom.yml` se quiser gate obrigatório).

## Escopo atual e limitações

- Cobre **providers** e **módulos remotos** declarados no lockfile.
- Não cobre (ainda) binários de ferramentas auxiliares usadas fora do Terraform (ex: scripts shell chamados via `local-exec`).
- Licenças de providers de terceiros fora do namespace `hashicorp/*` são marcadas como `NOASSERTION` até validação manual — contribuições para mapear licenças conhecidas são bem-vindas.

## Roadmap

- [ ] Publicar SBOM automaticamente em uma instância própria de [Dependency-Track](https://dependencytrack.org/)
- [ ] Adicionar suporte a `terraform providers schema -json` para enriquecer metadados
- [ ] Gerar VEX (Vulnerability Exploitability eXchange) junto ao SBOM
- [ ] Badge dinâmico no README com contagem de vulnerabilidades abertas

## Referências

- [CISA — Software Bill of Materials](https://www.cisa.gov/sbom)
- [CycloneDX Specification](https://cyclonedx.org/specification/overview/)
- [SPDX Specification](https://spdx.github.io/spdx-spec/)
- [Sigstore / Cosign](https://docs.sigstore.dev/)
