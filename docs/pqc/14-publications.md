[🏠 Index](README.md) · [⚡ Quick start](00-quick-start.md) · [← Previous: Testing and compatibility](13-testing.md) · [Next: Index →](README.md)

---

# Publications

Academic articles about this fork and the technical reports of the project.

## Contents

- [Articles](#articles)
  - [Bringing Post-Quantum Crypto-Agility to User Wallets: A Hybrid Besu and MetaMask Architecture (WPMC 2026)](#bringing-post-quantum-crypto-agility-to-user-wallets-a-hybrid-besu-and-metamask-architecture)
  - [Crypto-Agile Ethereum Transactions: A Hybrid Post-Quantum Architecture for Besu (SBSeg 2026)](#crypto-agile-ethereum-transactions-a-hybrid-post-quantum-architecture-for-besu)
- [Project reports](#project-reports)

## Articles

Newest first.

### Bringing Post-Quantum Crypto-Agility to User Wallets: A Hybrid Besu and MetaMask Architecture

| | |
|---|---|
| **Status** | Accepted and presented; the proceedings are not published yet |
| **Conference** | 29th International Symposium on Wireless Personal Multimedia Communications (WPMC 2026) |

#### Abstract

The threat of quantum computing to public-key cryptography necessitates transitioning EVM-compatible networks toward
Post-Quantum Cryptography (PQC). However, migrating end-user wallets introduces critical hurdles, including data
overhead, backward incompatibility with legacy smart contracts, and heightened user experience complexity. To address
these challenges, this paper presents a hybrid, crypto-agile architecture integrating an extended Besu ethereum client
with a MetaMask Snap. Our framework combines classical ECDSA with post-quantum ML-DSA signatures using a composite
account structure and strong-nesting validation, enabling dynamic algorithm transitions without altering underlying
network protocols. This end-to-end integration demonstrates the practical viability of crypto-agile wallet
architectures for post-quantum EVM ecosystems.

#### Authors

| Author | Affiliation | ORCID |
|---|---|---|
| R. Fava | Universidade Federal do Rio Grande do Norte (UFRN), Natal, RN, Brazil | [0000-0003-3649-755X](https://orcid.org/0000-0003-3649-755X) |
| L. Rosendo | Universidade Federal do Rio Grande do Norte (UFRN), Natal, RN, Brazil | [0009-0006-6342-6940](https://orcid.org/0009-0006-6342-6940) |
| J. Petry | Universidade Federal do Rio Grande do Norte (UFRN), Natal, RN, Brazil | [0009-0001-4452-1073](https://orcid.org/0009-0001-4452-1073) |
| R. Fontes | Universidade Federal do Rio Grande do Norte (UFRN), Natal, RN, Brazil | [0000-0003-0012-4284](https://orcid.org/0000-0003-0012-4284) |
| A. Cruz | Universidade Federal do Rio Grande do Norte (UFRN), Natal, RN, Brazil | [0000-0003-1505-352X](https://orcid.org/0000-0003-1505-352X) |
| A.F.P. dos Santos | Instituto Militar de Engenharia (IME), Rio de Janeiro, RJ, Brazil | [0000-0002-6754-4809](https://orcid.org/0000-0002-6754-4809) |
| J.B.S. Dantas | Venturus Centro de Inovação Tecnológica, Campinas, SP, Brazil | [0009-0007-7477-7081](https://orcid.org/0009-0007-7477-7081) |
| D.H. Moraes | Venturus Centro de Inovação Tecnológica, Campinas, SP, Brazil | [0000-0001-8081-8838](https://orcid.org/0000-0001-8081-8838) |
| E.M. Silveira | Venturus Centro de Inovação Tecnológica, Campinas, SP, Brazil | [0009-0009-8248-227X](https://orcid.org/0009-0009-8248-227X) |
| J.F. Bragança | Venturus Centro de Inovação Tecnológica, Campinas, SP, Brazil | [0009-0006-4356-4430](https://orcid.org/0009-0006-4356-4430) |
| C.L.O. Santos | Venturus Centro de Inovação Tecnológica, Campinas, SP, Brazil | [0000-0001-9459-7159](https://orcid.org/0000-0001-9459-7159) |
| D.G. de Oliveira | Venturus Centro de Inovação Tecnológica, Campinas, SP, Brazil | [0009-0004-1460-8591](https://orcid.org/0009-0004-1460-8591) |
| M.C. de Oliveira | QuaTi – Quantum Technology & Information, São Paulo, SP, Brazil | [0000-0003-2251-2632](https://orcid.org/0000-0003-2251-2632) |
| F.F. Fanchini | QuaTi – Quantum Technology & Information, São Paulo, SP, Brazil | [0000-0003-3297-905X](https://orcid.org/0000-0003-3297-905X) |
| L.G.E. Arruda | QuaTi – Quantum Technology & Information, São Paulo, SP, Brazil | [0000-0002-6770-3961](https://orcid.org/0000-0002-6770-3961) |

### Crypto-Agile Ethereum Transactions: A Hybrid Post-Quantum Architecture for Besu

| | |
|---|---|
| **Status** | Published |
| **Published in** | Anais do XXVI Simpósio Brasileiro de Cibersegurança (SBSeg 2026), pp. 424–439 |
| **Venue** | Armação dos Búzios/RJ, Brazil |
| **Date** | September 1, 2026 |
| **Publisher** | Sociedade Brasileira de Computação (SBC) |
| **DOI** | [10.5753/sbseg.2026.29260](https://doi.org/10.5753/sbseg.2026.29260) |
| **Links** | [Article page](https://sol.sbc.org.br/index.php/sbseg/article/view/44303) · [PDF (English)](https://sol.sbc.org.br/index.php/sbseg/article/view/44303/44066) |

#### Abstract

Quantum computing represents a critical threat to classical ECDSA-based blockchains. This paper introduces a
crypto-agile framework natively integrated into Besu, proposing novel transaction types that support hybrid
post-quantum signatures (e.g., ECDSA-MLDSA44 using the Strong Nesting combiner) while addressing the lack of public key
recovery. Evaluated under QBFT consensus, the results show that while local transaction pool ingestion remains
performant, the cumulative overhead of validating large cryptographic payloads significantly delays block finalization
and degrades global network throughput. This demonstrates that the primary bottleneck for post-quantum migration lies
within the consensus layer rather than local transaction routing, offering key insights for future ledger optimization.

#### Authors

| Author | Affiliation | ORCID |
|---|---|---|
| João B. S. D. | Venturus Centro de Inovação Tecnológica | [0009-0007-7477-7081](https://orcid.org/0009-0007-7477-7081) |
| Eric M. S. | Venturus Centro de Inovação Tecnológica | [0009-0009-8248-227X](https://orcid.org/0009-0009-8248-227X) |
| Ramon R. F. | UFRN | [0000-0003-0012-4284](https://orcid.org/0000-0003-0012-4284) |
| Anderson C. | UFRN | [0000-0003-1505-352X](https://orcid.org/0000-0003-1505-352X) |
| Anderson F. P. S. | Venturus Centro de Inovação Tecnológica / IME | [0000-0002-6754-4809](https://orcid.org/0000-0002-6754-4809) |
| João F. S. B. | Venturus Centro de Inovação Tecnológica | [0009-0006-4356-4430](https://orcid.org/0009-0006-4356-4430) |
| Daniel H. M. | Venturus Centro de Inovação Tecnológica | [0000-0001-8081-8838](https://orcid.org/0000-0001-8081-8838) |
| Ramon F. S. | UFRN | [0000-0003-3649-755X](https://orcid.org/0000-0003-3649-755X) |
| Leonardo R. | UFRN | [0009-0006-6342-6940](https://orcid.org/0009-0006-6342-6940) |
| Junior P. | UFRN | [0009-0001-4452-1073](https://orcid.org/0009-0001-4452-1073) |
| Marcos C. O. | QuaTi – Quantum Technology & Information | [0000-0003-2251-2632](https://orcid.org/0000-0003-2251-2632) |
| Felipe F. F. | QuaTi – Quantum Technology & Information | [0000-0003-3297-905X](https://orcid.org/0000-0003-3297-905X) |
| Luiz G. E. A. | QuaTi – Quantum Technology & Information | [0000-0002-6770-3961](https://orcid.org/0000-0002-6770-3961) |
| Deyse G. O. | Venturus Centro de Inovação Tecnológica | [0009-0004-1460-8591](https://orcid.org/0009-0004-1460-8591) |

#### How to cite

> D., João B. S. et al. Crypto-Agile Ethereum Transactions: A Hybrid Post-Quantum Architecture for Besu. In:
> SIMPÓSIO BRASILEIRO DE CIBERSEGURANÇA (SBSEG), 26., 2026, Armação dos Búzios/RJ. **Anais** [...]. Porto Alegre:
> Sociedade Brasileira de Computação, 2026. p. 424–439. DOI: https://doi.org/10.5753/sbseg.2026.29260.

## Project reports

The technical reports submitted to Softex describe each stage of the project, in Brazilian Portuguese. They are not
stored in this repository, to keep it small to clone: they are attached to the
[`softex-reports` release](https://github.com/venturusbr/besu-pqc-ppi/releases/tag/softex-reports). As the project progressed, earlier
reports may contain outdated information; where they differ from this documentation, this documentation is current.

| Milestone | Report (pt-BR) | In English | Download |
|---|---|---|---|
| M1.1 | Planejamento da plataforma, versão 1 | Platform planning, version 1 | [PDF, 0.4 MB](https://github.com/venturusbr/besu-pqc-ppi/releases/download/softex-reports/m1_1_planejamento_da_plataforma_relatorio_tecnico_v1.pdf) |
| M1.1 | Planejamento da plataforma, versão 2 | Platform planning, version 2 | [PDF, 0.5 MB](https://github.com/venturusbr/besu-pqc-ppi/releases/download/softex-reports/m1_1_planejamento_da_plataforma_relatorio_tecnico_v2.pdf) |
| M1.2 | Infraestrutura de hardware | Hardware infrastructure | [PDF, 11.1 MB](https://github.com/venturusbr/besu-pqc-ppi/releases/download/softex-reports/m1_2_infraestrutura_hardware.pdf) |
| M1.3 | Avaliação das características fundamentais do CRYSTALS-Dilithium | Fundamentals of CRYSTALS-Dilithium (ML-DSA) | [PDF, 1.4 MB](https://github.com/venturusbr/besu-pqc-ppi/releases/download/softex-reports/m1_3_avaliacao_das_caracteristicas_fundamentais_do_crystals_dilithium_relatorio_tecnico.pdf) |
| M1.4 | Avaliação das características fundamentais do Falcon | Fundamentals of Falcon | [PDF, 0.6 MB](https://github.com/venturusbr/besu-pqc-ppi/releases/download/softex-reports/m1_4_avaliacao_das_caracteristicas_fundamentais_do_falcon_relatorio_tecnico.pdf) |
| M1.5 | Avaliação de certificados e processos de assinatura híbrida | Certificates and hybrid signature processes | [PDF, 8.1 MB](https://github.com/venturusbr/besu-pqc-ppi/releases/download/softex-reports/m1_5_avaliacao_de_certificados_e_processos_de_assinatura_hibrida.pdf) |
| M1.6 | Minicurso: computação quântica e criptografia pós-quântica, turma 1 | Short course: quantum computing and post-quantum cryptography, class 1 | [PDF, 3.9 MB](https://github.com/venturusbr/besu-pqc-ppi/releases/download/softex-reports/m1_6_minicurso_computacao_quantica_e_criptografia_pos_quantica_turma_1.pdf) |
| M1.6 | Minicurso: computação quântica e criptografia pós-quântica, turmas 1 e 2 | Short course: quantum computing and post-quantum cryptography, classes 1 and 2 | [PDF, 3.9 MB](https://github.com/venturusbr/besu-pqc-ppi/releases/download/softex-reports/m1_6_minicurso_computacao_quantica_e_criptografia_pos_quantica_turmas_1_e_2.pdf) |
| M2.1 | Configuração do ambiente de desenvolvimento | Development environment set-up | [PDF, 3.3 MB](https://github.com/venturusbr/besu-pqc-ppi/releases/download/softex-reports/m2_1_configuracao_do_ambiente_de_desenvolvimento.pdf) |
| M2.2 | Integração dos algoritmos de PQC ao código-fonte da blockchain, etapa 1 | Integrating the PQC algorithms into the blockchain source code, stage 1 | [PDF, 5.2 MB](https://github.com/venturusbr/besu-pqc-ppi/releases/download/softex-reports/m2_2_integracao_dos_algoritmos_de_PQC_ao_codigo_fonte_da_blockchain_etapa_1.pdf) |
| M2.2 | Integração dos algoritmos de PQC ao código-fonte da blockchain, etapa 2 | Integrating the PQC algorithms into the blockchain source code, stage 2 | [PDF, 8.8 MB](https://github.com/venturusbr/besu-pqc-ppi/releases/download/softex-reports/m2_2_integracao_dos_algoritmos_de_PQC_ao_codigo_fonte_da_blockchain_etapa_2.pdf) |
| M2.3 | Lançamento do protótipo | Prototype launch | [PDF, 1.8 MB](https://github.com/venturusbr/besu-pqc-ppi/releases/download/softex-reports/m2_3_lancamento_prototipo.pdf) |
| M2.5 | Simulador Drex | Drex simulator | [PDF, 7.2 MB](https://github.com/venturusbr/besu-pqc-ppi/releases/download/softex-reports/m2_5_simulador_drex.pdf) |
| M2.6 | Carteira digital | Digital wallet | [PDF, 0.8 MB](https://github.com/venturusbr/besu-pqc-ppi/releases/download/softex-reports/m2_6_carteira_digital.pdf) |
| M2.7 | Desenvolvimento, etapa 1 | Development, stage 1 | [PDF, 1.4 MB](https://github.com/venturusbr/besu-pqc-ppi/releases/download/softex-reports/m2_7_desenvolvimento_etapa_1.pdf) |
| M2.7 | Desenvolvimento, etapa 2 | Development, stage 2 | [PDF, 1.4 MB](https://github.com/venturusbr/besu-pqc-ppi/releases/download/softex-reports/m2_7_desenvolvimento_etapa_2.pdf) |
| M2.7 | Desenvolvimento, etapa 3 | Development, stage 3 | [PDF, 1.0 MB](https://github.com/venturusbr/besu-pqc-ppi/releases/download/softex-reports/m2_7_desenvolvimento_etapa_3.pdf) |
| M3.1 | Disponibilização do material criado | Making the project material available | [PDF, 0.9 MB](https://github.com/venturusbr/besu-pqc-ppi/releases/download/softex-reports/m3_1_disponibilizacao.pdf) |
| M3.2 | Workshops, turma 1 | Workshops, class 1 | [PDF, 4.2 MB](https://github.com/venturusbr/besu-pqc-ppi/releases/download/softex-reports/m3_2_workshop_turma_1.pdf) |
| M3.2 | Workshops, turmas 1 e 2 | Workshops, classes 1 and 2 | [PDF, 8.8 MB](https://github.com/venturusbr/besu-pqc-ppi/releases/download/softex-reports/m3_2_workshop_turmas_1_e_2.pdf) |
| M3.3 | Relatório final | Final report | [PDF, 0.5 MB](https://github.com/venturusbr/besu-pqc-ppi/releases/download/softex-reports/m3_3_relatorio_final.pdf) |

This work was supported by the Ministério da Ciência, Tecnologia e Inovação (MCTI) under Law No. 8,248 of October 23,
1991, through the PPI-SOFTEX program, coordinated by Softex, and published under PDI 19, DOU 01245.010909/2024-41.

---

[🏠 Index](README.md) · [⚡ Quick start](00-quick-start.md) · [← Previous: Testing and compatibility](13-testing.md) · [Next: Index →](README.md)
