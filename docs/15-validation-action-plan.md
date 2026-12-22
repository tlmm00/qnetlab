# 15 — Plano de ação da validação (experimentos do Cap. 6 do TCC)

Este documento liga os experimentos que o TCC deixou para trabalhos futuros (Tabela 25 e repetições do Cap. 6) aos
testes e comandos do repositório. Os critérios de aceitação de cada experimento estão no docstring do teste, escritos
antes da execução, como pede o protocolo do [plano de validação](14-validation-test-plan.md).

## IDs do repositório e do TCC

O código usa a numeração do [plano de validação](14-validation-test-plan.md); o TCC renumerou o subconjunto
executado. Cada evidência JSON grava os dois (`id` e `thesis_id`); a tabela completa está em
`src/qnetlab/planids.py`.

| Experimento | TCC | Repositório | Onde |
|---|---|---|---|
| Linha de base | FID-01 | FID-00 | `scripts/run_battery.py` (`--reps`, `--governor-ab`) |
| Atraso e perda injetados | FID-02 | FID-08 | `tests/lab/test_fid08_loss.py` |
| Conformidade da API ETSI GS QKD 014 | Tab. 25 | FID-01 | `tests/test_etsi014_conformance.py` (N0) |
| Igualdade de chave ponta a ponta | Tab. 25 | FID-02 | `tests/lab/test_fidelity_validation.py` |
| PPK no IKEv2 | Tab. 25 | FID-03 | `tests/lab/test_fidelity_validation.py` |
| Cadência de rekey | Tab. 25 | FID-04 | `tests/lab/test_fidelity_validation.py` |
| Convergência do OSPF | Tab. 25 | FID-07 | `tests/lab/test_fidelity_validation.py` |
| Determinismo das configurações | Tab. 25 | FID-09 | `tests/test_determinism.py` (N0) |
| Interceptação passiva | SEG-01 | SEG-01 | `tests/lab/test_enablers.py` |
| Esgotamento deliberado do pool | SEG-02 | SEG-07 | `tests/lab/test_seg07_pool_drain.py`, `tests/test_kml_local.py` |
| Chave em claro roteador–KME | Tab. 25 | SEG-02 | `tests/lab/test_security_validation.py` |
| Vazamento após a queda do túnel | Tab. 25 | SEG-03 | `tests/lab/test_security_validation.py` |
| KME de outra CA | Tab. 25 | SEG-04 | `tests/lab/test_security_validation.py` |
| SAN incorreto ou expirado | Tab. 25 | SEG-05 | `tests/lab/test_security_validation.py` |
| SAE impostor | Tab. 25 | SEG-06 | `tests/test_etsi014_conformance.py`, `tests/lab/test_security_validation.py` |
| Reúso de chave no `dec_keys` | Tab. 25 | SEG-08 | `tests/test_etsi014_conformance.py`, `tests/lab/test_security_validation.py` |
| Rebaixamento da PPK | Tab. 25 | SEG-11 | `tests/lab/test_security_validation.py` |
| Escassez (geração < consumo) | REDE-01 | REDE-01 | `tests/lab/test_rede01_exhaustion.py` |
| Falha de KME (revisada) | REDE-02 | REDE-02 | `tests/lab/test_network_validation.py` |
| Falha do enlace KMA com dados ativos | Tab. 25 | REDE-03 | `tests/lab/test_network_validation.py` |
| Falha do enlace de dados com KMA ativo | Tab. 25 | REDE-04 | `tests/lab/test_network_validation.py` |
| Canal clássico degradado | Tab. 25 | REDE-05 | `tests/lab/test_network_validation.py` |
| Sobrecarga de rekeys (revisada) | REDE-03 | REDE-06 | `tests/lab/test_rede06_rekey_load.py` |
| Escala do anel (até 12 sítios) | REDE-04 | REDE-07 | `topologies/ring12.yaml`, `run_battery.py --scale --scale-ring12` |
| Reprodutibilidade de um cenário de falha | Tab. 25 | REDE-10 | `run_battery.py --campaign rede --rede10-reps 10` |
| Pegada por tipo de nó | DES-01 | DES-01 | `tests/lab/test_performance_validation.py` |
| Sobrecarga do IPsec (vazão) | DES-04 | DES-06 | `tests/lab/test_des06_ipsec_overhead.py` (+ pré-condição de licença) |
| Custo da PPK no rekey (com PPK estática) | DES-05 | DES-07 | `tests/lab/test_des07_rekey_cost.py` em `ring4-ppk-static` |
| Comparação com a montagem manual | Tab. 25 | DES-08 | `scripts/manual_effort.py` (este documento, abaixo) |

## Correções do simulador de KME (pré-requisito)

As correções vivem no KMS-sim (`~/Codes/KMS-sim/src/main.py`, usado pelas topologias via `containers.kme_source_dir`)
e na cópia vendorizada `docker/node/kme/main.py`. Reconstrua as imagens (`make images` ou `bench up --recreate`) antes
de qualquer experimento de KML ou segurança: a evidência grava `kme_sha256` para mostrar qual KME rodou.

* **C1 — uso único entre os dois KMEs.** `enc_keys` reserva a chave no KME par (`POST /api/v1/kma/reserve`) antes de
  entregá-la; só uma chave reservada para o SAE escravo indicado sai por `dec_keys`, e uma única vez. Sem o KME par
  alcançável, nenhuma chave é entregue (falha fechada, 503). Consequência para a REDE-03: com o enlace KMA fora, os
  túneis vivem só do cache do RouterOS.
* **C2 — reposição pelos dois pools.** O gerador consulta o pool do par (`GET /api/v1/kma/pool`) e repõe pelo menor
  dos dois.
* **Autorização de SAE.** `status`, `enc_keys` e `dec_keys` exigem que o CN do certificado esteja em `connected_saes`
  do KME (401 caso contrário); os endpoints KMA só respondem aos KMEs pares. `ksa.enforce_sae_authorization: false` no
  `kme_config.yaml` desliga a checagem, para reproduzir resultados antigos.
* O servidor do KME passa a atender em várias *threads* (`threaded=True`), porque `enc_keys` espera a reserva no par
  enquanto o par pode estar esperando a sua (rekeys iniciados nas duas pontas).

## Achados da bateria de 21/12/2026 e ajustes

* **O RouterOS 7.22 negocia a PPK pela RFC 9867, não pela RFC 8784.** O `IKE_SA_INIT` leva
  `INTERMEDIATE_EXCHANGE_SUPPORTED` (16438) e `USE_PPK_INT` (16445); `USE_PPK` (16435) nunca aparece. O manual da
  MikroTik descreve o recurso como "Post-Quantum Pre-shared Key (RFC9867)". A FID-03 aceita os dois mecanismos e
  registra qual apareceu (`negotiation.mechanism`).
* **O RouterOS identifica o KME pelo CN, não pelo SAN.** O CN do certificado do KME precisa ser igual ao `kme-id` de
  `/ip ipsec key qkd`; um certificado com o CN certo e o SAN sem os IPs do KME é aceito. A SEG-05 passou a testar
  `wrong-cn` (deve ser recusado) e mantém `wrong-san` só como registro.
* **PPK estática no 7.22:** `/ip ipsec profile ... ppk=psk` + `ppk-secret` no **peer** (ID fixo
  `static-ppk-secret`). O template antigo (`ppk=required` e `ppk-*` na identidade) não existe nessa versão e
  impedia a `ring4-ppk-static` de subir.
* **Compensação do ubridge a 1 %:** pedir 0 ao filtro não dá 1 %, dá 0 %. Perdas efetivas abaixo de 2 % não são
  alcançáveis com o filtro `packet_loss`.
* **Cadência de rekey:** sem PPK, 60,27 s para 1 min e 33,06 s para 30 s (atraso fixo de ~3 s). Com PPK, o intervalo
  é estável dentro de uma execução e muda entre execuções (61,5 s numa, 52,8 s noutra, ambas com 1 min): a FID-04 com
  PPK precisa de repetições em laboratórios recriados.
* Ajustes de método: FID-02 consulta a outra ponta no pool inteiro (chaves pré-buscadas antes da janela); REDE-02
  separa a reprovação no `verify` (critério QKD) da queda do túnel e só conta falha colateral em duas leituras
  seguidas; REDE-03/04/05 esperam o ping até o fim e pulam como inconclusivas se o ping mandar menos da metade dos
  pacotes; SEG-08 espera uma chave entregue por `dec_keys`; SEG-11 observa (cache + 2) x lifetime e pula se o cache
  não esvaziar; SEG-02 cai para `tcpdump` dentro do KME se a captura do GNS3 não conectar; certificado expirado
  emitido pelo `openssl ca` (o `x509 -days -1` falha nas versões novas do OpenSSL).
* Infraestrutura: o pacote do RouterOS fica num cache compartilhado (`build/_cache/routeros`, ou
  `QNETLAB_PACKAGE_CACHE`); a bateria espera o GNS3 responder (`--gns3-wait-min`, padrão 30) antes de cada
  execução e aceita `--validation-filter REGEX` para rodar de novo só parte das execuções.

Reexecução do que faltou na bateria de 21/12/2026:

```bash
python scripts/run_battery.py --only none --campaign fidelidade,seguranca,rede --rede10-reps 10 \
  --validation-filter 'FID-03|FID-04 ring4-life30s|FID-04 ring4-ppk-none-life5m|FID-02|SEG|REDE-0[235]'
```

## Campanhas da bateria

```bash
python scripts/run_battery.py --only none --campaign fidelidade,seguranca,rede --rede10-reps 10
python scripts/run_battery.py --only n2,reps --reps 10 --governor-ab powersave,performance   # FID-00 em dois regimes
python scripts/run_battery.py --only none --scale --scale-ring12                             # REDE-07 até 12 sítios
python scripts/run_battery.py --only none --soak-hours 12 --soak-capture                     # N3 com captura IKE
```

`--governor-ab` precisa que `--governor-cmd` (padrão `sudo -n cpupower frequency-set -g {gov}`) rode sem senha; sem
isso a repetição é marcada como inválida.

## Montagem manual (DES-08)

Critério (registrado antes): a mediana do tempo total e a do número de intervenções humanas do QNetLab são menores
que as da montagem manual do `qkd-ring4`, contando só as montagens manuais aprovadas pelo mesmo `qnetlab verify`.
Intervenção = um comando digitado ou colado, um clique ou arrasto, um arquivo editado e salvo (`make up` conta 1).

Roteiro da montagem manual (pela interface do GNS3, sem o QNetLab):

1. Criar o projeto; arrastar 8 CHRs, 4 contêineres KME, 4 NODEs e os nós NAT de gerenciamento.
2. Ligar os enlaces conforme o [plano de endereços](03-topology-addressing.md) (anel, irmãos, KME, NODE, KMA, NAT).
3. Iniciar os nós; em cada CHR, pelo console, configurar o IP de gerenciamento e o REST.
4. Atualizar o RouterOS de cada CHR para a versão da topologia.
5. Emitir a CA e os certificados (KMEs e SAEs) com OpenSSL; importar a CA e o certificado do SAE em cada CHR.
6. Montar os KMEs: `kme_config.yaml` de cada um (pares KMA, sementes, `connected_saes`), certificados e reinício.
7. Endereçar as interfaces de cada CHR, KME e NODE.
8. Configurar o OSPF em cada CHR.
9. Configurar o cliente QKD (`/ip ipsec key qkd`), o perfil, a proposta, o peer, a identidade e as políticas IPsec
   com `ppk=qkd` em cada CHR.
10. Rodar `qnetlab verify -t topologies/ring4.yaml` até aprovar (o tempo de correção conta).

```bash
python scripts/manual_effort.py record --participant P1 --verify     # s <etapa> · i [n] · e <nota> · p · q
python scripts/manual_effort.py compare results/manual-*.json --bench build/qkd-ring4/bench/up-*.json
```

Faça pelo menos 3 montagens (3 participantes, ou o autor 3 vezes com gravação de tela) e 3 `bench up --recreate` no
mesmo host.
