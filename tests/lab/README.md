# Testes de laboratório (N1/N2)

Rodam contra um laboratório **já no ar** (`make up`). São opt-in: sem `QNETLAB_TOPOLOGY` todos aparecem como *skipped*.

```bash
export QNETLAB_TOPOLOGY=topologies/ring4.yaml     # obrigatório
export QNETLAB_WORKDIR=build                      # opcional (padrão: build)
python -m pytest tests/lab -m "lab and not disruptive" -v -rs   # só leitura/captura (também é o que `make test` roda)
python -m pytest tests/lab -m disruptive -v -rs   # derruba enlaces e para o KME1; só rode quando for isso que você quer
python -m pytest tests/lab -k seg01               # um experimento
```

Os testes **disruptivos são pulados por padrão** (inclusive no `make test` e em `pytest` puro, mesmo com `QNETLAB_TOPOLOGY`
definido): só rodam com `-m disruptive` ou `QNETLAB_DISRUPTIVE=1`. Depois deles, confirme o laboratório com `qnetlab verify`.

Controle positivo do SEG-01 (precisa de um enlace sem IPsec): use `topologies/ring4-control.yaml` (enlace 2 em claro; nome
`qkd-ring4-control`). O procedimento (`make destroy`, `make up TOPO=…`, rodar os testes) está no cabeçalho do arquivo.

Cada teste grava uma **evidência** em `build/<lab>/evidence/<ID>-<UTC>-<hash>.json` (ambiente, resultados, hash dos
arquivos anexados, aprovado/reprovado), no formato pedido pelo plano (`docs/14-validation-test-plan.md`, §10.2). O
`<hash>` (6 caracteres do SHA-1 do *nodeid* do teste, que também está dentro do JSON em `test`) evita que dois testes
com o mesmo ID terminando no mesmo segundo sobrescrevam um ao outro. Capturas ficam em `build/<lab>/captures/`.

### FID-08: a perda injetada é a pedida? (`test_fid08_loss.py`)

Mede a perda **por sentido** pelos contadores de pacotes da interface do anel nas duas pontas do enlace (tx de um CHR
menos rx do outro), com 3000 pings a 50 pps, e compara com dois modelos: o filtro aplicado uma vez por sentido
(perda = p) ou duas vezes (1 - (1 - p)²). Roda num enlace com túnel e, se a topologia tiver, num em claro.

```bash
qnetlab fault clear --all -t topologies/ring4-control.yaml          # o teste pula enlaces que já têm filtro
export QNETLAB_TOPOLOGY=topologies/ring4-control.yaml                # enlace 1 com túnel, enlace 2 em claro
python -m pytest tests/lab/test_fid08_loss.py -k calibration -v -rs  # 1) calibração, sem filtro (~2 min)
python -m pytest tests/lab/test_fid08_loss.py -m disruptive -v -rs   # 2) 1 %, 5 %, 10 % x túnel/claro (~7 min)
```

Leia `result.model.best` e `result.ab/ba.fits` nas evidências `FID-08-*.json`. Se a calibração falhar, o resto é
inconclusivo. `QNETLAB_FID08_COUNT` e `QNETLAB_FID08_LEVELS` (ex.: `1,2,5`) mudam a amostra e os níveis.
`result.ping_run.effective_pps` mostra a taxa que o ping conseguiu de fato (o alvo é 50 pps).

**Se o ping for lento** (o teste pula com "o ping só enviou N pacotes"), descubra a causa no NODE de origem:

```bash
C=$(docker ps --format '{{.Names}}' | grep -m1 '^GNS3\.NODE1\.')
docker exec $C sh -c 'id -u; ping -V'                                     # root? versão do iputils
docker exec $C sh -c 'time ping -q -c 100 -i 0.02 -W 1 10.0.3.10'        # como na 1ª versão do teste
docker exec $C sh -c 'time ping -n -q -c 100 -i 0.02 -W 1 10.0.3.10'     # sem DNS: se ficar rápido, era DNS
docker exec $C sh -c 'time ping -n -q -c 100 -i 0.2 -W 1 10.0.3.10'      # taxa do SEG-01: se só esta for rápida, é a taxa
```

O esperado é cerca de 2 s nas duas primeiras chamadas com `-i 0.02` (100 × 20 ms). Se só a sem `-n` for lenta, a
causa era resolução de DNS (já corrigida com `-n`). Se as duas forem lentas, abaixe a taxa (`INTERVAL_S` no teste)
e aumente o tempo, ou investigue a CPU do host durante o teste (`qnetlab bench sample`).

### Campanhas: escassez de chaves e desempenho do IPsec (marcador `campaign`)

Experimentos longos (minutos a horas) que **não** entram no N1/N2 nem no `make test`: só rodam com `-m campaign` ou
`QNETLAB_CAMPAIGN=1`. Os que reconfiguram o laboratório também são `disruptive`. A bateria roda tudo, um laboratório
recriado por experimento e em ordem sorteada:

```bash
python scripts/run_battery.py --only none --campaign ipsec,exaustao --campaign-reps 3 --rede01-ratios 0.5,1.5
```

| Arquivo | ID | Topologia | O que mede | Duração |
|---|---|---|---|---|
| `test_des06_ipsec_overhead.py` | DES-06 | `ring4-control` (pareado), `ring4`, `ring4-plain` | RTT por tamanho de pacote (64/512/1400 B), UDP a 10 e 50 Mbit/s, TCP máximo; túnel × claro em rodadas intercaladas | ~6 min |
| `test_des07_rekey_cost.py` | DES-07 | `ring4` (PPK da KML), `ring4-ppk-static`, `ring4-ppk-none` | duração de cada `CREATE_CHILD_SA` na captura, cadência do rekey, colisões e interrupções do ping de 10 ms | ~4 min |
| `test_rede06_rekey_load.py` | REDE-06 | `ring4-scarce` | tempo de vida da Child SA 60/30/15 s: chaves por rekey, colisões, CPU, interrupções | ~25 min |
| `test_seg07_pool_drain.py` | SEG-07 | `ring4-scarce` | pool esvaziado com credencial de SAE: 503 da ETSI 014, reúso de chave, falha fechada, recuperação | ~10 min |
| `test_rede01_exhaustion.py` | REDE-01 | `ring4-scarce` | geração < consumo (razão G/C): tempo até o pool zerar × previsão, queda, PPK, vazamento, recuperação | ~1 h por razão |

```bash
export QNETLAB_TOPOLOGY=topologies/ring4-control.yaml
python -m pytest tests/lab/test_des06_ipsec_overhead.py tests/lab/test_des07_rekey_cost.py -m campaign -v -rs

export QNETLAB_TOPOLOGY=topologies/ring4-scarce.yaml          # sync_threshold: 30 (o pool esvazia em minutos)
QNETLAB_REDE01_RATIOS=0.5 python -m pytest tests/lab/test_rede01_exhaustion.py -m "campaign and disruptive" -v -rs
```

Como a escassez é criada: o anel sobe com geração rápida e o teste reescreve `peer_sync` no `kme_config.yaml` dos KMEs
**geradores** (no KMS-sim, só o KME de menor ID de cada par gera; um KME que gera para dois pares os atende em
sequência) e os reinicia com stop + start (o `reload` do GNS3 deixou os KMEs mudos); o pool fica no sqlite e
sobrevive. A escassez só começa a contar quando os túneis voltam do reinício (senão o teste é inconclusivo). `qnetlab.telemetry.kml.params_for_rate` calcula
`sync_interval_s = generation_delay_s = d` para a taxa pedida; o modelo foi conferido contra o KME real em
`tests/test_kml_local.py`. Os parâmetros originais são restaurados no fim, mesmo com falha.

O amostrador da KML grava `build/<lab>/logs/kml-*.jsonl` (a cada 10 s: chaves disponíveis/usadas por par em cada KME,
cache e chaves recebidas em cada CHR, estado do IKE e uso do PPK). As variáveis de cada experimento estão no cabeçalho
do arquivo (`QNETLAB_REDE01_WARMUP_S`, `QNETLAB_DES06_ROUNDS`, `QNETLAB_REDE06_LIFETIMES`, ...).

Achado corrigido (C1): no KMS-sim original, `enc_keys` marcava a chave como usada só no KME que a entregou; o KME par
continuava com ela disponível e a entregava ao SAE da outra ponta. Agora `enc_keys` reserva a chave no par antes de
entregá-la; `tests/test_kml_local.py` (antes `xfail` estrito) passou a exigir o comportamento correto, e o SEG-07 é a
repetição que confirma a correção no laboratório.

### Validação: experimentos do Cap. 6 do TCC (plano de ação)

Veja `docs/15-validation-action-plan.md` (correspondência de IDs TCC x repositório, correções C1/C2 do KME e
campanhas da bateria). Arquivos novos:

| Arquivo | IDs (repositório) | Marcadores |
|---|---|---|
| `test_fidelity_validation.py` | FID-02 (chave igual, 1 h), FID-03 (USE_PPK), FID-04 (cadência), FID-07 (OSPF) | FID-02/04 `campaign`; FID-07 `disruptive` |
| `test_security_validation.py` | SEG-02, SEG-03, SEG-04, SEG-05, SEG-06, SEG-08, SEG-11 | SEG-03/04/05/11 `disruptive` |
| `test_network_validation.py` | REDE-02 revisada (unidade da REDE-10), REDE-03, REDE-04, REDE-05 | `campaign` + `disruptive` |
| `test_performance_validation.py` | DES-01 por tipo de nó; pré-condição de licença da DES-06 | — |

```bash
python scripts/run_battery.py --only none --campaign fidelidade,seguranca,rede --rede10-reps 10
```

Cada evidência grava também `thesis_id` (ID do TCC; `src/qnetlab/planids.py`) e `environment.kme_sha256` (qual KME
rodou: os testes de KML/segurança pulam como inconclusivos se o KME não tiver a correção C1).

* `@pytest.mark.plan("SEG-01")` liga o teste ao ID do plano.
* `@pytest.mark.disruptive` marca os que param nós ou derrubam enlaces (o *teardown* restaura tudo; pulados por padrão).
* `@pytest.mark.campaign` marca os experimentos longos de campanha (pulados por padrão; `-m campaign`).
* Os critérios ficam **no docstring do teste, escritos antes** da execução.

## Quando tudo falha logo no início

* `Laboratório fora do ar: O GNS3 não conhece o projeto ...` → o `state.json` aponta para um projeto que não existe (ou o GNS3
  foi reiniciado/trocado). Rode `make up`. Confira com `curl -s localhost:3080/v2/projects`.
* `test_baseline_verify_is_ok` com `192.168.122.x: falha REST` → o projeto existe, mas o host não alcança a rede de
  gerenciamento dos CHRs (NAT do GNS3/`virbr0`, nós parados): veja `docs/11-troubleshooting.md`. Sem REST nos CHRs, os
  testes de enlace/captura não têm como concluir.
