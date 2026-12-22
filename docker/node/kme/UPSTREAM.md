# KME vendorizado

`main.py` é uma cópia do KME de `KMS-sim/src/main.py` (Flask, ETSI GS QKD 014 + sub-camadas KMA/KSA da
ITU-T Y.3803), **com as correções do plano de ação da validação** (docs/15-validation-action-plan.md), aplicadas
também no KMS-sim:

* **C1 — uso único entre os dois KMEs do par**: `enc_keys` reserva a chave no KME par (`POST /api/v1/kma/reserve`)
  antes de entregá-la; `dec_keys` só entrega uma chave reservada para o SAE que pede, e uma única vez. Sem o par
  alcançável, nenhuma chave sai (503). Corrige o achado da SEG-07 (SEG-02 no TCC).
* **C2 — reposição pelos dois pools**: o gerador consulta `GET /api/v1/kma/pool` do par e repõe pelo menor dos dois.
  Corrige o achado da REDE-01.
* **Autorização de SAE**: `status`/`enc_keys`/`dec_keys` exigem CN em `connected_saes` deste KME (401); os
  endpoints KMA só aceitam KMEs pares. `ksa.enforce_sae_authorization: false` desliga.
* servidor com `threaded=True` (reservas cruzadas entre os dois KMEs não travam).
* migração do sqlite em lugar (colunas `master_sae_id`, `slave_sae_id`, `updated_at`): o pool sobrevive.

* origem: `/home/tlmm/Codes/KMS-sim/src/main.py` (máquina `tlmm-pc`)
* sha256 da versão original (antes das correções): `943675ea5ef2886149f518d757ff9c8582474bc5c92f74dc403c96308fd462f8`
* sha256 desta cópia (= KMS-sim corrigido): `1e1ccf5df332b459df19afddcbf48746c4ac96b15056bd22c6d37db9a128cfb7`
* execução: `python3 main.py --config kme_config.yaml`
* o `kme_config.yaml` de cada KME é **gerado** pelo framework (`templates/docker/kme_config.yaml.j2`)

Para usar uma versão mais nova do seu repositório sem re-vendorizar, aponte
`containers.kme_source_dir` para a pasta que contém o `main.py` (ex.: `~/Codes/KMS-sim/src`).
