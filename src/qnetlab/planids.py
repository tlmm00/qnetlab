"""Correspondência entre os IDs do plano de validação do repositório (``docs/14-validation-test-plan.md``) e os do TCC.

O código, os marcadores ``@pytest.mark.plan(...)``, as variáveis de ambiente e os nomes das evidências usam a
numeração do ``docs/14``, que cataloga todos os experimentos (inclusive os da Tabela 25 do TCC). O TCC renumerou o
subconjunto executado. Cada evidência grava os dois (``id`` e ``thesis_id``), para que o texto cite o arquivo certo.

``thesis_id`` é ``None`` para os experimentos que o TCC lista na Tabela 25 (trabalhos futuros) sem numerar.
"""
from __future__ import annotations

from typing import Dict, Optional, Tuple

#: repo_id -> (ID no TCC, nome curto)
PLAN_IDS: Dict[str, Tuple[Optional[str], str]] = {
    # fidelidade
    "FID-00": ("FID-01", "Linha de base"),
    "FID-01": (None, "Conformidade da API ETSI GS QKD 014"),
    "FID-02": (None, "Igualdade de chave ponta a ponta"),
    "FID-03": (None, "Uso de PPK no IKEv2 (USE_PPK, PPK_IDENTITY)"),
    "FID-04": (None, "Cadência de rekey"),
    "FID-07": (None, "Convergência do OSPF"),
    "FID-08": ("FID-02", "Atraso e perda injetados"),
    "FID-09": (None, "Determinismo da geração das configurações"),
    # segurança
    "SEG-01": ("SEG-01", "Interceptação passiva"),
    "SEG-02": (None, "Material de chave em claro entre roteador e KME"),
    "SEG-03": (None, "Vazamento em claro após a queda do túnel"),
    "SEG-04": (None, "Rejeição de KME com certificado de outra autoridade"),
    "SEG-05": (None, "Rejeição de certificado com SAN incorreto ou expirado"),
    "SEG-06": (None, "SAE impostor com certificado válido"),
    "SEG-07": ("SEG-02", "Esgotamento deliberado do pool"),
    "SEG-08": (None, "Reutilização de chave na operação dec_keys"),
    "SEG-11": (None, "Rebaixamento da negociação para dispensar a PPK"),
    # rede
    "REDE-01": ("REDE-01", "Esgotamento de chaves por consumo superior à geração"),
    "REDE-02": ("REDE-02", "Falha temporária de um KME"),
    "REDE-03": (None, "Falha do enlace KMA com o plano de dados ativo"),
    "REDE-04": (None, "Falha do enlace de dados com o KMA ativo"),
    "REDE-05": (None, "Canal clássico degradado por perda, atraso e jitter"),
    "REDE-06": ("REDE-03", "Sobrecarga de rekeys frequentes"),
    "REDE-07": ("REDE-04", "Escala do anel"),
    "REDE-10": (None, "Reprodutibilidade de um cenário de falha"),
    # desempenho e esforço
    "DES-01": ("DES-01", "Pegada de recursos por tipo de nó"),
    "DES-02": ("DES-02", "Variação do consumo com o tamanho do anel"),
    "DES-03": ("DES-03", "Tempo de cada etapa do ciclo de vida"),
    "DES-06": ("DES-04", "Sobrecarga do IPsec sobre latência e vazão"),
    "DES-07": ("DES-05", "Custo de obter a PPK a cada rekey"),
    "DES-08": (None, "Comparação com a montagem manual pela interface do GNS3"),
}


def thesis_id(repo_id: str) -> Optional[str]:
    """ID do TCC para um ID do repositório (``None`` se o TCC não o numerou ou se o ID é desconhecido)."""
    return PLAN_IDS.get(repo_id, (None, ""))[0]


def repo_id(thesis: str) -> Optional[str]:
    """ID do repositório para um ID numerado no TCC."""
    for rid, (tid, _) in PLAN_IDS.items():
        if tid == thesis:
            return rid
    return None


def title(repo: str) -> str:
    return PLAN_IDS.get(repo, (None, ""))[1]
