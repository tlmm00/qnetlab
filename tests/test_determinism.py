"""FID-09 (determinismo da geração das configurações), offline.

Critério (registrado antes da execução): a mesma descrição declarativa, gerada 10 vezes em workspaces novos, produz
os mesmos artefatos (``.rsc``, ``.bootstrap.rsc``, ``kme_config.yaml`` de cada KME e a lista de entidades da PKI)
byte a byte, depois de trocar cada segredo do ``state.json`` (PSK do IKE, PPK estática, sementes KMA) por um marcador
com o nome do segredo. 0 diferenças fora dos segredos. Gerar de novo no MESMO workspace não muda nada.
"""
import hashlib
import json
from pathlib import Path

import pytest

from qnetlab.addressing import build_plan
from qnetlab.config import load_topology
from qnetlab.containers.kme_config import render_kme_config
from qnetlab.dataplane.renderer import RouterConfigRenderer
from qnetlab.pki import entities_from_plan
from qnetlab.workspace import Workspace

pytestmark = pytest.mark.plan("FID-09")

ROOT = Path(__file__).resolve().parents[1]
RUNS = 10


def _artifacts(topo_path: Path, work: Path) -> dict:
    topo = load_topology(topo_path)
    plan = build_plan(topo)
    ws = Workspace(work, topo.name).ensure()
    out = {}
    for name, path in sorted(RouterConfigRenderer(topo, plan, ws).render_all().items()):
        out[f"rsc/{name}"] = Path(path).read_text(encoding="utf-8")
    for site in sorted(plan.sites):
        out[f"kme/{site}"] = render_kme_config(topo, plan, ws, site)
    out["pki/entities"] = json.dumps([e.__dict__ for e in entities_from_plan(topo, plan)], sort_keys=True, default=list)
    secrets = ws.load_state().get("secrets", {})
    for key, value in sorted(secrets.items(), key=lambda kv: -len(kv[1])):
        for k in out:
            out[k] = out[k].replace(value, f"<secret:{key}>")
    return out


def _digest(arts: dict) -> str:
    return hashlib.sha256(json.dumps(arts, sort_keys=True).encode()).hexdigest()


@pytest.mark.parametrize("topology", ["ring4.yaml", "ring6.yaml", "ring8.yaml", "ring4-control.yaml",
                                      "ring4-scarce.yaml"])
def test_fid09_generation_is_deterministic_apart_from_secrets(tmp_path, topology):
    path = ROOT / "topologies" / topology
    first = _artifacts(path, tmp_path / "run0")
    assert first, "nada gerado"
    for i in range(1, RUNS):
        again = _artifacts(path, tmp_path / f"run{i}")
        diff = sorted(k for k in set(first) | set(again) if first.get(k) != again.get(k))
        assert not diff, f"execução {i}: artefatos diferentes fora dos segredos: {diff[:5]}"
    assert any("<secret:" in v for v in first.values()), "nenhum segredo encontrado: a normalização não rodou"


def test_fid09_regenerating_in_the_same_workspace_is_byte_identical(tmp_path, ring4_path):
    a = _artifacts(ring4_path, tmp_path / "same")
    b = _artifacts(ring4_path, tmp_path / "same")
    assert _digest(a) == _digest(b)


def test_fid09_secrets_really_differ_between_workspaces(tmp_path, ring4_path):
    """Controle: sem a normalização, dois workspaces novos diferem (os segredos são aleatórios, não fixos)."""
    def raw(work):
        topo = load_topology(ring4_path)
        ws = Workspace(work, topo.name).ensure()
        plan = build_plan(topo)
        return render_kme_config(topo, plan, ws, 1)
    assert raw(tmp_path / "a") != raw(tmp_path / "b")
