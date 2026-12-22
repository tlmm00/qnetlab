"""Harness dos testes de laboratório: fixtures de ``Lab`` real, restauração e registro de evidência."""
from __future__ import annotations

import hashlib
import json
import os
import re
import sys
import time
from pathlib import Path
from typing import Any, Dict, Optional

import pytest

sys.path.insert(0, str(Path(__file__).parent))            # permite `import labtools`

from qnetlab.errors import QNetLabError                    # noqa: E402
from qnetlab.lab import Lab                                # noqa: E402
from qnetlab.planids import thesis_id                      # noqa: E402

_ENV_CACHE: Dict[str, Any] = {}
TOPOLOGY_ENV = "QNETLAB_TOPOLOGY"
WORKDIR_ENV = "QNETLAB_WORKDIR"
DISRUPTIVE_ENV = "QNETLAB_DISRUPTIVE"
CAMPAIGN_ENV = "QNETLAB_CAMPAIGN"


def pytest_configure(config: pytest.Config) -> None:
    config.addinivalue_line("markers", "lab: exige um laboratório no ar (defina QNETLAB_TOPOLOGY)")
    config.addinivalue_line("markers", "disruptive: derruba enlaces/nós (o teardown restaura)")
    config.addinivalue_line("markers", "plan(id): ID do teste em docs/14-validation-test-plan.md")
    config.addinivalue_line("markers", "campaign: experimento longo de campanha (DES-06/07, REDE-01/06/10, SEG-07, "
                                       "FID-02/04); só roda com -m campaign ou QNETLAB_CAMPAIGN=1")


def pytest_collection_modifyitems(config: pytest.Config, items: list) -> None:
    here = str(Path(__file__).parent)
    enabled = bool(os.environ.get(TOPOLOGY_ENV))
    skip = pytest.mark.skip(reason=f"laboratório não configurado: defina {TOPOLOGY_ENV} (veja tests/lab/README.md)")
    markexpr = (config.getoption("-m", default="") or "").replace(" ", "")
    wants_disruptive = os.environ.get(DISRUPTIVE_ENV) == "1" or ("disruptive" in markexpr and "notdisruptive" not in markexpr)
    skip_disruptive = pytest.mark.skip(reason=f"disruptivo (derruba enlaces/nós): rode com -m disruptive ou {DISRUPTIVE_ENV}=1")
    wants_campaign = os.environ.get(CAMPAIGN_ENV) == "1" or ("campaign" in markexpr and "notcampaign" not in markexpr)
    skip_campaign = pytest.mark.skip(reason=f"campanha (minutos a horas): rode com -m campaign ou {CAMPAIGN_ENV}=1")
    for item in items:
        if str(item.fspath).startswith(here):
            item.add_marker(pytest.mark.lab)
            if not enabled:
                item.add_marker(skip)
            elif item.get_closest_marker("campaign") and not wants_campaign:
                item.add_marker(skip_campaign)               # N1/N2 da bateria não disparam experimentos de horas
            elif item.get_closest_marker("disruptive") and not wants_disruptive:
                item.add_marker(skip_disruptive)             # `make test`/`pytest` puro nunca derruba o laboratório


@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_makereport(item: pytest.Item, call: pytest.CallInfo):
    out = yield
    rep = out.get_result()
    setattr(item, f"rep_{rep.when}", rep)


# ----------------------------------------------------------------------------- fixtures
@pytest.fixture(scope="session")
def lab() -> Lab:
    topo = os.environ[TOPOLOGY_ENV]
    lab = Lab(topo, os.environ.get(WORKDIR_ENV, "build"))
    st = lab.ws.load_state()
    if not st.get("project_id") or not st.get("nodes"):
        pytest.fail(f"Laboratório '{lab.topo.name}' não está implantado em {lab.ws.root} (rode 'make up').", pytrace=False)
    try:
        lab.check_deployed()
    except QNetLabError as exc:
        pytest.fail(f"Laboratório fora do ar: {exc}", pytrace=False)
    rivals = _rival_projects(lab, st["project_id"])
    if rivals:
        pytest.fail(
            f"Outro projeto do GNS3 está com CHRs de mesmo nome ligados: {', '.join(rivals)}. Os laboratórios usam o "
            "mesmo plano de IPs (inclusive o de gerenciamento): o REST e os pings caem no laboratório errado. "
            "Derrube o outro ('make destroy TOPO=...') e refaça 'make up' deste.", pytrace=False)
    return lab


def _rival_projects(lab: Lab, own_id: str) -> list:
    """Projetos abertos (além do nosso) com nós ligados que têm o nome de um dos nossos CHRs.

    Incidente de 01/12/2026: `make up` do ring4-control com o ring4 ainda no ar -> o `upgrade` levou 0 s (o REST
    respondeu pelos CHRs do ring4), o `verify` reprovou e os testes FID-08 rodaram sobre um laboratório sem rota."""
    mine = {c.name for c in lab.plan.chrs()}
    out = []
    try:
        projects = lab.client.list_projects() or []
        for p in projects:
            if p.get("project_id") == own_id or p.get("status") != "opened":
                continue
            nodes = lab.client.list_nodes(p["project_id"]) or []
            clash = sorted(n["name"] for n in nodes if n.get("name") in mine and n.get("status") == "started")
            if clash:
                out.append(f"'{p.get('name')}' ({', '.join(clash[:3])}{'…' if len(clash) > 3 else ''})")
    except (QNetLabError, KeyError, TypeError):
        return []                      # sem como verificar: não bloqueia (check_deployed já validou o nosso)
    return out


@pytest.fixture()
def faults(lab: Lab):
    """Injetor de falhas; no teardown restaura enlaces e nós, mesmo se o teste falhar."""
    inj = lab.faults()
    yield inj
    inj.restore()


@pytest.fixture()
def capture(lab: Lab):
    return lab.capture()


class Evidence:
    """Registro de evidência de um teste (plano §10.2)."""

    def __init__(self, lab: Lab, test_id: str, nodeid: str, doc: str):
        self.lab, self.id, self.nodeid = lab, test_id, nodeid
        self.data: Dict[str, Any] = {"id": test_id, "thesis_id": thesis_id(test_id), "test": nodeid,
                                     "criterion": (doc or "").strip(),
                                     "started": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "results": {}}
        self.files: Dict[str, str] = {}

    def record(self, key: str, value: Any) -> None:
        self.data["results"][key] = value

    def attach(self, path: "str | Path") -> Path:
        p = Path(path)
        h = hashlib.sha256()
        with open(p, "rb") as fh:
            for chunk in iter(lambda: fh.read(1 << 20), b""):
                h.update(chunk)
        self.files[str(p)] = h.hexdigest()
        return p

    def write(self, outcome: str) -> Path:
        if "env" not in _ENV_CACHE:                       # o ambiente não muda durante a sessão
            _ENV_CACHE["env"] = self.lab.environment()
        self.data.update(outcome=outcome, finished=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                         files=self.files, environment=_ENV_CACHE["env"])
        d = self.lab.ws.evidence_dir
        d.mkdir(parents=True, exist_ok=True)
        safe = re.sub(r"[^A-Za-z0-9_.-]+", "_", self.id)
        # Vários testes têm o mesmo ID do plano (parametrizações, controle positivo): sem o sufixo do nodeid, dois
        # que terminam no mesmo segundo gravavam o mesmo arquivo e a segunda evidência apagava a primeira.
        tag = hashlib.sha1(self.nodeid.encode("utf-8")).hexdigest()[:6]
        path = d / f"{safe}-{time.strftime('%Y%m%dT%H%M%SZ', time.gmtime())}-{tag}.json"
        path.write_text(json.dumps(self.data, indent=2, default=str) + "\n", encoding="utf-8")
        return path


@pytest.fixture()
def evidence(request: pytest.FixtureRequest, lab: Lab):
    marker = request.node.get_closest_marker("plan")
    ev = Evidence(lab, marker.args[0] if marker else request.node.name, request.node.nodeid,
                  request.node.function.__doc__ or "")
    yield ev
    rep: Optional[Any] = getattr(request.node, "rep_call", None)
    ev.write("skipped" if rep is None else ("passed" if rep.passed else "failed" if rep.failed else "skipped"))
