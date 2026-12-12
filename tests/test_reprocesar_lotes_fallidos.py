"""Tests del script de reproceso de la cola SQS de lotes fallidos, con SQS y Lambda simulados."""

from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import sys
from pathlib import Path

import pytest

_RUTA = Path(__file__).resolve().parents[1] / "scripts" / "reprocesar_lotes_fallidos.py"
_spec = importlib.util.spec_from_file_location("reprocesar_lotes_fallidos", _RUTA)
rep = importlib.util.module_from_spec(_spec)
sys.modules["reprocesar_lotes_fallidos"] = rep  # dataclass necesita el módulo registrado
_spec.loader.exec_module(rep)


def evento_s3(key: str) -> dict:
    return {
        "Records": [
            {
                "eventSource": "aws:s3",
                "s3": {"bucket": {"name": "raw-bucket"}, "object": {"key": key}},
            }
        ]
    }


def destino(key: str, err: str = "connection to server timed out") -> str:
    """Mensaje con el formato del destino on-failure de una invocación asíncrona."""
    return json.dumps(
        {
            "version": "1.0",
            "timestamp": "2026-12-12T18:00:00Z",
            "requestContext": {
                "requestId": "r",
                "functionArn": "arn:aws:lambda:us-east-1:1:function:etl:$LATEST",
                "condition": "RetriesExhausted",
                "approximateInvokeCount": 3,
            },
            "requestPayload": evento_s3(key),
            "responseContext": {
                "statusCode": 200,
                "executedVersion": "$LATEST",
                "functionError": "Unhandled",
            },
            "responsePayload": {"errorMessage": err, "errorType": "OperationalError"},
        }
    )


class FakeSQS:
    def __init__(self, cuerpos):
        self.msgs = {f"m{i:02d}": {"Body": b, "n": 0} for i, b in enumerate(cuerpos)}
        self.oculto: set[str] = set()

    def get_queue_attributes(self, **_):
        return {"Attributes": {"ApproximateNumberOfMessages": str(len(self.msgs))}}

    def receive_message(
        self, QueueUrl, MaxNumberOfMessages, WaitTimeSeconds, VisibilityTimeout, AttributeNames
    ):
        out = []
        for mid, m in self.msgs.items():
            if mid in self.oculto or len(out) >= MaxNumberOfMessages:
                continue
            m["n"] += 1
            self.oculto.add(mid)
            out.append(
                {
                    "MessageId": mid,
                    "ReceiptHandle": "rh-" + mid,
                    "Body": m["Body"],
                    "Attributes": {"ApproximateReceiveCount": str(m["n"])},
                }
            )
        return {"Messages": out} if out else {}

    def delete_message(self, QueueUrl, ReceiptHandle):
        del self.msgs[ReceiptHandle[3:]]
        self.oculto.discard(ReceiptHandle[3:])

    def change_message_visibility(self, QueueUrl, ReceiptHandle, VisibilityTimeout):
        self.oculto.discard(ReceiptHandle[3:])


class FakeLambda:
    def __init__(self, fallan):
        self.fallan = set(fallan)
        self.invocados: list[str] = []

    def invoke(self, FunctionName, InvocationType, Payload):
        key = json.loads(Payload)["Records"][0]["s3"]["object"]["key"]
        self.invocados.append(key)
        if key in self.fallan:
            error = {"errorMessage": "could not connect to server", "errorType": "OperationalError"}
            return {"FunctionError": "Unhandled", "Payload": io.BytesIO(json.dumps(error).encode())}
        ok = {
            "statusCode": 200,
            "batch_id": 7,
            "rows_read": 10,
            "rows_valid": 10,
            "rows_rejected": 0,
        }
        return {"Payload": io.BytesIO(json.dumps(ok).encode())}


def correr(cuerpos, fallan=(), extra=()):
    sqs, lam = FakeSQS(cuerpos), FakeLambda(fallan)
    salida = io.StringIO()
    with contextlib.redirect_stdout(salida):
        rc = rep.main(["--cola", "q", "--funcion", "etl", *extra], clientes=(sqs, lam))
    return rc, sqs, lam, salida.getvalue()


@pytest.fixture
def corrida_mixta():
    cuerpos = [
        destino("b/lote_a.csv"),
        destino("b/lote_b.csv"),
        json.dumps(evento_s3("b/lote_c.csv")),
        "{no es json",
        json.dumps({"foo": 1}),
    ]
    return correr(cuerpos, fallan={"b/lote_b.csv"})


def test_destino_on_failure_exitoso_se_borra(corrida_mixta):
    _, sqs, _, _ = corrida_mixta
    assert "m00" not in sqs.msgs


def test_lote_que_vuelve_a_fallar_queda_visible(corrida_mixta):
    _, sqs, _, _ = corrida_mixta
    assert "m01" in sqs.msgs and "m01" not in sqs.oculto


def test_formato_dlq_clasico_se_reprocesa(corrida_mixta):
    _, sqs, _, _ = corrida_mixta
    assert "m02" not in sqs.msgs


def test_mensajes_invalidos_quedan_en_la_cola(corrida_mixta):
    _, sqs, lam, _ = corrida_mixta
    assert {"m03", "m04"} <= set(sqs.msgs)
    assert not ({"m03", "m04"} & sqs.oculto)
    assert sorted(lam.invocados) == ["b/lote_a.csv", "b/lote_b.csv", "b/lote_c.csv"]


def test_codigo_de_salida_y_salida_por_pantalla(corrida_mixta):
    rc, _, _, out = corrida_mixta
    assert rc == 1
    assert "connection to server timed out (RetriesExhausted)" in out
    assert "10 leídas, 10 válidas, 0 rechazadas" in out


def test_listar_no_invoca_ni_borra():
    rc, sqs, lam, out = correr([destino("b/x.csv"), destino("b/y.csv")], extra=["--listar"])
    assert rc == 0
    assert lam.invocados == []
    assert len(sqs.msgs) == 2
    assert "2 mensajes revisados" in out


def test_recorre_toda_la_cola_aunque_haya_fallas():
    cuerpos = [destino(f"b/l{i:02d}.csv") for i in range(25)]
    fallan = {f"b/l{i:02d}.csv" for i in range(0, 24, 2)}
    rc, sqs, lam, _ = correr(cuerpos, fallan=fallan)
    assert len(lam.invocados) == 25 and len(set(lam.invocados)) == 25
    assert len(sqs.msgs) == 12 and not sqs.oculto
    assert rc == 1


def test_max_limita_los_mensajes_procesados():
    rc, sqs, lam, _ = correr([destino(f"b/m{i}.csv") for i in range(5)], extra=["--max", "3"])
    assert rc == 0
    assert len(lam.invocados) == 3
    assert len(sqs.msgs) == 2
