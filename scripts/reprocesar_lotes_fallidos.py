"""Reprocesa los lotes que quedaron en la cola SQS de lotes fallidos del ETL.

Cuando la Lambda ETL falla después de sus 2 reintentos automáticos, AWS deja el evento
original de S3 en la cola. Este script lee esos mensajes, vuelve a invocar el ETL con el
mismo evento y espera el resultado:

  - si el ETL termina bien, borra el mensaje de la cola;
  - si vuelve a fallar, deja el mensaje en la cola y muestra el error.

Reprocesar es seguro: el ETL descarta eventos repetidos por event_id (ON CONFLICT DO NOTHING).

Acepta los dos formatos que AWS puede dejar en la cola:
  - destino "en caso de falla" (on-failure destination): el evento viene en `requestPayload`
    y el error en `responsePayload`;
  - dead-letter queue clásica: el cuerpo del mensaje es directamente el evento de S3.

Uso:
    python scripts/reprocesar_lotes_fallidos.py --cola URL_DE_LA_COLA --funcion NOMBRE_ETL \\
        [--listar] [--max N]

    --listar   solo muestra qué lotes hay en la cola y por qué fallaron; no invoca ni borra nada.
    --max N    procesa como máximo N mensajes (por defecto, todos).
    --region / --profile   como en la AWS CLI.

Permisos de IAM necesarios para quien lo ejecuta:
    sqs:ReceiveMessage, sqs:DeleteMessage, sqs:ChangeMessageVisibility y
    sqs:GetQueueAttributes sobre la cola; lambda:InvokeFunction sobre la función ETL.

Configuración de la cola en AWS: docs/cola-lotes-fallidos.md.
"""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import dataclass

VISIBILIDAD_S = 300  # tiempo que el mensaje queda oculto mientras se reprocesa


@dataclass
class LoteFallido:
    message_id: str
    receipt_handle: str
    evento: dict | None  # evento original de S3, listo para reenviar al ETL
    archivo: str  # bucket/clave del lote, para mostrar
    error_original: str  # por qué falló (si el mensaje lo trae)
    intentos_previos: int  # cuántas veces se leyó el mensaje de la cola


def interpretar(mensaje: dict) -> LoteFallido:
    """Extrae el evento de S3 y el error de un mensaje de la cola, en cualquiera de los formatos."""
    intentos = int(mensaje.get("Attributes", {}).get("ApproximateReceiveCount", "1")) - 1
    base = dict(
        message_id=mensaje["MessageId"],
        receipt_handle=mensaje["ReceiptHandle"],
        intentos_previos=intentos,
    )
    try:
        cuerpo = json.loads(mensaje["Body"])
    except (json.JSONDecodeError, TypeError):
        return LoteFallido(
            evento=None, archivo="?", error_original="el mensaje no es JSON válido", **base
        )

    if isinstance(cuerpo, dict) and "requestPayload" in cuerpo:  # destino on-failure
        evento = cuerpo.get("requestPayload")
        respuesta = cuerpo.get("responsePayload") or {}
        condicion = cuerpo.get("requestContext", {}).get("condition", "")
        error = (
            respuesta.get("errorMessage")
            or respuesta.get("errorType")
            or condicion
            or "sin detalle"
        )
        if condicion and condicion not in error:
            error = f"{error} ({condicion})"
    else:  # DLQ clásica
        evento, error = cuerpo, "sin detalle (DLQ: el mensaje no trae el error)"

    if not isinstance(evento, dict) or not evento.get("Records"):
        return LoteFallido(
            evento=None, archivo="?", error_original=f"no trae un evento de S3: {error}", **base
        )

    s3 = evento["Records"][0].get("s3", {})
    archivo = f'{s3.get("bucket", {}).get("name", "?")}/{s3.get("object", {}).get("key", "?")}'
    return LoteFallido(evento=evento, archivo=archivo, error_original=str(error), **base)


def recibir(sqs, cola: str, maximo: int | None, visibilidad: int):
    """Recibe mensajes de a 10 hasta vaciar la cola o llegar a `maximo`. No repite mensajes."""
    vistos: set[str] = set()
    while maximo is None or len(vistos) < maximo:
        lote = min(10, maximo - len(vistos)) if maximo else 10
        resp = sqs.receive_message(
            QueueUrl=cola,
            MaxNumberOfMessages=lote,
            WaitTimeSeconds=2,
            VisibilityTimeout=visibilidad,
            AttributeNames=["ApproximateReceiveCount"],
        )
        nuevos = [m for m in resp.get("Messages", []) if m["MessageId"] not in vistos]
        if not nuevos:
            return
        for m in nuevos:
            vistos.add(m["MessageId"])
            yield m


def invocar_etl(lambda_client, funcion: str, evento: dict) -> tuple[bool, str]:
    """Invoca el ETL de forma síncrona. Devuelve (ok, detalle)."""
    resp = lambda_client.invoke(
        FunctionName=funcion,
        InvocationType="RequestResponse",
        Payload=json.dumps(evento).encode("utf-8"),
    )
    payload = resp["Payload"].read().decode("utf-8", errors="replace")
    try:
        datos = json.loads(payload) if payload else {}
    except json.JSONDecodeError:
        datos = {"raw": payload}
    if resp.get("FunctionError"):
        return False, datos.get("errorMessage") or datos.get("errorType") or payload[:300]
    if isinstance(datos, dict) and datos.get("statusCode") not in (None, 200):
        return False, f"statusCode {datos.get('statusCode')}: {payload[:300]}"
    if isinstance(datos, dict) and "rows_valid" in datos:
        return True, (
            f"batch_id {datos.get('batch_id')}: {datos.get('rows_read')} leídas, "
            f"{datos.get('rows_valid')} válidas, {datos.get('rows_rejected')} rechazadas"
        )
    return True, payload[:300]


def crear_clientes(region: str | None, profile: str | None):
    import boto3
    from botocore.config import Config

    sesion = boto3.Session(region_name=region, profile_name=profile)
    # Sin reintentos automáticos en invoke: si la llamada se corta, no queremos que botocore
    # vuelva a invocar el ETL por su cuenta. Timeout de lectura largo para esperar al ETL.
    config_lambda = Config(
        read_timeout=900, connect_timeout=10, retries={"total_max_attempts": 1}
    )
    return sesion.client("sqs"), sesion.client("lambda", config=config_lambda)


def main(argv: list[str] | None = None, clientes=None) -> int:
    ap = argparse.ArgumentParser(description="Reprocesa la cola SQS de lotes fallidos del ETL.")
    ap.add_argument("--cola", required=True, help="URL de la cola SQS de lotes fallidos")
    ap.add_argument("--funcion", required=True, help="nombre o ARN de la Lambda ETL")
    ap.add_argument("--listar", action="store_true", help="solo listar; no invoca ni borra")
    ap.add_argument("--max", type=int, default=None, help="máximo de mensajes a procesar")
    ap.add_argument("--region")
    ap.add_argument("--profile")
    args = ap.parse_args(argv)

    sqs, lambda_client = clientes or crear_clientes(args.region, args.profile)

    pendientes = sqs.get_queue_attributes(
        QueueUrl=args.cola, AttributeNames=["ApproximateNumberOfMessages"]
    )["Attributes"]["ApproximateNumberOfMessages"]
    print(f"Mensajes en la cola (aprox.): {pendientes}")

    # Al listar, los mensajes se ocultan solo 60 s y vuelven a estar disponibles.
    visibilidad = 60 if args.listar else VISIBILIDAD_S
    ok = fallaron = invalidos = revisados = 0
    # Los que no se pueden reprocesar quedan ocultos hasta terminar la corrida (si se liberaran
    # en el momento, la próxima lectura podría devolverlos y cortar el recorrido de la cola).
    a_liberar: list[str] = []
    for mensaje in recibir(sqs, args.cola, args.max, visibilidad):
        revisados += 1
        lote = interpretar(mensaje)
        print(
            f"\n• {lote.archivo}  (mensaje {lote.message_id[:8]}, "
            f"leído {lote.intentos_previos} veces antes)"
        )
        print(f"  error original: {lote.error_original}")

        if lote.evento is None:
            invalidos += 1
            if not args.listar:
                a_liberar.append(lote.receipt_handle)
            print(
                "  → no se puede reprocesar automáticamente; "
                "queda en la cola para revisarlo a mano"
            )
            continue
        if args.listar:
            continue

        try:
            exito, detalle = invocar_etl(lambda_client, args.funcion, lote.evento)
        except Exception as exc:  # noqa: BLE001 - error de red o de permisos: se informa y se sigue
            exito, detalle = False, f"no se pudo invocar el ETL: {exc}"

        if exito:
            sqs.delete_message(QueueUrl=args.cola, ReceiptHandle=lote.receipt_handle)
            ok += 1
            print(f"  ✓ reprocesado ({detalle}); mensaje borrado de la cola")
        else:
            a_liberar.append(lote.receipt_handle)
            fallaron += 1
            print(f"  ✗ volvió a fallar: {detalle}; el mensaje sigue en la cola")

    # Al final, los que siguen pendientes vuelven a estar visibles (y la alarma los sigue viendo).
    for receipt in a_liberar:
        sqs.change_message_visibility(
            QueueUrl=args.cola, ReceiptHandle=receipt, VisibilityTimeout=0
        )

    if args.listar:
        print(
            f"\nListado: {revisados} mensajes revisados sin cambios "
            f"({invalidos} sin evento de S3 válido). Vuelven a estar visibles en 60 s."
        )
        return 0
    print(
        f"\nResumen: {ok} reprocesados, {fallaron} volvieron a fallar, "
        f"{invalidos} no reprocesables."
    )
    return 0 if fallaron == 0 and invalidos == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
