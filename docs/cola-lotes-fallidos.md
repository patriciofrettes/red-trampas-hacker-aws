# Cola SQS de lotes fallidos del ETL

Si la Lambda ETL (`etl/`) no puede cargar un lote en RDS, el lote no se pierde: después de
2 reintentos automáticos, AWS deja el evento original de S3 en una cola SQS. El equipo lo
reprocesa con `scripts/reprocesar_lotes_fallidos.py` cuando la causa está resuelta.

```text
S3 raw/ ──(invocación asíncrona)──> Lambda ETL ──> RDS threat_intel
                                        │
                                        └─ falla 3 veces (1 + 2 reintentos)
                                              └─> SQS cola de lotes fallidos (14 días)
                                                     └─> scripts/reprocesar_lotes_fallidos.py
```

## Por qué funciona sin cambiar el ETL

- S3 invoca al ETL de forma **asíncrona**. Si la función termina con error, el servicio Lambda
  la reintenta 2 veces y después envía el evento al **destino en caso de falla**
  (*on-failure destination*), que es la cola.
- `etl/lambda_handler.py` ya termina con error si falla la conexión o la carga: `load_batch_to_postgres`
  hace `rollback`, marca el lote como `FAILED` en `threat_intel.etl_batches` y relanza la excepción.
- **Reprocesar es seguro:** el archivo crudo sigue en `raw/` y el ETL descarta eventos repetidos
  (`ON CONFLICT (event_id) DO NOTHING`; también en `dim_ips` y `dim_credentials`).
- El envío a la cola lo hace el servicio Lambda, **fuera de la VPC**: no hace falta un VPC endpoint
  de SQS (que tiene costo) ni NAT Gateway.

## Recursos que hay que crear en AWS

| Recurso | Configuración |
|---|---|
| Cola SQS | Estándar (no FIFO). Retención de mensajes: **14 días** (`MessageRetentionPeriod=1209600`). |
| Invocación asíncrona del ETL | `MaximumRetryAttempts=2`. Destino en caso de falla: la cola. |
| Rol de ejecución del ETL | `sqs:SendMessage` sobre el ARN de la cola. |
| Alarma de CloudWatch | Métrica `ApproximateNumberOfMessagesVisible` de la cola, `Maximum` > 0 durante 1 período de 5 min. Acción: el mismo tema SNS de la otra alarma. |
| Quien reprocesa (usuario o rol) | `sqs:ReceiveMessage`, `sqs:DeleteMessage`, `sqs:ChangeMessageVisibility` y `sqs:GetQueueAttributes` sobre la cola; `lambda:InvokeFunction` sobre el ETL. |

La cola se vigila con la alarma y **no** como KPI del dashboard: la Lambda `export` está en la VPC
y no puede leer SQS sin un endpoint pago.

Ejemplo con la AWS CLI (reemplazá los nombres y la cuenta):

```bash
aws sqs create-queue --queue-name etl-lotes-fallidos \
    --attributes MessageRetentionPeriod=1209600

aws lambda put-function-event-invoke-config --function-name <ETL> \
    --maximum-retry-attempts 2 \
    --destination-config '{"OnFailure":{"Destination":"arn:aws:sqs:<region>:<cuenta>:etl-lotes-fallidos"}}'

aws cloudwatch put-metric-alarm --alarm-name etl-lotes-fallidos-con-mensajes \
    --namespace AWS/SQS --metric-name ApproximateNumberOfMessagesVisible \
    --dimensions Name=QueueName,Value=etl-lotes-fallidos \
    --statistic Maximum --period 300 --evaluation-periods 1 \
    --threshold 0 --comparison-operator GreaterThanThreshold \
    --alarm-actions arn:aws:sns:<region>:<cuenta>:<tema>
```

Al configurar el destino desde la consola, Lambda intenta agregar el permiso `sqs:SendMessage` al rol
del ETL; con la CLI hay que agregarlo a mano.

## Reprocesar

```bash
# Ver qué lotes fallaron y por qué, sin tocar nada
python scripts/reprocesar_lotes_fallidos.py --cola <URL_COLA> --funcion <ETL> --listar

# Reprocesarlos (opcional: --max N, --region, --profile)
python scripts/reprocesar_lotes_fallidos.py --cola <URL_COLA> --funcion <ETL>
```

Por cada mensaje, el script:

1. Saca el evento original de S3 y el error (por ejemplo,
   `connection to server timed out (RetriesExhausted)`). Entiende el formato del destino en caso
   de falla y también el de una dead-letter queue clásica.
2. Invoca el ETL de forma síncrona con ese evento, sin reintentos de `boto3`, y muestra el
   resultado (`batch_id 7: 10 leídas, 10 válidas, 0 rechazadas`).
3. Si el ETL termina bien, borra el mensaje. Si vuelve a fallar, el mensaje queda en la cola y
   la alarma lo sigue viendo.
4. Los mensajes sin un evento de S3 válido no se tocan: quedan para revisarlos a mano.

Termina con código 1 si quedó algo pendiente. Solo necesita `boto3` (ya está en `requirements.txt`).

También se puede reprocesar a mano desde la consola: copiar `requestPayload` del mensaje e
invocar el ETL con ese JSON como evento de prueba, y después borrar el mensaje.

## Tener en cuenta

- **Plazo:** el mensaje dura 14 días en la cola y el archivo tiene que seguir en `raw/`. Pasado ese
  plazo hay que volver a subir el lote.
- **Cada intento suma una fila en `etl_batches`.** Un lote reprocesado queda con una fila `FAILED`
  y otra `SUCCESS`, así que el KPI de lotes fallidos de `analytics/` cuenta también fallas ya
  resueltas.
- **Capa gratuita:** SQS da 1.000.000 de solicitudes por mes. La cola solo recibe mensajes cuando
  un lote falla; en operación normal el uso es casi cero. La alarma es una de las 10 gratuitas
  de CloudWatch.

## Demo

1. Quitar por un momento la regla del Security Group que deja al ETL llegar a RDS (más rápido que
   detener RDS, que tarda varios minutos en parar y volver a arrancar).
2. Subir un lote a `raw/`. Tras los 2 reintentos (puede tardar unos minutos), el evento aparece en
   la cola y salta la alarma.
3. Restaurar la regla y correr el script: el lote se carga y no hay filas duplicadas.

Al limpiar la cuenta, borrar también la cola y su alarma.
