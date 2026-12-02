# Auditor Zigbee

Lê o que o Zigbee2MQTT publica no MQTT e aponta problemas de segurança e de saúde da rede.
**Somente leitura:** a única mensagem enviada é o pedido de mapa da rede
(`zigbee2mqtt/bridge/request/networkmap`), que lê as tabelas de vizinhos e não muda nada.

## O que é verificado

| Verificação | Severidade |
|---|---|
| Chave de rede = chave de exemplo pública do Z2M | crítica |
| Pareamento aberto (permit_join) sem prazo / com prazo | crítica / alta |
| Chave de rede fraca (repetida, sequencial) | alta |
| Broker MQTT aceita conexão sem senha | alta |
| Dispositivo fora da lista `known_devices` | alta |
| Dispositivo novo desde a última auditoria | média |
| Dispositivo não reconhecido / entrevista falhou | média |
| Atualização de firmware (OTA) disponível | média |
| LQI muito baixo, offline, router/coordenador com filhos demais | média |
| Canal Zigbee em conflito com o seu Wi-Fi (`wifi_channels`) | média |
| LQI baixo, sem notícias há muito tempo, bateria baixa, router sem resposta ao mapa | baixa |
| PAN ID padrão, firmware antigo do coordenador, Z2M 1.x, checagem OTA desligada | baixa |

Problemas **críticos e altos novos** viram uma notificação no Home Assistant (uma vez por problema).
O sensor `sensor.auditoria_zigbee_problemas` mostra o total e os principais achados, para usar em automações.

## Opções

- `base_topic`: o mesmo do Zigbee2MQTT (padrão `zigbee2mqtt`).
- `scan_interval_minutes`: intervalo entre auditorias (padrão 60).
- `request_networkmap`: pedir o mapa da rede (LQI por enlace e filhos por router). Em redes grandes o
  mapa gera um pouco de tráfego Zigbee por 1 a 3 minutos; desligue se preferir.
- `wifi_channels`: canais do seu Wi-Fi 2,4 GHz (ex. `[1, 6]`) para checar sobreposição exata.
- `known_devices`: IEEE dos seus dispositivos (ex. `0x00158d0001020304`). Vazio = não checa.
  Mesmo vazio, o auditor lembra o que já viu e avisa sobre dispositivos novos.
- `lqi_warning`, `max_children`: limites de alerta.
- `mqtt_*`: só se o broker não for o add-on Mosquitto (com ele, as credenciais são obtidas sozinhas).

## O que não dá para checar pelo MQTT

- **Install codes:** o Zigbee2MQTT não tem modo "exigir install code"; o pareamento normal usa a chave de
  link global do Zigbee 3.0. A defesa prática é manter o pareamento fechado (verificado acima).
- **Dispositivos de fora tentando entrar** ou interferência de rádio exigem um segundo dongle em modo sniffer.
