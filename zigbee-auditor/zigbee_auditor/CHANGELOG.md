## 0.1.0
- Primeira versão: auditoria somente leitura do Zigbee2MQTT via MQTT, painel no ingress, sensor e notificações no HA.

## 0.1.1
- Descoberta do broker: se o Supervisor não fornecer o serviço MQTT, tenta core-mosquitto, homeassistant e 172.30.32.1:1883.
- O painel mostra o motivo real da falha e o que preencher (mqtt_host, usuário e senha).

## 0.1.2
- Pede acesso à API do Supervisor (hassio_api) para ler o login que o Mosquitto oferece aos add-ons.
- Se o login falhar, o painel mostra o motivo dado pelo Supervisor.

## 0.1.3
- mqtt_host aceita "mqtt://nome:porta"; se o nome não existir, procura o broker sozinho.
- A mensagem de erro mostra qual broker foi usado.
