# Auditor Zigbee (add-on do Home Assistant)

Auditoria **somente leitura** da rede Zigbee do Zigbee2MQTT. Roda no próprio Home Assistant,
ao lado do Zigbee2MQTT, e lê os dados pelo MQTT (o dongle continua sendo só o coordenador).
Detalhes do que é verificado: [zigbee_auditor/DOCS.md](zigbee_auditor/DOCS.md).

## Instalar (add-on local)

1. No Home Assistant, instale o add-on **Samba share** ou **Advanced SSH & Web Terminal**
   (Configurações → Complementos → Loja de complementos).
2. Copie a pasta `zigbee_auditor` (inteira) para dentro da pasta **`addons`** do HA.
   - Samba: no Windows abra `\\homeassistant.local\addons` (ou `\\IP-DO-HA\addons`) e cole a pasta.
   - SSH: `scp -r zigbee_auditor root@IP-DO-HA:/addons/`
   O resultado deve ser `/addons/zigbee_auditor/config.yaml`.
3. Em **Configurações → Complementos → Loja de complementos**, menu ⋮ → **Verificar atualizações**.
   Aparece a seção **Complementos locais** com o **Auditor Zigbee**.
4. Abra, clique em **Instalar** (ele monta a imagem; leva 1 a 2 minutos).
5. Na aba **Configuração**, ajuste se quiser (ex. `wifi_channels: [1, 6]`). Com o add-on Mosquitto,
   o MQTT é configurado sozinho.
6. **Iniciar** e ligue **Mostrar na barra lateral**. O painel **Auditor Zigbee** mostra o relatório;
   a primeira auditoria termina em 1 a 3 minutos (por causa do mapa da rede).

Também cria `sensor.auditoria_zigbee_problemas` e notificações para problemas críticos/altos novos.

## Rodar no PC, sem instalar no HA

Precisa só de Python 3.10+ e de um usuário do broker MQTT:

```bash
cd zigbee_auditor/app
python -m zbaudit --host IP-DO-HA --user USUARIO --password SENHA --wifi 1 6 --html relatorio.html
```

## Testes

```bash
cd zigbee_auditor/app
python -m unittest discover -s tests -t .
```

Os testes usam um broker MQTT falso que imita o Zigbee2MQTT 2.x e 1.x, e confirmam que o único
tópico publicado pelo auditor é o pedido de mapa da rede.
