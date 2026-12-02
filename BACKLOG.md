# Backlog

| # | Item | Situação | Onde |
|---|---|---|---|
| 1 | Interface gráfica do scanner (`iotscan-gui.exe`) | em revisão | PR #1 |
| 2 | Tela ♥ Apoie o projeto (PT2VHF Support), porte do Mesh Analyzer v0.7.0, versão 0.2.0 | em revisão (PR em rascunho) | issue #2 |

Ideias ainda sem issue estão em "Próximos passos sugeridos" no [`iot-scanner/README.md`](iot-scanner/README.md).

## Critérios de aceite do item 2

Lista completa na issue #2. Resumo: o scanner continua 100% gratuito e nenhuma função depende
do módulo; só configuração assinada (Ed25519, chave `c166fd0e203c8a4c`) e validada libera os
meios; Pix gerado no aparelho e idêntico ao da referência; endereços por comparação exata;
qualquer falha mostra "Contribuições temporariamente indisponíveis".

Pendências do mantenedor: ler o QR Code no aplicativo do banco e conferir o nome do
beneficiário; renovar a configuração publicada antes de 02/03/2027.
