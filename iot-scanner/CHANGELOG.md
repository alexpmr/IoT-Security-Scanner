# Changelog do iotscan

## 0.2.0 (não publicada)

- **♥ Apoie o projeto** na interface gráfica: contribuição voluntária por Pix, Buy Me a Coffee
  e GitHub Sponsors (PT2VHF Support, porte do PT2VHF Mesh Analyzer v0.7.0). O scanner continua
  100% gratuito e nenhuma função depende disso. Só abre por clique; os meios vêm de uma
  configuração assinada (Ed25519) e validada; Pix Copia e Cola e QR Code gerados no computador.
  Detalhes em [`docs/support/README.md`](docs/support/README.md).
- Primeiras dependências de terceiros, só para essa tela: `cryptography` e `segno`
  (`requirements.txt`). O scanner e a linha de comando seguem só com a biblioteca padrão.
- CI: testes também no Linux com Python 3.10 (versão mínima) e conferência da configuração
  publicada com a chave embutida.

## 0.1.0

- Protótipo: descoberta, fabricante, portas, senhas de fábrica opcionais, relatórios, CLI e
  interface gráfica (PR #1).
