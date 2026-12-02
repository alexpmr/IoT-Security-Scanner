# PT2VHF Support no IoT Security Scanner

Tela **♥ Apoie o projeto** da interface gráfica (`iotscan-gui.exe` / `python -m iotscan.gui`):
contribuição voluntária por Pix, Buy Me a Coffee e GitHub Sponsors.

O scanner continua **100% gratuito, sem publicidade, sem assinatura obrigatória e sem
restrição de funcionalidades**. Quem contribui e quem não contribui têm exatamente as mesmas
funções: nenhuma parte do scanner consulta este módulo.

## Referência

Este módulo é um porte do PT2VHF Support publicado no **PT2VHF Mesh Analyzer v0.7.0**
(`alexpmr/PT2VHF-Mesh-Analyzer`, tag `v0.7.0`). Arquitetura, segurança, modelo de ameaças,
gestão de chaves, resposta a incidentes e plano de testes valem como estão lá, em
`docs/support/` daquele repositório:

- `ARCHITECTURE.md`, `SECURITY.md`, `THREAT_MODEL.md`, `TEST_PLAN.md`
- `KEY_MANAGEMENT.md`, `DEPLOYMENT.md`, `INCIDENT_RESPONSE.md`

A configuração assinada, a chave pública e o formato são os mesmos para todos os programas
PT2VHF:

| Item | Valor |
|---|---|
| Configuração | `https://www.pt2vhf.com/api/support.json` (até 16 KiB) |
| Assinatura | `https://www.pt2vhf.com/api/support.json.sig` (até 1 KiB) |
| Chave confiável (Ed25519) | `key_id` `c166fd0e203c8a4c`, `wq5Jb4iLSJ4G1O1eb8aH+rUFa2HTVQFMLYbb8PUE9GQ=` |
| Chaves revogadas | nenhuma |
| Formato | [`support.schema.json`](support.schema.json), exemplo em [`support.example.json`](support.example.json) |

Este projeto **não** tem a ferramenta de assinatura nem nenhuma chave privada.

## O que é diferente aqui

| Ponto | Mesh Analyzer v0.7.0 | IoT Security Scanner |
|---|---|---|
| Código do módulo | `mesh_analyzer/support/` | `iotscan/support/` (cópia; mudanças abaixo) |
| Interface | `ui.html` + rotas `/api/support/*` | `iotscan/support_gui.py` (janela tkinter), sem API HTTP |
| Acesso remoto | rotas protegidas por endereço local e CSRF | não existe: a janela só roda no próprio computador |
| Contexto TLS | `mesh_analyzer.net.ssl_context()` (truststore/certifi) | `ssl.create_default_context()` do Python (no Windows, usa o repositório de certificados do sistema), TLS 1.2+ |
| User-Agent | `PT2VHF-Mesh-Analyzer/<versão>` | `PT2VHF-IoT-Security-Scanner/<versão>` |
| QR Code | codificador do ReportLab | `segno` (correção de erro M, modo byte) |
| Botão | barra superior, Ajuda e Sobre | barra superior da janela (o scanner não tem Ajuda nem Sobre) |
| Idiomas | pt, en, es | pt (único idioma do scanner) |
| Salvar QR em PNG | sim | não (só copiar o código e ler o QR na tela) |
| Log | `pt2vhf.mesh` | `iotscan.support` |
| Cache e estado | pasta de dados do app | `%LOCALAPPDATA%\iotscan\support` (Windows), `~/.local/share/iotscan/support` (Linux), `~/Library/Application Support/iotscan/support` (macOS) |

Os arquivos `trust.py`, `crypto.py`, `schema.py`, `urls.py`, `store.py`, `service.py` e
`errors.py` são idênticos aos da referência, exceto o nome do logger em `service.py`.
O texto Pix Copia e Cola é gerado pelo mesmo código (`pix.build_payload`) e é idêntico,
caractere por caractere, ao da referência. O desenho do QR pode diferir do ReportLab no padrão
de máscara, mas codifica o mesmo texto.

## Dependências

Só a tela de apoio usa bibliotecas de terceiros (o scanner segue só com a biblioteca padrão):

| Biblioteca | Para quê | Origem e licença | Por quê |
|---|---|---|---|
| `cryptography>=42` | verificar a assinatura Ed25519 | PyCA, Apache-2.0 ou BSD | a biblioteca padrão do Python não tem Ed25519; é a mesma da referência, com Ed25519 desde a 2.6 e suporte ao Python 3.10+ |
| `segno>=1.6,<2` | matriz do QR Code, gerada no aparelho | Lars Heuer, BSD-3 | Python puro, sem dependências, mantida; evita trazer o ReportLab só para isso |

Se uma delas faltar, a tela mostra "Contribuições temporariamente indisponíveis" e o scanner
segue normal.

## Comportamento

Igual ao da referência: nada é consultado até o usuário clicar em **♥ Apoie o projeto**; a
consulta roda em segundo plano; a assinatura é conferida sobre os bytes recebidos antes de
interpretar o JSON; JSON estrito; esquema fechado; validade; proteção contra rollback e
replay; cache de até 24 h revalidado a cada leitura; bloqueio e descarte do cache em falha de
segurança; espera de 60 s dobrando até 1 h depois de falhas; nova consulta com cache válido só
depois de 1 h.

Na tela:

- valores sugeridos da configuração, valor digitado de R$ 1,00 a R$ 10.000,00 e valor livre;
- o aviso "Antes de confirmar o Pix, confira o nome e os dados do beneficiário apresentados
  pelo seu banco." fica sempre visível;
- **Copiar código Pix** usa o código guardado em memória, não o texto do campo;
- os links abrem no navegador padrão do sistema, com o endereço conferido de novo no clique e
  o nome do servidor ao lado do botão;
- o programa nunca pede senha, token, código de autenticação ou dados de cartão, não acompanha
  pagamentos e nunca diz que um pagamento foi confirmado.

## Testes

```bash
pip install -r requirements.txt
python -m unittest discover -s tests -t .
```

- `tests/test_support_core.py` e `tests/test_support_pix.py`: portados da referência
  (assinatura, JSON estrito, esquema, URLs, rollback, cache, cliente HTTPS, vetores do BR Code).
- `tests/test_support_gui.py`: chave de produção embutida, nenhuma chave privada no repositório,
  isolamento do scanner, e a janela tkinter com configuração assinada por chave descartável.

Todas as chaves dos testes são geradas em memória a cada execução e não são de produção.
Nenhum teste faz pagamento nem acessa a rede.

## Riscos que continuam existindo

- Um computador que nunca abriu a tela aceita qualquer configuração assinada e ainda válida,
  mesmo antiga.
- Relógio errado no computador muda o resultado da conferência de validade.
- Revogação de chave só chega com uma versão nova do programa.
- O `.exe` não é assinado. Quem controlar o lugar de onde ele é baixado pode distribuir um
  programa adulterado, o que anula os controles deste módulo.
- A configuração publicada vence em 02/03/2027. Sem renovação pelo mantenedor, todos os
  programas passam a mostrar "Contribuições temporariamente indisponíveis".
