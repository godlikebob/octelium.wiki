# Túnel WireGuard do cliente Octelium no Windows descartando todo o tráfego de entrada

> **Status: RESOLVIDO.** Causa raiz identificada, corrigida e validada.
> Branch `fix/windows-local-route-not-locally-destined`, commit `8f64879`.

Registro técnico de uma investigação longa. Publicado porque o sintoma é enganoso
e a causa não aparece em nenhuma ferramenta de diagnóstico comum — tudo indica um
túnel saudável.

Os detalhes de ambiente (hostnames, domínio do cluster, usuários, endereçamento da
LAN) foram removidos; só o conteúdo técnico permanece. As duas máquinas são
chamadas de **ESTAÇÃO-A** (funcionava) e **ESTAÇÃO-B** (com defeito).

---

## 1. Sintoma

No Windows, o túnel sobe e parece perfeitamente saudável:

- handshake WireGuard OK, com bytes trafegando nos dois sentidos;
- endereço do túnel presente e `Preferred`;
- rotas do split tunnel instaladas;
- os pacotes de saída chegam ao cluster e o cluster responde.

E mesmo assim **nada funciona**: toda resposta que volta pelo túnel é descartada.
DNS do cluster dá `i/o timeout`, nenhuma conexão TCP se estabelece.

O `pktmon` mostra o ponto exato da morte. A resposta atravessa a miniport do
WireGuard, os filtros NDIS e chega à borda de protocolo IPv4 do `tcpip` **da
própria interface do túnel** — e ali é descartada:

```
Direction Rx, tipo IP, DropReason Not locally destined, DropLocation 0xE0004136
    ip: <dns-do-cluster>.53 > <ip-do-tunel>.<porta>: ... NXDomain ...
```

Ou seja: o `tcpip` decide que o IP de destino — **o próprio endereço do túnel,
presente na tabela e `Preferred`** — não é local.

O detalhe que tornou isso difícil: **a mesma configuração funcionava em outra
máquina**. Dois Windows 11 24H2, `tcpip.sys`/`ndis.sys`/`wireguard.sys`
bit-idênticos, configuração de interface idêntica — uma entregava, a outra não.

---

## 2. Causa raiz

`winipcfg.SetRoutes()` / `SetRoutesForFamily()` começam com `FlushRoutes(family)`,
que apaga **todas** as rotas da interface antes de instalar as configuradas.

A ordem em `doConfigureIface()` era:

```
doSetDevAddrs()   ->  cria o endereço
                      o Windows publica a rota Local  <ip>/32 -> 0.0.0.0
doSetRoutes()     ->  FLUSH apaga TUDO, inclusive a rota Local
                  ->  instala só as rotas do split tunnel
```

Essa rota `Local` é exatamente a que o `tcpip` consulta para decidir que um pacote
é destinado localmente. Sem ela, o endereço do túnel continua aparecendo normal em
`Get-NetIPAddress` (presente, `Preferred`), mas a pilha rejeita tudo que chega
endereçado a ele.

O WireGuard for Windows oficial faz o inverso — **rotas primeiro, endereços
depois** (`tunnel.configureInterface`) — então o flush acontece quando o endereço
ainda nem existe, e a rota `Local` criada em seguida sobrevive.

### Por que só numa das máquinas

Se o flush alcança ou não a rota `Local` depende de quando a pilha a publica em
relação ao flush. **É uma corrida.** Na ESTAÇÃO-A a publicação acontecia depois do
flush e a rota sobrevivia; na ESTAÇÃO-B, antes, e era apagada.

Isso explica por que duas máquinas com binários de rede idênticos e configuração
idêntica se comportavam de forma diferente — e por que a investigação passou tanto
tempo procurando uma diferença de ambiente que não existia.

---

## 3. Como diagnosticar

O sinal decisivo, em uma linha:

```powershell
$a = Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.IPAddress -like '100.65.*' }
Get-NetRoute -InterfaceIndex $a.InterfaceIndex -AddressFamily IPv4 |
    Where-Object { $_.DestinationPrefix -eq "$($a.IPAddress)/32" -and $_.Protocol -eq 'Local' }
```

- **retorna uma linha** → a rota `Local` existe, o túnel recebe normalmente;
- **não retorna nada** → é este bug; todo o tráfego de entrada será descartado.

Confirmação por captura:

```powershell
pktmon start --capture --pkt-size 256 -f cap.etl
# gere tráfego pelo túnel
pktmon stop
pktmon etl2txt cap.etl -o cap.txt
```

Procure por `Not locally destined` / `0xE0004136` na direção `Rx`.

---

## 4. O fix

Dois arquivos, 185 inserções:

| Mudança | Papel |
|---|---|
| `doConfigureIface()`: **rotas antes dos endereços** | **é este o fix** |
| `setIPIFDefaults()`: `DadTransmits=0`, `RouterDiscoveryDisabled`, `Managed/OtherStatefulConfigurationSupported=false` | endurecimento — alinha com o WireGuard oficial |
| `setIPAddresses()`: trata `ERROR_OBJECT_ALREADY_EXISTS` limpando cópias órfãs do endereço em adaptadores desconectados e repetindo | robustez — espelha o WireGuard |
| `ensureAddressesAreLocal()`: verifica que a rota `Local` foi publicada e re-atribui o endereço se não foi | rede de segurança — degrada para retry em vez de túnel morto em silêncio |

---

## 5. Validação

| | Antes | Depois |
|---|---|---|
| rota `Local` do `/32` | ausente | **presente** |
| probe DNS do cluster | TIMEOUT | **OK (101 bytes)** |
| `nslookup` no domínio interno | sem resposta | **resolve** |
| TCP no proxy do cluster | False | **True** |
| `diag: probe result` | `"bytes": 0` | **`"bytes": 101`** |

Como a causa é uma corrida, repetição importa: **5/5 restarts do serviço**, cada um
recebendo um IP novo do cluster, todos com a rota `Local` presente e DNS
respondendo.

---

## 6. Hipóteses descartadas

Registradas para não serem reabertas — todas foram testadas e **não** são a causa:

- **`DadTransmits` / `RouterDiscovery`** — aplicados e confirmados em efeito
  (`dad=0`, `rdisc=Disabled`), e o túnel **continuou quebrado**. Entraram no fix
  como endurecimento, não como correção.
- **Rota `Local` adicionada manualmente como `NetMgmt`** — não resolve. Só a rota
  de protocolo `Local`, criada pelo próprio registro do endereço, serve.
- **`WeakHostReceive`/`WeakHostSend` em todas as interfaces** — sem efeito.
  Descarta o strong host model.
- **Prefixo `/32` → `/24`** no endereço do túnel — sem efeito.
- **Rotas on-link extras** — sem efeito.
- **"O cluster responde para um IP antigo"** — a captura só contém o IP corrente.
- **Npcap, antivírus, agente de VPN corporativa** — presentes/ausentes em
  combinações que não correlacionam com a falha. Um dos agentes estava **só na
  máquina que funcionava**.
- **GPO de hardening TCP/IP, parâmetros globais, perfis de firewall** — idênticos
  nas duas máquinas.

### Dois falsos sinais que enganam

- **`ping` no próprio IP do túnel falha nas duas máquinas**, inclusive na que
  funciona (`Find-NetRoute` do próprio IP resolve pela interface física). **Não é
  sintoma.**
- **O probe UDP no gateway do túnel na porta 53 dá timeout também na máquina boa**
  — o gateway não serve DNS. Só o probe contra o DNS do cluster vale como sinal.

---

## 7. Armadilhas de método

Custaram tempo real nesta investigação:

- **Os IDs de componente do `pktmon` não são estáveis entre sessões.** Colher
  sempre `pktmon list --all` *durante* a captura. Uma análise anterior interpretou
  componentes usando um mapa de outra sessão e apontou para o lugar errado.
- A saída de `pktmon etl2txt` é **UTF-16LE** — converter antes de processar.
- Saída de SO localizado polui diffs com acentuação — normalizar para ASCII antes
  de comparar.
- **Validar todo sinal contra a máquina que funciona** antes de tratá-lo como
  sintoma. Os dois falsos sinais da seção 6 passaram por causa disso.
- O teste que realmente destravou foi montar um **túnel WireGuard oficial
  ponta-a-ponta entre as duas máquinas**, sem depender do cluster. Ele provou que a
  máquina aceitava um `/32` em adaptador WireGuard sem problema — movendo a
  suspeita do sistema operacional para o cliente.
