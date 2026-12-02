# 🎣 Investigação de Phishing: falso aviso do Reclame Aqui + página falsa de Webmail

```text
$ ./triagem.sh --caso "reclame-aqui-fake" --data 2026-11-25
[+] E-mail suspeito recebido ........ OK
[+] Cabeçalhos analisados ........... OK
[+] Cadeia de URLs rastreada ........ OK
[+] Domínios / DNS / ASN ............ OK
[+] Comparação com portal legítimo .. OK
[!] VEREDITO: PHISHING CONFIRMADO
```

![tipo](https://img.shields.io/badge/tipo-An%C3%A1lise%20de%20Phishing-red)
![mitre](https://img.shields.io/badge/MITRE-T1598.003-blue)
![area](https://img.shields.io/badge/%C3%A1rea-SOC%20N1%20%2F%20Blue%20Team-green)
![status](https://img.shields.io/badge/status-conclu%C3%ADdo-brightgreen)

> Caso real de **spearphishing por link** recebido em uma caixa de e-mail corporativa.
> Este repositório documenta como triei o e-mail, validei cada indicador e cheguei à conclusão, no formato de um relatório de SOC nível 1.

---

## 📌 TL;DR

Um e-mail imitando uma **notificação do Reclame Aqui** (reclamação "Financeiro", prazo de 48h) levava a uma **página falsa de login de webmail** feita para roubar credenciais de e-mail corporativo.

| Item | Resultado |
|---|---|
| Recebido em | 25/11/2026, 04:59:44 |
| Técnica MITRE | T1598.003 (Phishing for Information: Spearphishing Link) |
| Domínio redirecionador | `sacprofisinalaqui[.]life`, criado há ~90 dias, DNS em `tinyurl.com` |
| Página de captura | `loginweb[.]acessoswebmailsegurosempre[.]com`, criada **11 dias** antes do disparo |
| Referência legítima | `webmail-seguro.com.br` (Locaweb), criada em **2013** |
| Veredito | ✅ **Phishing confirmado** |

---

## 🧰 O que este caso demonstra

| Competência | Como apareceu na investigação |
|---|---|
| Triagem de e-mail | Análise de conteúdo, tom de urgência, identidade visual imitada e destino real do link |
| Análise de cabeçalhos | Comparação entre `From`, `Return-Path` e `Authenticated sender` |
| Investigação de domínios | WHOIS/RDAP: datas de criação, status e servidores de nomes |
| Análise de infraestrutura | Registros A/TXT/NS, geolocalização e ASN dos IPs |
| Análise comparativa | Contraste entre o ambiente malicioso e o portal oficial |
| Frameworks | Mapeamento MITRE ATT&CK |
| Documentação | Extração de IOCs defanged e recomendações de contenção |

---

## 🔎 Passo a passo da investigação

### 1. O e-mail

A mensagem copia o visual do Reclame Aqui e usa três gatilhos de engenharia social: **urgência** (resposta em 48h), **autoridade** (plataforma conhecida) e **medo** (reclamação de cliente sobre assunto financeiro).

<p align="center">
  <img src="assets/01-email-recebido.png" width="360" alt="E-mail recebido (endereço da vítima ocultado)">
  <br><sub>E-mail recebido. Endereço do destinatário ocultado.</sub>
</p>

O botão **ACESSE A RECLAMAÇÃO** não aponta para o Reclame Aqui:

```text
hxxps://sacprofisinalaqui[.]life/reclemamaqui/d[.]php?email=[REDACTED]
```

Sinais de alerta já na URL:

- Erros de escrita: **SACPROFISINAL** e **RECLEMAMAQUI**.
- O e-mail da vítima vai embutido no parâmetro `email=`, o que caracteriza ataque direcionado (**spearphishing**).
- O link não entrega conteúdo próprio: ele **redireciona** para uma página de autenticação de e-mail falsa.

### 2. Remetente e cabeçalhos

O remetente exibido parece oficial, mas os cabeçalhos contam outra história:

<p align="center">
  <img src="assets/02-remetente.png" width="320" alt="Remetente exibido">
</p>

| Campo | Valor (defanged) | Observação |
|---|---|---|
| From (exibido) | `denuncia[@]reclameaquinotificacaooficialregistro[.]com[.]br` | Domínio *lookalike*, sem relação com o Reclame Aqui |
| Return-Path | `MicaelPenna693[@]macpapa1[.]store` | Domínio diferente do remetente exibido |
| Authenticated sender | `micaelpenna693[@]macpapa1[.]store` | Conta usada para autenticar o envio |

> A divergência entre os três campos mostra que o endereço visível **não é** a origem real do envio.

### 3. Idade e registro dos domínios

Domínios de phishing costumam ser novos e descartáveis. Aqui, a diferença para o portal legítimo é gritante:

| Domínio | Criado em | Idade no dia do e-mail | Observação |
|---|---|---|---|
| `sacprofisinalaqui[.]life` | 27/08/2026 | ~90 dias | Servidores de nomes `ns1-4.tinyurl.com` (encurtador de URL) |
| `acessoswebmailsegurosempre[.]com` | 14/11/2026 | **11 dias** | DNS na Cloudflare, bloqueios de transferência/atualização |
| `webmail-seguro[.]com[.]br` (legítimo) | 26/12/2013 | ~13 anos | Titular: Locaweb Serviços de Internet S/A |

<p align="center">
  <img src="assets/03-whois-redirecionador.png" width="420" alt="WHOIS do redirecionador"><br>
  <sub>WHOIS do domínio redirecionador.</sub>
</p>

<p align="center">
  <img src="assets/04-whois-login-falso.png" width="440" alt="WHOIS do domínio da página falsa"><br>
  <sub>WHOIS do domínio da página de login falsa.</sub>
</p>

<p align="center">
  <img src="assets/05-whois-webmail-oficial.png" width="420" alt="WHOIS do domínio oficial"><br>
  <sub>WHOIS do domínio oficial, para comparação.</sub>
</p>

### 4. Infraestrutura: DNS, IP e ASN

| | Ambiente do ataque | Portal legítimo |
|---|---|---|
| IPs | `172.67.70.227`, `104.26.7.84`, `104.26.6.84` | `186.202.140.204`, `186.202.140.214` |
| ASN | AS13335 (Cloudflare) | AS27715 (Locaweb) |
| Localização | Ashburn, Virgínia, EUA | São Paulo, Brasil |
| Servidores de nomes | Cloudflare / tinyurl.com | `ns1-3.locaweb.com.br` |

O ataque está atrás de um **proxy reverso**, o que esconde o servidor de origem. Já o domínio oficial tem hospedagem coerente com o titular, SPF com `-all` e verificações de propriedade (Google, GlobalSign).

<p align="center">
  <img src="assets/06-dns-malicioso-cloudflare.png" width="520" alt="Registros A do domínio malicioso"><br>
  <sub>Registros A do domínio malicioso: Cloudflare, EUA.</sub>
</p>

<p align="center">
  <img src="assets/07-dns-oficial-locaweb.png" width="460" alt="Registros A do portal oficial"><br>
  <sub>Registros A do portal oficial: Locaweb, São Paulo.</sub>
</p>

<p align="center">
  <img src="assets/08-txt-spf-oficial.png" width="460" alt="Registros TXT e SPF do domínio oficial"><br>
  <sub>TXT, SPF e NS do domínio oficial.</sub>
</p>

### 5. Página de login: o que a vítima veria

A página final se apresenta como autenticação de webmail. O portal legítimo, usado como referência visual, é este:

<p align="center">
  <img src="assets/09-login-oficial-locaweb.png" width="380" alt="Portal legítimo de Webmail Locaweb"><br>
  <sub>Portal legítimo do Webmail Locaweb (referência).</sub>
</p>

A diferença está na **origem**: domínio, hospedagem e registro não pertencem à Locaweb. Qualquer senha digitada na página falsa vai direto para o atacante.

---

## 🗺️ Cadeia do ataque

```text
[E-mail falso "Reclame Aqui"]
          │  clique em "ACESSE A RECLAMAÇÃO"
          ▼
sacprofisinalaqui[.]life/reclemamaqui/d.php?email=<vítima>
          │  redirecionamento
          ▼
loginweb.acessoswebmailsegurosempre[.]com   (Cloudflare / EUA)
          │  formulário falso de webmail
          ▼
[Credenciais de e-mail enviadas ao atacante]
```

## 🧬 MITRE ATT&CK

| Técnica | ID | Evidência |
|---|---|---|
| Phishing for Information: Spearphishing Link | T1598.003 | Link personalizado com o e-mail da vítima, levando à captura de credenciais |
| Acquire Infrastructure: Domains | T1583.001 | Domínios registrados semanas/dias antes da campanha |
| Impersonation | T1656 | Imitação do Reclame Aqui e do webmail Locaweb |

## 🚩 IOCs (defanged)

```text
# Domínios
sacprofisinalaqui[.]life
acessoswebmailsegurosempre[.]com
loginweb[.]acessoswebmailsegurosempre[.]com
reclameaquinotificacaooficialregistro[.]com[.]br
macpapa1[.]store

# URL
hxxps://sacprofisinalaqui[.]life/reclemamaqui/d[.]php

# E-mails
denuncia[@]reclameaquinotificacaooficialregistro[.]com[.]br
MicaelPenna693[@]macpapa1[.]store

# IPs (Cloudflare, compartilhados: usar como contexto)
172.67.70.227
104.26.7.84
104.26.6.84

# Protocolo falso citado no e-mail
RA-20262JGF3C77L2
```

---

## ✅ Conclusão

**Phishing confirmado.** As evidências, em ordem de peso:

1. **Domínios novíssimos** (90 e 11 dias) contra 13 anos do domínio oficial.
2. **Cadeia de redirecionamento** por domínio ligado a encurtador de URL até uma página de login sem relação com a Locaweb.
3. **Cabeçalhos inconsistentes**: `From`, `Return-Path` e remetente autenticado em domínios diferentes.
4. **Infraestrutura divergente**: Cloudflare/EUA no ataque, Locaweb/São Paulo no portal legítimo.
5. **Erros de escrita** na URL e gatilhos de urgência e autoridade no texto.
6. **Personalização do alvo** com o e-mail da vítima no link.

## 🛡️ Recomendações

- **Contenção:** bloquear os domínios e a URL em DNS, proxy e gateway de e-mail; remover a mensagem de todas as caixas.
- **Verificação de impacto:** buscar nos logs acessos aos dois domínios para saber se alguém clicou ou digitou credenciais.
- **Se houve digitação de senha:** redefinir a senha, encerrar sessões, revisar regras de encaminhamento e acessos da caixa.
- **Denúncia:** Reclame Aqui, Locaweb (marca imitada), Cloudflare (abuse), Registro.br e CTIR Gov / CERT.br.
- **Próximos passos:** WHOIS de `reclameaquinotificacaooficialregistro[.]com[.]br` e `macpapa1[.]store`, e análise da página final em ambiente isolado.
- **Conscientização:** conferir o domínio real antes de clicar e desconfiar de prazos curtos.

---

## 📎 Observações

- Endereços de e-mail da vítima e da organização foram **ocultados** para publicação.
- Todos os indicadores estão em formato *defanged*. **Não acesse** os links originais.
- Caso estudado para fins de **defesa e aprendizado** (Blue Team / SOC).

---

**Autor:** Alexandre Gomes · Estudante de Análise e Desenvolvimento de Sistemas · Foco em cibersegurança (SOC N1)
