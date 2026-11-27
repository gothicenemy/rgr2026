# Імітація протоколу TLS/SSL рукостискання у розподіленій радіомережі (РГР)

**Дисципліна:** Безпека програмного забезпечення (НТУУ «КПІ ім. Ігоря Сікорського», ФІОТ, 2026)  
**Виконав:** студент групи ІМ-31 Максимовський Назар Русланович  
**Варіант:** Розширений (базове 7-етапне TLS/SSL рукостискання + Root CA X.509 + неповнозв’язна топологія з 6 нод + обмеження радіопакета MTU + топологічний Broadcast)

---

## Архітектура та топологія мережі

Мережа складається з виділеного сервера центру сертифікації **Root CA (`127.0.0.1:8443`)** та **6 незалежних TCP-вузлів (`Node-A` .. `Node-F`, порти `9101..9106`)**, з’єднаних у неповнозв’язний граф (7 фізичних радіолінків із 15 можливих пар):

```mermaid
flowchart LR
    CA["Root CA Server (:8443)<br/>X.509 v3 + CRL"]
    A(("Node-A")) --- B(("Node-B"))
    A --- C(("Node-C"))
    B --- D(("Node-D"))
    C --- D
    C --- E(("Node-E"))
    D --- F(("Node-F"))
    E --- F
    CA -. "POST /ca/issue & /ca/verify" .- A
    CA -. "POST /ca/issue & /ca/verify" .- F
```

---

## Схема 7-етапного TLS/SSL рукостискання

```mermaid
sequenceDiagram
    participant C as Client (напр. Node-A)
    participant R as Relay Hops (MTU <= 96B)
    participant S as Server (напр. Node-F)
    participant CA as Root CA Server (:8443)

    C->>R: 1. ClientHello ("привіт" + 32B clientRandom)
    R->>S: Фрагментована доставка за маршрутом BFS
    S->>R: 2. ServerHello ("привіт сервера" + 32B serverRandom + X.509 Cert)
    R->>C: Збирання 16 радіофреймів (CRC-32)
    C->>CA: 3. POST /ca/verify (перевірка підпису Root CA, дат і CRL)
    CA-->>C: 200 OK (VALID)
    C->>R: 4. ClientKeyExchange (48B premaster_secret під RSA-OAEP-SHA256)
    R->>S: Розшифрування приватним ключем RSA-2048
    Note over C,S: 5. Деривація ключів сеансу AES-256-GCM через HKDF-SHA256
    C->>S: 6a. ClientFinished ("готовий" + transcriptSha256 під AES-256-GCM)
    S->>C: 6b. ServerFinished ("готовий" + transcriptSha256 під AES-256-GCM)
    Note over C,S: 7. Захищений симетричний канал AES-256-GCM (чат + передача файлів із SHA-256)
```

---

## Реалізовані модулі

| Файл | Призначення |
|---|---|
| `ca_server.js` | Сервер центру сертифікації Root CA (`X.509 v3`, випуск сертифікатів, CRL, верифікація через `crypto.X509Certificate`) |
| `tls_protocol.js` | Повна реалізація 7 кроків TLS/SSL рукостискання (`RSA-OAEP-SHA256`, `HKDF-SHA256`, `AES-256-GCM`) |
| `radio_network.js` | Неповнозв’язна топологія з 6 TCP-нод, фрагментація під повільний радіоканал (`MTU = 96 B`, `CRC-32`), маршрутизація BFS та захищений Broadcast за остовним деревом (Spanning Tree) |
| `demo_rgr.js` | Автоматичний демонстраційний прогін усіх 5 сценаріїв у терміналі |
| `web_visualizer.js` | Інтерактивна вебпанель візуалізації топології, маршрутів, телеметрії фреймів та бродкасту (`http://localhost:3000`) |

---

## Інтерактивна візуалізація

### Маршрутизований 3-хоповий TLS Handshake та передача файлу (`Node-A -> Node-B -> Node-D -> Node-F`)
![Unicast TLS Route](docs/unicast_tls.png)

### Захищений топологічний Broadcast за остовним деревом (Spanning Tree)
![Spanning Tree Broadcast](docs/spanning_broadcast.png)

---

## Інструкція із запуску

Вимоги: **Node.js v20+**

```bash
npm install

# 1. Консольна демонстрація всіх 5 сценаріїв (включно з тестом CRL):
npm run demo

# 2. Інтерактивна вебпанель візуалізації (http://localhost:3000):
npm start
```
