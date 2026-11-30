# Execution Workflow

Diagrammed from the disassembly in `disassembly.txt`. Addresses are virtual addresses at image
base `0x400000`.

---

## 1. End-to-end chain

```mermaid
flowchart TD
    A["Entry 0x401000<br/>mingw CRT init<br/>SetUnhandledExceptionFilter"]
    B["mainCRTStartup 0x414590<br/>-> app main 0x401E40"]
    C["Load campaign tables<br/>ext list, users, passwords, hosts<br/>memset 0xF9FC buffer"]
    D["STAGE 1 Beacon loop 0x401ED1<br/>Sleep 2000ms<br/>900 x GET /test.html?n"]
    E{"body > 0x800 bytes<br/>and contains 'Sr&amp;w09.' ?"}
    F["STAGE 2 Deobfuscate 0x40207C<br/>49-char alphabet reflection<br/>alpha[0x2F - idx]"]
    G{"contains 'Section' ?"}
    H["STAGE 3a Parse miner args<br/>slice between '-o' and '-p x'"]
    I["STAGE 3b Fall back to<br/>hard-coded cmdline 0x41617C"]
    J["STAGE 4 Extract miner<br/>FindResource RCDATA1<br/>WriteFile to %TEMP%"]
    K["Launch miner<br/>cmd /c start /b<br/>NsCpuCNMiner32.exe -dbg -1 args"]
    L["Write %TEMP%\pools.txt<br/>4 fallback pools"]
    M["STAGE 5 Persist 0x402448<br/>reg add HKCU\...\Run /v Run"]
    N["STAGE 6 Spread 0x4024D6<br/>Sleep 10000ms<br/>xcopy self to every drive"]
    O["STAGE 7 Thread storm 0x402560<br/>400 x _beginthread<br/>counter to 96,000,000"]
    P["STAGE 8 Worker 0x401B60<br/>QPC-seeded srand<br/>pick user, pass, host"]
    Q["STAGE 9 FTP recursion 0x401340<br/>connect port 21<br/>walk directories"]
    R{"file matches one of<br/>15 web extensions ?"}
    S["FtpGetFile -> scan for Photo.scr<br/>-> fwrite 65-byte iframe<br/>-> FtpPutFile -> DeleteFile"]
    T["STAGE 10 Telemetry 0x401905<br/>GET hrtests.ru/S.php?ver=24<br/>host, user, os, cmdline"]

    A --> B --> C --> D
    D --> E
    E -- no --> D
    E -- yes --> F --> G
    G -- no --> I --> J
    G -- yes --> H --> J
    J --> K --> L
    K --> M --> N --> O
    O --> P --> Q --> R
    R -- no --> Q
    R -- yes --> S --> Q
    Q -. recurse flag 0 .-> T
    T -. loop .-> D
```

---

## 2. Beacon and command channel

```mermaid
sequenceDiagram
    autonumber
    participant L as Loader
    participant C as hrtests.ru

    loop 900 attempts
        L->>L: Sleep 2000 ms
        L->>C: GET /test.html?n  (n = 0..899)
        C-->>L: body
        alt body is 0x800 bytes or smaller
            L->>L: reject, next attempt
        else no 'Sr&w09.' token
            L->>L: reject, next attempt
        else token present
            L->>L: accept
        end
    end

    Note over L: deobfuscate with 49-char alphabet
    Note over L: alpha[0x2F - index] per byte

    alt body has 'Section'
        L->>L: strncpy slice between '-o' and '-p x'
        Note over L: operator-supplied pool/args
    else no 'Section'
        L->>L: use default 151-byte template
        Note over L: stratum+tcp://mine.moneropool.com:3336
    end
```

---

## 3. FTP infection recursive walk

```mermaid
flowchart TD
    S0["0x401340 enter<br/>InternetOpenA"]
    S1["InternetConnectA<br/>host:21 user:pass<br/>FTP, PASSIVE"]
    S2["FtpFindFirstFileA<br/>path"]
    S3{"InternetFindNextFileA<br/>entry"}
    S4{"FILE_ATTRIBUTE_DIRECTORY ?"}
    S5{"name is '.' or '..' ?"}
    S6["sprintf '%s/%s'<br/>recurse 0x401340"]
    S7["FtpGetFileA<br/>-> %TEMP%\filename"]
    S8{"extension in the<br/>15-entry list ?"}
    S9["fopen r+<br/>fscanf %80s loop"]
    S10{"line contains<br/>'Photo.scr' ?"}
    S11["fwrite 65 bytes<br/>iframe block"]
    S12["fclose"]
    S13["FtpPutFileA<br/>upload back to server"]
    S14["DeleteFileA<br/>clean local copy"]
    S15["InternetCloseHandle<br/>x3"]
    S16["recurse flag == 0 ?"]
    S17["Telemetry beacon"]

    S0 --> S1 --> S2 --> S3
    S3 -- none left --> S15
    S3 -- next --> S4
    S4 -- yes --> S5
    S5 -- yes --> S3
    S5 -- no --> S6 --> S3
    S4 -- no --> S8
    S8 -- no --> S3
    S8 -- yes --> S7 --> S9 --> S10
    S10 -- yes --> S12
    S10 -- no --> S11 --> S12
    S12 --> S13 --> S14 --> S3
    S15 --> S16
    S16 -- yes --> S17
    S16 -- no --> S0
```

---

## 4. Stage address map

```mermaid
flowchart LR
    subgraph code["0x401000 - 0x4025D1 loader code"]
        direction TB
        g0["0x401000 entry"]
        g1["0x401E40 main"]
        g2["0x401B60 worker"]
        g3["0x401340 FTP walk"]
        g4["0x401905 telemetry"]
        g5["0x401ED1 beacon"]
        g6["0x40207C deobfuscate"]
        g7["0x402147 arg parse"]
        g8["0x402246 drop miner"]
        g9["0x402448 persist"]
        g10["0x4024D6 spread"]
        g11["0x402560 threads"]
    end
    subgraph data["0x415000 - 0x416BFF campaign data"]
        direction TB
        d1["0x415000 web extensions x15"]
        d2["0x4150A0 usernames x25"]
        d3["0x415120 passwords x30"]
        d4["0x415380 FTP targets x9"]
        d5["0x416050 iframe 65B"]
        d6["0x416094 C2 S.php"]
        d7["0x416140 beacon test.html"]
        d8["0x41617C miner cmdline"]
        d9["0x416268 pools.txt"]
        d10["0x416338 reg add Run"]
        d11["0x416398 xcopy loop"]
    end

    g2 --> d2
    g2 --> d3
    g2 --> d4
    g3 --> d1
    g3 --> d5
    g4 --> d6
    g5 --> d7
    g7 --> d8
    g8 --> d9
    g9 --> d10
    g10 --> d11
```

---

## 5. Embedded payload

```mermaid
flowchart TD
    L["loader .rsrc at RVA 0x22000<br/>entropy 7.92"]
    R["RCDATA1<br/>1,433,600 bytes<br/>RVA 0x2D19C"]
    P["PE32 console<br/>EP 0x24F455 inside .vmp1<br/>built 2014-07-23"]
    V["VMProtect<br/>.vmp0 / .vmp1<br/>.text .rdata .data raw = 0"]
    M["CryptoNight CPU miner<br/>PDB bitmonero-master<br/>src\miner\Release\Crypto.pdb"]
    W["hard-coded wallet<br/>42n7TTpc...cH3yZ"]

    L --> R --> P --> V --> M --> W
```
