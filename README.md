# analyst-bitcoint-miner

Static analysis of a Windows malware sample that spreads through **FTP servers** by injecting
a hidden `<iframe>` into web pages, then drops and runs a **Monero (XMR) miner**, persists via
the registry, and copies itself to every reachable drive.

```
02ca4397da55b3175aaa1ad2c99981e792f66151.bin
  PE32 GUI, i386, TDM-GCC 4.8.1, built 2016-02-06
  └── RCData/"RCDATA1"  (1,433,600 bytes)
        PE32 console, VMProtect (.vmp0/.vmp1)
        CryptoNight CPU miner, built 2014-07-23
```

| | |
|---|---|
| Loader SHA-256 | `807126cbae47c03c99590d081b82d5761e0b9c57a92736fc8516cf41bc564a7d` |
| Loader MD5 | `aba2d86ed17f587eb6d57e6c75f64f05` |
| IMPHASH | `87e83bda436138fd7844ecd76decc70d` |
| Payload SHA-256 | `a0eba3fda0d7b22a5d694105ec700df7c7012ddc4ae611c3071ef858e2c69f08` |
| Compile time | 2016-02-06 21:24:54 UTC |
| Payload compile time | 2014-07-23 12:09:45 UTC |

## Behaviour in one paragraph

The loader beacons to `hrtests.ru` (900 requests to `/test.html?<n>`), validates the response with
the 8-byte token `Sr&w09.`, decodes the body with a fixed 49-character substitution alphabet, and
parses a miner command line between `-o` and `-p x`. It extracts the embedded miner to
`%TEMP%\NsCpuCNMiner32.exe`, launches it detached through `cmd /c start /b`, writes a fallback pool
list to `%TEMP%\pools.txt`, registers itself under `HKCU\...\Run` with the value name `Run`, then
`xcopy`s itself to the root of every drive letter. A thread storm (400 threads per batch) then
repeatedly picks a username from a 25-entry table and a password from a 30-entry table and hammers
FTP on port 21 across nine look-alike `.ru` domains, injecting a 65-byte iframe into any web file
it can overwrite.

## Layout

```
analysis/
  report.md          Full report: identity, structures, capability map,
                     stage-by-stage workflow with addresses, IOCs,
                     YARA, hunting guidance, analyst notes.
  workflow.md        Five Mermaid diagrams: end-to-end chain, beacon
                     sequence, FTP recursion, address map, payload.
  disassembly.txt    Annotated disassembly, grouped by stage.
                     Every API call and every string reference resolved.
iocs/
  iocs.json          Machine-readable indicators (hosts, pools, paths,
                     registry, commands, alphabet).
yara/
  photoscr_xmr.yar   Two rules: the loader, and the VMProtect miner payload.
tools/
  extract.py         Dependency-free PE parser + resource extractor +
                     entropy/imphash triage. Reproduces every hash above.
samples/
  (.gitignore'd)     Dumps land here. Never commit live malware.
```

## Reading the disassembly

Addresses are virtual addresses at image base `0x400000`.

| Stage | Function range | What happens |
|---|---|---|
| 0 | `0x401000` | entry, SEH installer |
| 1 | `0x401ED1` | beacon loop, 900 requests |
| 2 | `0x40207C` | response deobfuscation |
| 3 | `0x402147` | miner argument parsing |
| 4 | `0x402246` | resource extraction + launch |
| 5 | `0x402448` | registry persistence |
| 6/7 | `0x4024D6` | drive spread + thread storm |
| 8 | `0x401B60` | worker thread, credential selection |
| 9 | `0x401340` | recursive FTP walk + iframe injection |
| 10 | `0x401905` | telemetry beacon |

## Reproducing the analysis

```bash
python3 tools/extract.py <sample.bin> -o samples
```

Prints identity, sections with entropy, full import table, imphash, the resource tree, and dumps
every resource leaf, fingerprinting any that carry an `MZ` header. Pure stdlib, no installs.

Expected output for this sample includes the line:

```
samples/RCDATA_10_RCDATA1_1033.exe  (1433600 bytes, sha256 a0eba3fda0d7b22a)
    sub-PE ep=0x24F455 ts=2014-07-23T12:09:45Z
    sections=[.text .rdata .data .tls .vmp0 .vmp1 .reloc .rsrc]
```

## Handling

Do not run the sample. The embedded miner is VMProtect-packed; static recovery of it requires
unpacking `.vmp1` starting at `0x24F455`. For behavioural confirmation, extract the payload and run
it in a Windows VM with a fake stratum server and no external egress.

The loader itself is unpacked and carries no anti-VM logic, so it reaches the drop stage cleanly in
a sandbox, provided outbound traffic is controlled. Note that it will attempt FTP logins against
real third-party hosts unless egress is blocked.

## Detection

See `yara/photoscr_xmr.yar` and section 8 of `analysis/report.md` for command lines, network
patterns, file paths, and registry artefacts.
