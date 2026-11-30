# Rendering the diagrams

`analysis/workflow.md` holds the diagrams as Mermaid source. GitHub renders that natively.
These instructions regenerate the PNG copies under `analysis/diagrams/` for offline use.

## Requirements

```bash
node --version          # 18+ 
npx @mermaid-js/mermaid-cli --version
```

`mmdc` needs a Chromium. If Puppeteer cannot find one, point it at a system browser with a
puppeteer config file:

```json
{
  "executablePath": "/usr/bin/chromium",
  "args": ["--no-sandbox", "--disable-setuid-sandbox", "--disable-dev-shm-usage"]
}
```

## Steps

```bash
# 1. split the mermaid blocks out of the markdown
python3 - <<'PY'
import re, os
src = open('analysis/workflow.md').read()
os.makedirs('build/mmd', exist_ok=True)
for i, block in enumerate(re.findall(r'```mermaid\n(.*?)```', src, re.S), 1):
    open(f'build/mmd/d{i}.mmd', 'w').write(block)
PY

# 2. render each to svg (validates syntax; a bad diagram produces an error svg)
cd build/mmd
for f in d1 d2 d3 d4 d5; do
  npx @mermaid-js/mermaid-cli -i $f.mmd -o $f.svg -p pptr.json -q || exit 1
done

# 3. convert to png
for f in d1 d2 d3 d4 d5; do
  chromium --headless --no-sandbox --disable-gpu --hide-scrollbars \
    --window-size=1200,3000 --default-background-color=FFFFFFFF \
    --screenshot=$f.png file://$PWD/$f.svg
done

# 4. name and copy
cp d1.png /path/to/repo/analysis/diagrams/1-end-to-end.png
cp d2.png /path/to/repo/analysis/diagrams/2-beacon-sequence.png
cp d3.png /path/to/repo/analysis/diagrams/3-ftp-infection.png
cp d4.png /path/to/repo/analysis/diagrams/4-address-map.png
cp d5.png /path/to/repo/analysis/diagrams/5-payload.png
```

## Verification

A valid render has **no** `<g class="error-icon">` and no `syntax error in text` in the SVG:

```bash
for f in build/mmd/*.svg; do
  if grep -q 'class="error-icon"' "$f"; then echo "FAIL $f"; else echo "ok $f"; fi
done
```

The node and edge counts should also be non-zero:

```bash
grep -o 'class="node[^"]*"' build/mmd/d1.svg | wc -l    # 41
grep -o 'class="edge' build/mmd/d1.svg | wc -l          # 42
```

Finally, open the PNG. The diagram is only proven correct when the boxes contain the labels you
intended, in the order you intended.
