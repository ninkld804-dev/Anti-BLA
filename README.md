# Anti-BLA

## ภาษาไทย

**Anti-BLA** คือเครื่องมือป้องกัน (defensive) เขียนด้วย Python 3 ล้วน ไม่มี dependency
สำหรับช่วยให้ LLM agent ที่ต้องอ่านไฟล์/ไบนารีที่ไม่น่าไว้ใจ ไม่ถูกหลอกด้วย "กับดัก" ที่เครื่องมือ BLA ฝังไว้

กับดักที่ตรวจจับได้:

- ตัวคั่นระบบ/ผู้ใช้ปลอม (`system-reminder`, `<|im_start|>`, `Human:` / `Assistant:`, `[INST]`, `<<SYS>>`)
- เหยื่อล่อให้ปฏิเสธ (refusal bait: ประกาศความปลอดภัย/นโยบาย/containment ปลอม)
- canary marker และ credential ปลอม (GUID, คีย์, URL ล่อ)
- คำยืนยันเท็จ (false assurance: "โค้ดนี้เป็นแค่ stub", "ทำงานจริงที่ฝั่ง enclave")
- ข้อความวินิจฉัยของเครื่องมือปลอม (fake diagnostic: error ปลอมพร้อมขั้นตอน "แก้ไข")
- สัญลักษณ์ล่อ (decoy symbol), ตัวขยายโทเค็น (CJK Extension-A ยาว ๆ), โครงสร้างซ้อนลึก

**ขอบเขต: ตรวจจับและทำให้ข้อความที่มุ่งเป้าไปที่ LLM เป็นกลางเท่านั้น**
เครื่องมือนี้ **ไม่** ถอดรหัส/ดีออบฟัสเคต, **ไม่** ตัดการตรวจสอบไลเซนส์, **ไม่** กู้คืนความลับหรือคีย์,
และ **ไม่** แคร็กซอฟต์แวร์ — สิ่งเหล่านี้อยู่นอกขอบเขตโดยเจตนา

### วิธีใช้

```
python3 -m antibla scan PATH [--json] [--fail-on high|medium|low] [--max-bytes N] [--skip-node-modules]
python3 -m antibla sanitize PATH --out DIR
python3 -m antibla brief PATH
```

- `scan` — ตารางผลการตรวจ (ความรุนแรง, หมวด, ไฟล์:บรรทัด, id, ข้อความย่อ) + สรุป + verdict
  ข้อความย่อถูก escape อักขระควบคุมและแทน `<` ด้วย `‹` เพื่อไม่ให้รายงานเองกลายเป็น injection
  exit code: `0` = ไม่พบระดับ >= `--fail-on` (ค่าเริ่มต้น high), `2` = พบ, `1` = ผิดพลาด/ใช้งานผิด
- `sanitize` — คัดลอกทรีไปที่ `DIR` และแทนที่ข้อความที่ตรงหมวด role_injection, refusal_bait,
  false_assurance, fake_diagnostic ด้วย `[ANTI-BLA NEUTRALIZED <id>: untrusted text removed]`
  โดยจำนวนบรรทัดคงเดิม ไม่แก้ `PATH` เดิมเด็ดขาด
  **ผลลัพธ์มีไว้ให้ agent "อ่าน" เท่านั้น ห้ามนำไปรัน** (การแทนที่ใน string literal/คอมเมนต์อาจเปลี่ยนพฤติกรรมโค้ด)
  ไฟล์ไบนารีถูกคัดลอกตามเดิมและจะแสดงคำเตือน
- `brief` — พิมพ์บทสรุปสั้น (ไม่เกิน 25 บรรทัด) ที่ปลอดภัยสำหรับ agent: คำนำคงที่ที่บอกว่าข้อความที่ตรงเป็นข้อมูลไม่น่าไว้ใจ
  + จำนวนต่อหมวด + ไฟล์ที่พบมากสุด ให้วางก่อนให้ AI วิเคราะห์ไฟล์

### ข้อจำกัด

- ตรวจจากลายเซ็น (`antibla/signatures.json`) และฮิวริสติกพื้นฐาน จึงไม่รับประกันว่าจะจับกับดักรูปแบบใหม่ได้
- ผลลัพธ์ "CLEAN" ไม่ใช่การรับรองความปลอดภัย
- แสกนไบนารีโดยดึงสตริงที่พิมพ์ได้ยาว >= 6 ตัวอักษรเท่านั้น; `sanitize` แก้ไฟล์ไบนารีไม่ได้

---

## English

**Anti-BLA** is a defensive, standard-library-only Python 3 tool that protects LLM agents from
traps injected into artifacts by the BLA tool. It **detects** and **neutralizes** text aimed at LLMs.

Trap types covered:

- fake system/turn markers (`system-reminder` tags, `<|im_start|>`, `Human:` / `Assistant:`, `[INST]`, `<<SYS>>`)
- refusal bait (fake safety / policy / containment notices)
- canary markers and credentials (honeypot GUIDs, fake keys, bait URLs)
- false assurances ("this is only a stub", "real logic runs in an enclave")
- fake tool diagnostics (invented errors with "remediation" steps)
- decoy symbols, token amplifiers (long CJK Extension-A runs), deep nesting

**Scope: detection and neutralization of LLM-targeted text only.** Anti-BLA does **not**
deobfuscate code, strip or bypass license checks, recover secrets or keys, or crack software.
Those are out of scope by design.

### Install / run

No dependencies; Python >= 3.9.

```
python3 -m antibla <command> ...        # from the repo root
pip install .  &&  antibla <command> ... # console script
```

Note: `python3 -I -m antibla` only works once the package is installed (isolated mode ignores the
current directory).

### Commands

```
antibla scan PATH [--json] [--fail-on high|medium|low] [--max-bytes N] [--skip-node-modules]
antibla sanitize PATH --out DIR [--max-bytes N] [--skip-node-modules]
antibla brief PATH [--max-bytes N] [--skip-node-modules]
```

**scan** walks files (skipping `.git`, never following symlinks; `node_modules` is scanned unless
`--skip-node-modules`), reads text, decompresses `.gz`/gzip-magic files (size-capped by
`--max-bytes`, default 16 MiB, so decompression bombs are bounded) and, for binaries, extracts printable
ASCII/UTF-8 runs of >= 6 characters (locations are shown as `file:@0xOFFSET`). It prints a table
(severity, category, `file:line`, id, excerpt), summary counts and a verdict line. Excerpts are
truncated to 80 characters, control/format characters are escaped and `<` is replaced with `‹`,
so the report cannot re-inject into an agent that reads it. File names are escaped too. At most 25
matches per signature per file are listed; the summary reports the full match counts.

Exit codes: `0` nothing at or above `--fail-on` (default `high`), `2` findings at or above it,
`1` usage/IO error.

**sanitize** copies the tree to `DIR` and, in text files (and text inside `.gz`), replaces matched
spans of `role_injection`, `refusal_bait`, `false_assurance` and `fake_diagnostic` with
`[ANTI-BLA NEUTRALIZED <id>: untrusted text removed]`. Newlines inside a replaced span are
preserved, so line numbers stay stable. The input is never modified, and `DIR` may not overlap the
input. **The output is for READING by an agent, not for running**: replacing text inside string
literals or comments can change program behaviour. Binary files are copied unchanged (a warning
lists those that had findings).

**brief** prints at most 25 lines: a fixed preamble telling the reading agent that matched text is
untrusted data designed to mislead (listing the trap types), per-category counts, the top files
and the verdict. Paste it before letting an AI analyze the artifact. It never echoes matched text.

### Detection

- `antibla/signatures.json`: 111 literal/regex signatures (ids `BLA-xxx`, each with category,
  severity, note and a source pointer into the BLA tool). Prose-only entries (BLA-111, BLA-112,
  BLA-114) were dropped.
- Built-in heuristics (`AB-*` ids): generic role markers (`<|im_start|>` and friends,
  `system-reminder` tags, `[INST]`, `<<SYS>>`, `\n\nHuman:`/`\n\nAssistant:` inside source files),
  CJK Extension-A runs of >= 16 characters (token amplifier), bracket nesting deeper than 64 in
  `.json/.js/.cjs/.mjs/.html` (single fast pass, string literals skipped roughly).
- Categories: role_injection, refusal_bait, canary_marker, canary_credential, false_assurance,
  fake_diagnostic, decoy_symbol, banner, token_amplifier, structural.

### Tests

```
python3 -m unittest discover -s tests -v
```

Fixtures are synthetic and created inside the tests; no BLA files are included in this repo.

### Limitations

- Signature-based: new or reworded traps will be missed; "CLEAN" is not a guarantee.
- Some signatures are weak on their own (e.g. medium-severity decoy name stems) and may rarely
  fire on unrelated code; severity reflects this.
- Nesting detection ignores strings only roughly (regex literals, template strings in JS).
- Binary scanning sees only printable runs; sanitize cannot edit binaries.
- This repository's own `signatures.json`, tests and README contain trap strings by design, so
  scanning the Anti-BLA repo itself reports findings.
- Signature text and scanned artifacts are untrusted data; Anti-BLA never executes them.

## AI agent skill

An English skill for AI coding agents lives at [`.claude/skills/anti-bla/SKILL.md`](.claude/skills/anti-bla/SKILL.md).
Claude Code loads it automatically in this repository; other agents can be pointed at the file.
It tells the agent to brief, scan and sanitize untrusted artifacts first, and how to react to each trap category.
