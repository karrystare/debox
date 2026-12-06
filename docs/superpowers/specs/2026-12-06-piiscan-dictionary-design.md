# PII scan dictionary

## Intent

`piiscan` has its rules hardcoded in the script: six value checks and nine column-name hints.
Tuấn wants every rule in one dictionary file, keyed by locale, so people can update the rules
later without touching code. `VN` is the first key and should be thorough. A person can add
their own key next to `VN` and pick it when they run the scan.

The scan runs on two kinds of data: extracts from core systems (columns like `CUST_IDNO`,
`KH_CMND`, `SDT_LH`) and hand-made Excel files (columns like `Họ và tên`, `Số điện thoại`).
The dictionary has to match both.

## Goals

- One file, `toolkit/utils/piiscan/piiscan.toml`, holds every rule. One TOML table per key.
- `--dict VN` (or `PIISCAN_DICT=VN`) picks the key. The default is `VN`. `--dict VN,ACME`
  combines keys, so a person's key can hold only their extra rules.
- The `VN` key covers Vietnamese identifiers, contact data, names, addresses and the sensitive
  categories, with column names in Vietnamese (with and without diacritics), abbreviations
  and English.
- `kit fetch piiscan` ships the dictionary in the zip.
- Today's results stay the same for the same input: same kind names, same JSON shape.

## Non-goals

- No second dictionary file and no dictionary path setting. The rules live in one file.
- No dictionary for other utilities (masker, fakedata) in this change.
- No inheritance between keys (`extends`); combining with a comma covers it.

## Anti-goals

- A file that is so loose it flags every 9- or 10-digit number (amounts, account ids) as PII.
  Generic shapes only count when the column name agrees (see `needs_name`).
- Checksum logic in regex. Checksums stay in code as named checks.
- A broken dictionary that silently scans with fewer rules. A bad regex, an unknown check or
  an unknown key stops the run with exit 2 and names the key and rule.

## Approaches

- **Where the file lives.** A: `piiscan.toml` next to the script, declared in `[tool.kit]`
  so the catalog accepts it and the bundler ships it. B: rules inside `pyproject.toml` under
  `[tool.piiscan]`, with no kit change. B puts people in a packaging file, where one bad edit
  breaks `uv run` and README generation together. **A chosen.**
- **Format.** TOML: Python reads it with no new dependency (`tomllib`), single-quoted strings
  keep regexes readable, and comments are allowed. JSON has no comments and needs every
  backslash doubled. YAML needs a dependency.
- **Column-name matching.** A: one regex per hint, written against raw names. B: names are
  folded first (lowercase, diacritics removed, `đ` becomes `d`, camelCase split, every other
  character becomes `_`), and hints are written once in the folded form. B means `ho_ten`
  matches `Họ và tên`, `HO_TEN`, `HoTen` and `ho ten`. **B chosen.**

## Design

### Kit: data files

- `[tool.kit] data = ["piiscan.toml"]` declares files a utility or tool ships besides its
  three. Each entry is a plain file name in the item's folder (no folders, no `..`), must
  exist, and must not be `.env`, the script or `pyproject.toml`.
- The catalog adds them to `Tool.extras`, so the existing bundle, `kit show` and the zip
  check already handle them. An undeclared extra file is still refused.
- `gen_readmes.py` lists the data files in the generated "a folder with ..." sentence.

### Dictionary file

```toml
schema_version = 1

[VN]
description = "Vietnam: identifiers, contacts, names, addresses, sensitive data"

[[VN.values]]
kind = "phone"                 # the name in the report; same kind from many rules adds up
pattern = '^(?:\+?84|0)(?:3[2-9]|5[25689]|7[06-9]|8[1-9]|9\d)\d{7}$'
strip = '[\s.\-()]'            # removed before matching (optional)
check = ""                     # a built-in check: mst or luhn (optional)
fold = false                   # match the folded value (lowercase, no diacritics)
search = false                 # true: pattern may match anywhere; false: whole value
needs_name = false             # true: only counts when a column hint gives the same kind
weaker_than = []               # dropped when one of these kinds is also found

[[VN.columns]]
kind = "phone"
names = ["sdt", "so_dien_thoai", "dien_thoai", "di_dong", "phone", "mobile", "tel", "cell"]
pattern = ""                   # optional regex over the folded name, for odd cases
```

- A `names` entry matches whole `_`-separated words in the folded column name, so `sdt`
  matches `sdt_lh` and `kh_sdt` but not `sdtx`.
- Rules are loaded and compiled before the file is read. Errors: `DICT_NOT_FOUND`,
  `BAD_DICTIONARY` (message names the key and rule number), `UNKNOWN_DICT` (lists the keys).
- The report adds `"dictionary": ["VN"]` to `result`. Kind names already in use (`email`,
  `phone`, `cccd`, `cmnd`, `tax code`, `card`, `person name`, ...) keep their spelling.

### VN contents (first draft, to be reviewed in the PR)

Values:

| Kind | Rule | Guard |
|---|---|---|
| email | usual address shape | |
| phone | mobile, current prefixes 03x, 05x, 07x, 08x, 09x, `+84` or `84` or `0` | |
| phone | landline, `02` + area code, 11 digits | |
| cccd | 12 digits, valid province code and century digit 0-3 (written in the regex) | |
| cmnd | 9 digits | weaker than cccd, phone |
| tax code | 10 digits or 10-3, mod-11 check digit (`check = "mst"`) | |
| card | 13 to 19 digits, Luhn | |
| passport | one letter + 7 digits (`C1234567`, `N1234567`) | needs name |
| social insurance | BHXH, 10 digits | needs name |
| bank account | 6 to 19 digits | needs name, weaker than card |
| license plate | `30A-123.45`, `29H1-123.45`, `51F-1234`, `59X1 12345` | |
| date of birth | `dd/mm/yyyy`, `yyyy-mm-dd` and similar | needs name |
| person name | 2 to 5 words starting with a common surname (Nguyễn, Trần, Lê, Phạm, Hoàng, Huỳnh, Phan, Vũ, Võ, Đặng, Bùi, Đỗ, Hồ, Ngô, Dương, Lý and about 30 more) | |
| address | words like phường, xã, quận, huyện, tỉnh, thành phố, đường, thôn, ấp, `P.`, `Q.`, `TP.` | |

Column hints (folded; Vietnamese, abbreviations, English):

| Kind | Examples |
|---|---|
| person name | ho_ten, ho_va_ten, ten_kh, ten_khach_hang, hoten, full_name, customer_name, cust_name, first_name, last_name |
| phone | sdt, so_dien_thoai, dien_thoai, di_dong, dtdd, phone, mobile, tel, msisdn |
| email | email, mail, thu_dien_tu |
| national id | cccd, cmnd, cmt, can_cuoc, so_dinh_danh, giay_to, so_giay_to, id_no, idno, national_id, citizen_id |
| passport | ho_chieu, passport, so_ho_chieu |
| tax code | mst, ma_so_thue, tax_code, tin |
| social insurance | bhxh, so_bhxh, ma_bhxh, bhyt, so_the_bhyt |
| bank account | stk, so_tai_khoan, so_tk, account_no, acct_no, iban |
| card | so_the, card_no, pan, the_tin_dung |
| address | dia_chi, thuong_tru, tam_tru, ho_khau, noi_o, que_quan, address, addr |
| date of birth | ngay_sinh, nam_sinh, ns, dob, birth_date |
| license plate | bien_so, bien_so_xe, bks, plate_no |
| driving licence | gplx, bang_lai, giay_phep_lai_xe, driving_license |
| sensitive | gioi_tinh, dan_toc, ton_giao, suc_khoe, benh, quoc_tich, noi_sinh, van_tay, gender, religion, ethnicity, health, salary, luong, thu_nhap |

### Rule placement

`piiscan` is a toolkit utility: it never imports debox, and debox reaches it only through the
`toolkit.*` handlers and the Dispatcher, which this change does not touch. Inside the script,
the work runs through the kit's `run()` lifecycle as every utility does.

## Left to the builder

- The exact surname list, landline area codes and phone prefixes; check them against the
  current numbering plan and record the sources in the file's comments.
- The folding function's handling of digits inside names (`sdt1`, `dia_chi_2`).
- Tests: the existing `test_piiscan.py` cases keep passing unchanged; new tests cover each VN
  rule, a custom key, combined keys, every dictionary error, and the kit's data-file
  declaration (accepted, missing, undeclared, and shipped in the zip).
