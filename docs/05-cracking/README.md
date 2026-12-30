# 05 — Cracking the names: 7 tools names + all 27 ports decoded (34 of 183)

Nothing here is a "decode" of a hash — SHA-256 is one-way. Cracking means: guess a candidate
name, run it through the recipe from folder 04, and see if the result is one of the 183 rows.

## Cracked so far (all in `tools`)

| Candidate | Category | Stored row it produces |
|---|---|---|
| `frida` | tools | `b11613ca1b7401c7f29c1e9b748fc8233273de8ba71c56137d8ef96e7045e4a6` |
| `clash` | tools | `c39e15289e6dfda75df4ff02ae561aa1f007107ee4d62760df5e85ebb62f3541` |
| `surge` | tools | `c1326cffcd1ad70f990b87aa45286436ee2032de4bdbdb83cb8d4a223b041679` |
| `charles` | tools | `f6c47c397f87ea52ff070ee23d5de045e70df5fb28bd835ed8c23af8dec470b6` |
| `parsec` | tools | `ab15b6b318e9980bd9bd8cef8974e5041dcb1c45759e822122c23e3f42b3af40` |
| `todesk` | tools | `c7d72ccb6f3740917fa1b856af4eb29396f50148724638bdcdc1766b1c70cdf2` |
| `adb` | tools | `41b8f72655b4f787b8ea93d192342e5139c2233c64a435dce1f849913690c923` |

(Reproduce with `python3 -B vm/watchlist.py --self-test` — it checks all seven.)
Machine-readable copy: `data/watchlist-cracked.tsv`.

**Ports (27/27):** every `ports` row decodes without guessing — the digest prefix comes from the
port number and the XOR mask is the label the VM reports. Full table: `data/watchlist-ports-labels.tsv`
(see folder 04, "Ports decoded").

## What the seven gave us ("what we gained")

1. **Proof the recipe is right.** Before the seven, the formula was a theory; after, seven
   independent rows match letter-for-letter. That converts the whole format from "hypothesis"
   into a verified tool: any future candidate can be trusted.
2. **Told us the theme.** The seven are all machines' eyes and hands: `frida` (dynamic
   instrumentation), `clash` / `surge` (proxy clients), `charles` (HTTP proxy), `parsec` /
   `todesk` (remote desktop), `adb` (Android debug bridge). So `tools` is a "remote access /
   interception / instrumentation" list — a big hint for what the other 139 look like.
3. **Showed the candidate style.** Lowercase, simple ASCII names, no `.exe`, no spaces —
   matching how the VM builds its candidate regexes (`^name$`) and why dictionary casing
   rules matter.
4. **Validated the shapes gate** (all seven pass it) and the XOR transform (the XOR pattern
   spelled the name back at us — `66 72 69 64 61` = `frida`).
5. **Found the smoking gun that the rows were obfuscated at all** — without the first match we
   would not have known the stored hex is not the digest.

## What still doesn't match (summary of the log)

See [`CRACKING-LOG.md`](CRACKING-LOG.md) for the full list. Ports are solved (folder 04 + `data/watchlist-ports-labels.tsv`). In short: every port number
0–65535, two million integers, ~250k English/Homebrew/Chocolatey names with variants, and
curated AI-agent and VM-agent lists all give zero additional matches so far. See the log for
the details and what we will try next.

## How to help / continue

- The fastest path is better **candidate corpora** for the three categories:
  - `tools`: remote-access / proxy / packet-capture / jailbreak / instrumentation tool names
    (multiple spellings, lowercase; possibly launch-binary names).
  - `ports`: candidates the VM builds look like decimal port numbers — but none of 0–65535
    matched, so the preimages may be *names* (service names, tool default ports as text, etc.).
  - `agents`: the field body calls `D|/Library/LaunchDaemons` on macOS — likely launchd labels
    (`com.vendor.service`) or daemon binary names.
- Test any candidate in microseconds: `python3 -B vm/watchlist.py tools NAME`.
- Every match must be verifiable by re-running `vm/watchlist.py --self-test` after adding the
  row to `data/watchlist-cracked.tsv`.

## Honest statement

The watchlist *mechanism* is solved. The list is **partially** recovered: 7 tools names + all 27 port labels = 34/183 (149 open: 139 tools + 10 agents). No
claim here should be read as "all cracked".
