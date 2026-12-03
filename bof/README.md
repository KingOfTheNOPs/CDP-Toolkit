# CDP Toolkit BOF

This directory contains a native x64 Windows client for one-shot CDP operations. The same source builds a standalone validation executable and a Beacon Object File.

```sh
make
```

The standalone syntax is:

```text
cdptk-c.exe <command> [port] [arg1] [arg2] [flags]
```

The Aggressor command is:

```text
cdptk <command> [port] [arg1] [arg2] [flags]
```

Supported commands are `discover`, `tabs`, `screenshot`, `cookies`, `page-new`, `page-close`, `contexts`, `context-dispose`, `snapshot`, `extensions-load`, `bookmarks`, `history`, `saved-passwords`, `extensions`, and `eval`.

For `screenshot`, `arg1` selects a page by one-based index, target ID prefix, title, or URL text. Set `flags=1` for a full-page capture. For `page-new`, `arg1` is the URL and `arg2` is `visible`, `background`, `hidden`, or `isolated`. For `snapshot`, `arg1` is the target selector and `arg2` is `ax` or `dom`. For `extensions-load`, `arg1` is the absolute directory path and `flags=1` enables incognito access.

For `cookies`, an optional host filter retains matching HttpOnly and non-HttpOnly cookies while excluding unrelated domains:

```text
cdptk cookies 9335 --host "*.service-now.com"
```

Matching is case-insensitive and requires a DNS-label boundary, so `*.service-now.com` matches `dev430080.service-now.com` but not `evilservice-now.com`. Filtered results are downloaded as `cdptk-cookies.json` and are not printed in the Beacon console. Omitting the filter preserves the original behavior and emits the unfiltered CDP response.

For generic JavaScript evaluation, use the file-oriented Aggressor command:

```text
cdptk-eval-file <port> <exact-target-id> <local-js-file>
```

The CNA reads the JavaScript locally and sends its contents in the packed BOF arguments; the target does not read or create a script file. The script is limited to 65535 bytes, the complete target ID is required to avoid evaluating in an unintended page, and the CDP response is downloaded as `cdptk-eval.json`. `Runtime.evaluate` uses `awaitPromise`, `returnByValue`, and `userGesture`. Protocol errors and JavaScript exception details are downloaded rather than printed to the Beacon console.

## Mythic Forge

`extension.json` is a bundled Forge manifest. It registers a friendly command
for every Toolkit operation while all commands reuse one
`cdptk.mythic.x64.o` object. Each command selects a compact BOF entrypoint such
as `tabs`, `cookie`, or `eval`; a separate object is not built for every
command. These wrappers call the descriptive `go_*` implementations in the
source and stay within the short-name constraints of older COFF loaders. The
standard `cdptk_bof.o` remains the Cobalt Strike build.

The Mythic build is compiled with `MYTHIC_COFF`. It omits the
`BeaconDownload` dependency and returns text and JSON artifacts directly in
task output. Binary artifacts such as PNG screenshots are returned as base64
text. The naming is intentionally payload-type neutral so any Mythic agent
with compatible Forge COFF support can use the same object.

Example Forge aliases are:

```text
forge_bof_cdptk-discover -port 9222
forge_bof_cdptk-tabs -port 9222
forge_bof_cdptk-cookies -port 9222 -host *.service-now.com
```

For `forge_bof_cdptk-eval-file`, Forge's file parameter embeds the selected
JavaScript bytes directly in the packed BOF arguments; it does not write the
script to the target. The BOF accepts both this raw buffer representation and
the null-terminated string representation produced by the Cobalt Strike CNA.

Screenshot, snapshot, and WebUI collector results are returned with `BeaconDownload`; other JSON results are emitted as UTF-8 output. No target-side output files are created by the BOF.

For TrustedSec COFFLoader testing, generate the packed argument blob with:

```sh
python3 pack_args.py discover --port 9333
```

The stock compatibility layer does not implement `BeaconDownload`. Add a
compatibility implementation and resolver entry before building the loader so
download-producing commands can be exercised with the same production object.
