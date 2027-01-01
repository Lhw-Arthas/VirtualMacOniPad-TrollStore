#!/usr/bin/env bash
# Only the compile job runs these probes. Never dump the full runner environment.
set -euo pipefail
printf 'Commit %s\nRunner %s %s\nImage %s %s\n' \
    "$GITHUB_SHA" "$RUNNER_OS" "$RUNNER_ARCH" "${ImageOS:-unknown}" "${ImageVersion:-unknown}"
sw_vers
xcode-select -p
xcodebuild -version
xcodebuild -showsdks
python3 --version

for sdk in iphoneos macosx; do
    printf '\n%s SDK\n' "$sdk"
    xcrun --sdk "$sdk" --show-sdk-version
    xcrun --sdk "$sdk" --show-sdk-path
done
xcrun --sdk iphoneos --find clang
xcrun --sdk iphoneos clang --version
xcrun --sdk iphoneos --find ld
# Some linker versions print their version and then complain about missing inputs.
xcrun --sdk iphoneos ld -v || echo "ld -v returned $?"

# Optional tools and SDK files are observations. Let the build report actual errors.
for tool in metal metallib; do
    if xcrun --sdk iphoneos --find "$tool"; then
        xcrun --sdk iphoneos "$tool" --version || echo "$tool version unavailable"
    else
        echo "$tool unavailable"
    fi
done

sdk_path=$(xcrun --sdk iphoneos --show-sdk-path)
# Compare the original bytes with the post-link snapshot, even if the product audit fails.
stub="$sdk_path/System/Library/Frameworks/IOKit.framework/IOKit.tbd"
if [[ -f "$stub" ]]; then
    shasum -a 256 "$stub" || echo "IOKit.tbd SHA-256 unavailable"
fi
for file in usr/include/IOKit/IOKitLib.h \
            System/Library/Frameworks/IOKit.framework/{Headers/IOKitLib.h,IOKit.tbd} \
            System/Library/Frameworks/Metal.framework/{Headers/Metal.h,Metal.tbd} \
            System/Library/Frameworks/CoreServices.framework/CoreServices.tbd; do
    if [[ -f "$sdk_path/$file" ]]; then
        echo "found $sdk_path/$file"
    else
        echo "missing $sdk_path/$file"
    fi
done
