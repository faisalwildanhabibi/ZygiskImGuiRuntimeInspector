SKIPUNZIP=0

API=$(getprop ro.build.version.sdk)
if [ "$API" -lt 26 ]; then
  abort "! Android API $API unsupported (requires API 26+)"
fi

ARCH=$(getprop ro.product.cpu.abi)
case "$ARCH" in
  arm64-v8a)
    ui_print "- Detected architecture: $ARCH"
    ;;
  *)
    abort "! Unsupported ABI: $ARCH (requires arm64-v8a)"
    ;;
esac

set_perm_recursive "$MODPATH" 0 0 0755 0644
if [ -d "$MODPATH/zygisk" ]; then
  set_perm_recursive "$MODPATH/zygisk" 0 0 0755 0755
fi

ui_print "- Set target package in /data/local/tmp/zygisk_il2cpp_target.txt"
