# Workspace-local Go settings.
#
# proxy.golang.org is not reachable from this host; goproxy.cn is. The module
# and build caches stay in their usual places (they are writable here) so a
# build does not have to re-download the world.
export GOPROXY="${GOPROXY_OVERRIDE:-https://goproxy.cn,direct}"
export GOFLAGS="${GOFLAGS:--mod=mod}"
