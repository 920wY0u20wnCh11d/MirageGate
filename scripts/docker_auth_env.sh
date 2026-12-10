# Sourced, not executed: make the Docker CLI work when the configured
# credential helper cannot run.
#
# Docker stores registry logins in an external helper (credsStore/credHelpers).
# The helper needs a desktop session (D-Bus/X11/keychain); in a headless shell
# it exits non-zero and BuildKit refuses to resolve even public images with
# "error getting credentials". Every image MirageGate uses is public, so
# scripts/docker_auth_fallback.py supplies a neutral-helper config that pulls
# and builds anonymously instead of failing.
#
# The caller must set ROOT_DIR. Opt out with MIRAGE_DOCKER_AUTH_FALLBACK=disabled.
if [ "${MIRAGE_DOCKER_AUTH_FALLBACK:-}" != "disabled" ] &&
   command -v python3 >/dev/null 2>&1; then
  DOCKER_FALLBACK="$("$ROOT_DIR/scripts/docker_auth_fallback.py" || true)"
  if [ -n "$DOCKER_FALLBACK" ]; then
    DOCKER_CONFIG="$DOCKER_FALLBACK"
    # The fallback config names a neutral helper that lives in its bin/.
    PATH="$DOCKER_CONFIG/bin:$PATH"
    export DOCKER_CONFIG PATH
  fi
fi
