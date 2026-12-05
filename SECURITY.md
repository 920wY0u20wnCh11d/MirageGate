# Security Notes

- Deploy MirageGate in an isolated DMZ.
- Keep production assets on a separate trust boundary.
- Apply `scripts/harden-dmz-firewall.sh` on Linux hosts.
- Keep `configs/miragegate.example.yaml` webhook targets read-only.
- Do not place real secrets or production tokens into baked world content.
- Keep `MIRAGE_DRY_RUN=true` during initial validation.
