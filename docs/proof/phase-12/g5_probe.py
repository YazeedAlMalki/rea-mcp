import asyncio, os, tempfile
from pathlib import Path
from rea_mcp.server import build_app

NEW = ["debug_registers","debug_memory","debug_stack","debug_modules","debug_trace","write_memory","debugger_control"]
VBOX = r"C:\Program Files\Oracle\VirtualBox\VBoxManage.exe"
root = Path(tempfile.mkdtemp())
base = {k: v for k, v in os.environ.items() if not k.startswith("REA_")} | {"REA_ALLOWED_ROOTS": str(root), "REA_AUDIT_LOG": str(root/"audit.log"), "REA_LEDGER_DIR": str(root/"ledger")}
cases = [
  ("1. fresh config (no REA_VM_NAME, no allow-list)", {}),
  ("2. REA_VM_NAME=rea-vm (VM checked and sealed), no allow-list", {"REA_VM_NAME": "rea-vm", "REA_VBOXMANAGE": VBOX}),
  ("3. REA_VM_NAME=rea-vm + REA_PRIVILEGED_OVERRIDE + REA_PRIVILEGED_ALLOW=debugger_control,write_memory",
     {"REA_VM_NAME": "rea-vm", "REA_VBOXMANAGE": VBOX, "REA_PRIVILEGED_OVERRIDE": "enable-dangerous-ops", "REA_PRIVILEGED_ALLOW": "debugger_control,write_memory"}),
]
async def main() -> None:
    for title, extra in cases:
        app = build_app({**base, **extra})
        await app.router.start()
        entries = {e.capability.value: e for e in app.router.capabilities().entries}
        print(title)
        for name in NEW:
            e = entries[name]
            print(f"  {name:18s} {'ENABLED ' if e.enabled else 'disabled'}  {'' if e.enabled else e.reason}")
        await app.router.aclose() if hasattr(app.router, "aclose") else None
asyncio.run(main())
