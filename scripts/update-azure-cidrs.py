#!/usr/bin/env python3
"""Regenera los prefijos de Azure del perfil r6s en configs/games.toml.

Microsoft publica cada semana los rangos de cada región:
  https://www.microsoft.com/en-us/download/details.aspx?id=56519
Descarga ServiceTags_Public_AAAAMMDD.json y ejecuta:
  python3 scripts/update-azure-cidrs.py ServiceTags_Public_AAAAMMDD.json
Solo reescribe lo que hay entre las marcas BEGIN/END azure.
"""
import ipaddress
import json
import pathlib
import re
import sys

REGIONS = ["westeurope", "northeurope"]
CONFIG = pathlib.Path(__file__).resolve().parent.parent / "configs" / "games.toml"


def main() -> None:
    source = pathlib.Path(sys.argv[1])
    data = json.loads(source.read_text(encoding="utf-8"))
    tags = {v["name"].lower(): v["properties"]["addressPrefixes"] for v in data["values"]}
    out = [f"  # Fuente: {source.name}"]
    for region in REGIONS:
        nets = [ipaddress.ip_network(p) for p in tags[f"azurecloud.{region}"] if ":" not in p]
        nets = list(ipaddress.collapse_addresses(nets))
        out.append(f"  # AzureCloud.{region}: {len(nets)} prefijos")
        for i in range(0, len(nets), 6):
            out.append("  " + " ".join(f'"{n}",' for n in nets[i : i + 6]))
    text = CONFIG.read_text(encoding="utf-8")
    pattern = r"(  # BEGIN azure\n).*?(  # END azure\n)"
    text, n = re.subn(pattern, lambda m: m[1] + "\n".join(out) + "\n" + m[2], text, flags=re.S)
    if n != 1:
        sys.exit("no se encuentran las marcas BEGIN/END azure en games.toml")
    CONFIG.write_text(text, encoding="utf-8")
    print("\n".join(line for line in out if "#" in line))


if __name__ == "__main__":
    main()
