from __future__ import annotations

import subprocess

BEGIN = "# >>> netdiag managed block >>>"
END = "# <<< netdiag managed block <<<"


def interval_to_cron(interval: str) -> str:
    unit = interval[-1]
    n = int(interval[:-1])
    if unit == "m":
        return f"*/{n} * * * *"
    if unit == "h":
        return "0 * * * *" if n == 1 else f"0 */{n} * * *"
    raise ValueError(f"unsupported interval: {interval!r} (use Nm or Nh)")


def remove_block(crontab: str) -> str:
    lines = crontab.splitlines()
    out, skip = [], False
    for line in lines:
        if line.strip() == BEGIN:
            skip = True
            continue
        if line.strip() == END:
            skip = False
            continue
        if not skip:
            out.append(line)
    text = "\n".join(out).strip("\n")
    return text + "\n" if text else ""


def render_crontab(existing: str, cron_expr: str, command: str) -> str:
    base = remove_block(existing)
    block = f"{BEGIN}\n{cron_expr} {command}\n{END}\n"
    if base and not base.endswith("\n"):
        base += "\n"
    return base + block


def _read_crontab() -> str:
    r = subprocess.run(["crontab", "-l"], capture_output=True, text=True)
    return r.stdout if r.returncode == 0 else ""


def _write_crontab(text: str) -> None:
    subprocess.run(["crontab", "-"], input=text, text=True, check=True)


def install(cron_expr: str, command: str, read=_read_crontab, write=_write_crontab) -> None:
    write(render_crontab(read(), cron_expr, command))


def uninstall(read=_read_crontab, write=_write_crontab) -> None:
    write(remove_block(read()))
