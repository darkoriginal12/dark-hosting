import discord
from discord import app_commands
import asyncio
import os
import sys
import io
import json
import time
import random
import string
import ast
import re
import shutil
import zipfile
import subprocess
import importlib.util
from pathlib import Path
import psutil

import config

BASE_DIR = Path(__file__).resolve().parent
HOSTED_DIR = BASE_DIR / "hosted_scripts"
PENDING_DIR = BASE_DIR / "pending_scripts"
DATA_FILE = BASE_DIR / "data.json"
HOSTED_DIR.mkdir(exist_ok=True)
PENDING_DIR.mkdir(exist_ok=True)

# Active processes: script_id -> asyncio.subprocess.Process
active_procs = {}
stopping_scripts = set()
crash_counts = {}

# ==================== DATA ====================
def load_data():
    default = {"hosted_scripts": {}, "pending_scripts": {}, "audit_logs": []}
    if DATA_FILE.exists():
        try:
            d = json.loads(DATA_FILE.read_text(encoding="utf-8"))
            for k in default:
                if k not in d:
                    d[k] = default[k]
            return d
        except Exception:
            pass
    return default

data = load_data()

def save_data():
    try:
        # Keep logs manageable
        if len(data["audit_logs"]) > 500:
            data["audit_logs"] = data["audit_logs"][-500:]
        DATA_FILE.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
    except Exception as e:
        print(f"[!] save_data error: {e}")

def get_owner_id():
    val = str(config.MAIN_OWNER_ID or "").strip()
    if not val.isdigit():
        return None
    return int(val)

def get_ann_channel_id():
    val = str(config.ANNOUNCEMENT_CHANNEL_ID or "").strip()
    if not val.isdigit():
        return None
    return int(val)

# ==================== HELPERS ====================
def strip_ansi(s: str) -> str:
    return re.sub(r"\x1b\[[0-9;]*m", "", s or "").strip()

def read_log_tail(script_dir: Path, limit=1200):
    try:
        lp = script_dir / "output.log"
        if lp.exists():
            txt = lp.read_text(encoding="utf-8", errors="replace")
            txt = strip_ansi(txt)
            return txt[-limit:].strip() or "No output."
    except Exception:
        pass
    return "No output."

def kill_process_tree(pid: int):
    if not pid:
        return
    try:
        parent = psutil.Process(pid)
        children = parent.children(recursive=True)
        for c in children:
            try:
                c.terminate()
            except Exception:
                pass
        try:
            parent.terminate()
        except Exception:
            pass
        gone, alive = psutil.wait_procs(children + [parent], timeout=2)
        for p in alive:
            try:
                p.kill()
            except Exception:
                pass
    except Exception:
        pass

def find_entry_file(folder: Path):
    names = [
        "main.py", "bot.py", "app.py", "index.py", "run.py", "start.py", "__main__.py",
        "index.js", "main.js", "bot.js", "app.js", "server.js", "start.js"
    ]
    for n in names:
        if (folder / n).is_file():
            return n
    for p in sorted(folder.iterdir()):
        if p.is_file() and p.suffix in (".py", ".js") and not p.name.startswith("_"):
            return p.name
    return None

def safe_extract_zip(zip_path: Path, dest_dir: Path):
    with zipfile.ZipFile(zip_path, "r") as z:
        base = dest_dir.resolve()
        for info in z.infolist():
            target = (dest_dir / info.filename).resolve()
            if target != base and base not in target.parents:
                raise ValueError("Unsafe path inside zip")
            if info.is_dir():
                target.mkdir(parents=True, exist_ok=True)
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            with z.open(info) as src, open(target, "wb") as out:
                shutil.copyfileobj(src, out)

def prepare_script_folder(script_dir: Path, filename: str, raw_bytes: bytes):
    if script_dir.exists():
        shutil.rmtree(script_dir, ignore_errors=True)
    script_dir.mkdir(parents=True, exist_ok=True)

    ext = Path(filename).suffix.lower()
    if ext == ".zip":
        zip_path = script_dir / filename
        zip_path.write_bytes(raw_bytes)
        safe_extract_zip(zip_path, script_dir)
        zip_path.unlink(missing_ok=True)

        entries = [p for p in script_dir.iterdir() if p.name != "__MACOSX"]
        work_dir = script_dir
        if len(entries) == 1 and entries[0].is_dir():
            work_dir = entries[0]

        entry = find_entry_file(work_dir)
        if not entry:
            raise ValueError("No .py or .js entry file found inside zip.")
        typ = "js" if entry.endswith(".js") else "py"

        if work_dir != script_dir:
            for f in work_dir.iterdir():
                shutil.move(str(f), str(script_dir / f.name))
            shutil.rmtree(work_dir, ignore_errors=True)
        return entry, typ
    elif ext in (".js", ".mjs", ".cjs"):
        (script_dir / filename).write_bytes(raw_bytes)
        return filename, "js"
    else:
        safe_name = filename if filename.endswith(".py") else filename + ".py"
        (script_dir / safe_name).write_bytes(raw_bytes)
        return safe_name, "py"

# ==================== DEPENDENCY INSTALL ====================
PIP_MAP = {
    "cv2": "opencv-python",
    "PIL": "pillow",
    "yaml": "pyyaml",
    "bs4": "beautifulsoup4",
    "dotenv": "python-dotenv",
    "sklearn": "scikit-learn",
    "dateutil": "python-dateutil",
    "websocket": "websocket-client",
    "Crypto": "pycryptodome",
    "nacl": "pynacl",
    "serial": "pyserial",
    "telegram": "python-telegram-bot",
    "telebot": "pyTelegramBotAPI",
    "jwt": "pyjwt",
    "emoji": "emoji",
    "flask": "flask",
    "flask_cors": "flask-cors",
    "requests": "requests",
    "aiohttp": "aiohttp",
    "pytz": "pytz",
    "psutil": "psutil",
    "websockets": "websockets"
}

NODE_BUILTINS = {
    "fs", "path", "http", "https", "os", "crypto", "events", "stream", "util", "url",
    "child_process", "readline", "net", "zlib", "buffer", "assert", "cluster", "dns",
    "tls", "vm", "worker_threads", "timers", "querystring", "string_decoder", "process",
    "module", "perf_hooks", "v8", "tty", "dgram", "http2", "inspector", "punycode",
    "repl", "async_hooks", "constants", "domain", "sys"
}

def scan_py_imports(file_path: Path):
    names = set()
    try:
        text = file_path.read_text(encoding="utf-8-sig", errors="replace").replace("\x00", "")
        tree = ast.parse(text)
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for a in node.names:
                    names.add(a.name.split(".")[0])
            elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                names.add(node.module.split(".")[0])
    except Exception:
        try:
            text = file_path.read_text(encoding="utf-8-sig", errors="replace")
            for m in re.finditer(r"^\s*(?:from\s+([A-Za-z0-9_]+)|import\s+([^\n#;]+))", text, re.M):
                if m.group(1):
                    names.add(m.group(1))
                else:
                    for p in m.group(2).split(","):
                        n = p.strip().split(" ")[0].split(".")[0]
                        if n:
                            names.add(n)
        except Exception:
            pass
    return names

def scan_js_requires(file_path: Path):
    try:
        text = file_path.read_text(encoding="utf-8", errors="replace")
        found = set(re.findall(r"""require\(\s*['"]([^'"]+)['"]\s*\)""", text))
        found |= set(re.findall(r"""from\s+['"]([^'"]+)['"]""", text))
        out = set()
        for f in found:
            if f.startswith((".", "/", "node:")):
                continue
            parts = f.split("/")
            pkg = "/".join(parts[:2]) if f.startswith("@") else parts[0]
            if pkg not in NODE_BUILTINS:
                out.add(pkg)
        return out
    except Exception:
        return set()

def install_deps_sync(script_dir: Path, entry_file: str, typ: str):
    entry_path = script_dir / entry_file
    if typ == "py":
        # Create isolated venv so hosted script deps don't clash with hoster's discord.py
        venv_dir = script_dir / "venv"
        venv_py = sys.executable
        venv_pip = [sys.executable, "-m", "pip"]
        try:
            res = subprocess.run([sys.executable, "-m", "venv", str(venv_dir)],
                                 capture_output=True, text=True, timeout=120)
            if res.returncode == 0:
                if os.name == "nt":
                    cand_py = venv_dir / "Scripts" / "python.exe"
                    cand_pip = venv_dir / "Scripts" / "pip.exe"
                else:
                    cand_py = venv_dir / "bin" / "python"
                    cand_pip = venv_dir / "bin" / "pip"
                if cand_py.exists():
                    venv_py = str(cand_py)
                    venv_pip = [str(cand_pip)] if cand_pip.exists() else [venv_py, "-m", "pip"]
        except Exception as e:
            print(f"[!] venv creation failed, using system python: {e}")

        def run_pip(args):
            cmd = venv_pip + ["install", "--disable-pip-version-check"] + args
            r = subprocess.run(cmd, cwd=str(script_dir), capture_output=True, text=True, timeout=600)
            if r.returncode != 0:
                # Fallback for PEP 668 externally-managed environments
                cmd2 = venv_pip + ["install", "--break-system-packages", "--disable-pip-version-check"] + args
                subprocess.run(cmd2, cwd=str(script_dir), capture_output=True, text=True, timeout=600)

        # requirements.txt
        req_file = script_dir / "requirements.txt"
        if req_file.exists():
            run_pip(["-r", str(req_file)])

        # Scan imports
        imports = scan_py_imports(entry_path)
        stdlib = getattr(sys, "stdlib_module_names", set())
        filtered = []
        for mod in imports:
            if not mod or mod in stdlib:
                continue
            if (script_dir / f"{mod}.py").exists() or (script_dir / mod).is_dir():
                continue
            filtered.append(mod)

        if filtered:
            # Check what is missing inside venv_py in one subprocess call
            check_code = (
                "import importlib.util, json; "
                f"mods={filtered!r}; "
                "print(json.dumps([m for m in mods if importlib.util.find_spec(m) is None]))"
            )
            try:
                r = subprocess.run([venv_py, "-c", check_code],
                                   capture_output=True, text=True, timeout=60)
                missing_mods = json.loads((r.stdout or "[]").strip() or "[]")
            except Exception:
                missing_mods = filtered

            pkgs = []
            script_text = ""
            try:
                script_text = entry_path.read_text(encoding="utf-8", errors="replace")
            except Exception:
                pass
            is_selfbot = ("self_bot=True" in script_text) or ("self_bot = True" in script_text)

            for m in missing_mods:
                if m == "discord":
                    pkgs.append("discord.py-self" if is_selfbot else "discord.py")
                else:
                    pkgs.append(PIP_MAP.get(m, m))

            pkgs = list(dict.fromkeys(pkgs))
            if pkgs:
                run_pip(pkgs)

        return venv_py

    elif typ == "js":
        npm_path = shutil.which("npm")
        if not npm_path:
            return None
        if (script_dir / "package.json").exists():
            subprocess.run([npm_path, "install", "--no-audit", "--no-fund"],
                           cwd=str(script_dir), capture_output=True, text=True, timeout=600)
        reqs = scan_js_requires(entry_path)
        missing = [p for p in reqs if not (script_dir / "node_modules" / p).exists()]
        if missing:
            subprocess.run([npm_path, "install", "--no-audit", "--no-fund"] + missing,
                           cwd=str(script_dir), capture_output=True, text=True, timeout=600)
        return None
    return None

# ==================== PROCESS RUNNER ====================
def get_python_exec(script_dir: Path):
    if os.name == "nt":
        cand = script_dir / "venv" / "Scripts" / "python.exe"
    else:
        cand = script_dir / "venv" / "bin" / "python"
    return str(cand) if cand.exists() else sys.executable

async def start_hosted_script(script_id: str, is_auto_restart=False):
    rec = data["hosted_scripts"].get(script_id)
    if not rec or script_id in stopping_scripts:
        return False

    script_dir = HOSTED_DIR / script_id
    entry_path = script_dir / rec["entry"]
    if not entry_path.exists():
        print(f"[!] Entry missing for {script_id}: {entry_path}")
        return False

    if script_id in active_procs:
        old = active_procs.get(script_id)
        try:
            kill_process_tree(old.pid)
        except Exception:
            pass
        active_procs.pop(script_id, None)

    log_path = script_dir / "output.log"
    log_f = open(log_path, "ab")

    if rec["type"] == "py":
        py_exec = get_python_exec(script_dir)
        cmd = [py_exec, "-u", rec["entry"]]
    else:
        node_path = shutil.which("node")
        if not node_path:
            log_f.write(b"\n[ERROR] Node.js is not installed on this host.\n")
            log_f.close()
            rec["running"] = False
            rec["pid"] = None
            save_data()
            return False
        cmd = [node_path, rec["entry"]]

    env = os.environ.copy()
    env["PYTHONIOENCODING"] = "utf-8"
    env["PYTHONUNBUFFERED"] = "1"

    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            cwd=str(script_dir),
            stdin=asyncio.subprocess.PIPE,
            stdout=log_f,
            stderr=log_f,
            env=env
        )
    except Exception as e:
        try:
            log_f.write(f"\n[SPAWN ERROR] {e}\n".encode())
        except Exception:
            pass
        log_f.close()
        rec["running"] = False
        rec["pid"] = None
        save_data()
        return False

    log_f.close()
    active_procs[script_id] = proc
    rec["running"] = True
    rec["pid"] = proc.pid
    rec["started"] = time.time()
    if not is_auto_restart:
        crash_counts[script_id] = {"count": 0, "last": time.time()}
    save_data()

    # Watch process exit in background
    async def watch_proc():
        await proc.wait()
        active_procs.pop(script_id, None)
        if script_id in data["hosted_scripts"]:
            data["hosted_scripts"][script_id]["running"] = False
            data["hosted_scripts"][script_id]["pid"] = None
            save_data()

        if script_id in stopping_scripts:
            stopping_scripts.discard(script_id)
            return

        if script_id not in data["hosted_scripts"]:
            return

        info = crash_counts.get(script_id, {"count": 0, "last": time.time()})
        now = time.time()
        if now - info["last"] > 600:
            info["count"] = 0
        info["count"] += 1
        info["last"] = now
        crash_counts[script_id] = info

        if info["count"] <= 5 and script_id in data["hosted_scripts"]:
            print(f"[↻] Auto-restarting {script_id} in 5s (attempt {info['count']}/5)...")
            await asyncio.sleep(5)
            if script_id in data["hosted_scripts"] and script_id not in stopping_scripts:
                await start_hosted_script(script_id, is_auto_restart=True)

    asyncio.create_task(watch_proc())
    return True

async def stop_hosted_script(script_id: str, remove_files=True):
    stopping_scripts.add(script_id)
    proc = active_procs.pop(script_id, None)
    if proc:
        try:
            kill_process_tree(proc.pid)
            await asyncio.wait_for(proc.wait(), timeout=3)
        except Exception:
            try:
                proc.kill()
            except Exception:
                pass
    data["hosted_scripts"].pop(script_id, None)
    save_data()
    if remove_files:
        shutil.rmtree(HOSTED_DIR / script_id, ignore_errors=True)
    stopping_scripts.discard(script_id)

# ==================== NOTIFICATIONS ====================
async def notify_user(user_id: int, channel_id, content: str, embed=None):
    bot = client
    try:
        user = await bot.fetch_user(user_id)
        await user.send(content=content, embed=embed)
        return True
    except Exception as e:
        print(f"[DM FAILED] {user_id}: {e}")
    if channel_id:
        try:
            ch = bot.get_channel(int(channel_id)) or await bot.fetch_channel(int(channel_id))
            if ch:
                await ch.send(content=f"<@{user_id}> {content}", embed=embed)
                return True
        except Exception as e:
            print(f"[CHANNEL NOTIFY FAILED] {channel_id}: {e}")
    return False

# ==================== BOT & APPROVAL VIEW ====================
intents = discord.Intents.default()
intents.guilds = True
intents.guild_messages = True
intents.message_content = True

class HosterBot(discord.Client):
    def __init__(self):
        super().__init__(intents=intents)
        self.tree = app_commands.CommandTree(self)
        self._booted = False

    async def setup_hook(self):
        # Register persistent views for pending requests
        for req_id in list(data["pending_scripts"].keys()):
            self.add_view(ApprovalView(req_id))
        await self.tree.sync()
        print("[✓] Slash commands registered.")

    async def on_ready(self):
        print(f"[✓] APP BOT ONLINE: {self.user} ({self.user.id})")
        if self._booted:
            return
        self._booted = True

        hosted_ids = list(data["hosted_scripts"].keys())
        if hosted_ids:
            print(f"[!] Restarting {len(hosted_ids)} hosted script(s)...")
            for idx, sid in enumerate(hosted_ids):
                await asyncio.sleep(3)
                print(f"[~] Starting {sid} ({data['hosted_scripts'][sid]['filename']})...")
                await start_hosted_script(sid)
        else:
            print("[!] No hosted scripts found in database.")

client = HosterBot()

class ApprovalView(discord.ui.View):
    def __init__(self, req_id: str):
        super().__init__(timeout=None)
        self.req_id = req_id
        btn_ok = discord.ui.Button(label="✅ Approve", style=discord.ButtonStyle.success, custom_id=f"approve:{req_id}")
        btn_no = discord.ui.Button(label="❌ Deny", style=discord.ButtonStyle.danger, custom_id=f"deny:{req_id}")
        btn_ok.callback = self.approve_callback
        btn_no.callback = self.deny_callback
        self.add_item(btn_ok)
        self.add_item(btn_no)

    async def approve_callback(self, interaction: discord.Interaction):
        owner_id = get_owner_id()
        if not owner_id or interaction.user.id != owner_id:
            return await interaction.response.send_message("❌ Only Main Owner can approve.", ephemeral=True)

        req = data["pending_scripts"].get(self.req_id)
        if not req:
            return await interaction.response.send_message("ℹ️ This request was already handled.", ephemeral=True)

        await interaction.response.defer()

        pending_folder = PENDING_DIR / self.req_id
        pending_file = pending_folder / req["filename"]
        if not pending_file.exists():
            data["pending_scripts"].pop(self.req_id, None)
            save_data()
            return await interaction.edit_original_response(
                embed=discord.Embed(title="❌ File missing", description="Original pending file not found.", color=0xed4245),
                view=None
            )

        raw_bytes = pending_file.read_bytes()
        hosted_folder = HOSTED_DIR / self.req_id

        try:
            entry, typ = prepare_script_folder(hosted_folder, req["filename"], raw_bytes)
        except Exception as e:
            data["pending_scripts"].pop(self.req_id, None)
            save_data()
            shutil.rmtree(pending_folder, ignore_errors=True)
            await interaction.edit_original_response(
                embed=discord.Embed(title="❌ Failed to prepare script", description=f"`{req['filename']}`\n`{e}`", color=0xed4245),
                view=None
            )
            await notify_user(req["added_by"], req.get("channel_id"), f"❌ Script `{req['filename']}` failed to prepare: **{e}**")
            return

        # Install deps in thread
        try:
            await asyncio.to_thread(install_deps_sync, hosted_folder, entry, typ)
        except Exception as e:
            print(f"[DEP ERROR] {e}")

        data["hosted_scripts"][self.req_id] = {
            "id": self.req_id,
            "filename": req["filename"],
            "entry": entry,
            "type": typ,
            "added_by": req["added_by"],
            "added_by_tag": req.get("added_by_tag", "user"),
            "added_at": time.time(),
            "running": False,
            "pid": None
        }
        data["pending_scripts"].pop(self.req_id, None)
        data["audit_logs"].append({
            "action": "APPROVE_FILE",
            "user_id": req["added_by"],
            "approved_by": interaction.user.id,
            "script_id": self.req_id,
            "filename": req["filename"],
            "time": time.time()
        })
        save_data()
        shutil.rmtree(pending_folder, ignore_errors=True)

        ok = await start_hosted_script(self.req_id)
        await asyncio.sleep(3)

        proc = active_procs.get(self.req_id)
        alive = (proc is not None and proc.returncode is None and self.req_id in data["hosted_scripts"])

        if not alive:
            log_text = read_log_tail(hosted_folder)
            await stop_hosted_script(self.req_id, remove_files=True)
            await interaction.edit_original_response(
                embed=discord.Embed(
                    title="⚠️ Approved but crashed on start",
                    description=f"**File:** `{req['filename']}`\n```\n{log_text}\n```",
                    color=0xfaa61a
                ),
                view=None
            )
            await notify_user(
                req["added_by"], req.get("channel_id"),
                f"❌ Your approved script `{req['filename']}` crashed on start!\n```\n{log_text}\n```"
            )
            return

        # Success: update owner DM
        await interaction.edit_original_response(
            embed=discord.Embed(
                title="✅ Script Approved & Running",
                description=(
                    f"**File:** `{req['filename']}`\n"
                    f"**Type:** `{typ}` | **Entry:** `{entry}`\n"
                    f"**Uploader:** <@{req['added_by']}>"
                ),
                color=0x57f287
            ),
            view=None
        )

        # DM uploader: allowed/approved
        await notify_user(
            req["added_by"], req.get("channel_id"),
            f"✅ Your script `{req['filename']}` has been **approved** by the Main Owner and is now hosted & running 24/7!"
        )

        # Public announcement with @everyone (NO script ID)
        pub_embed = discord.Embed(
            title="📢 New Script Hosted",
            description=(
                f"👤 **Hosted By:** <@{req['added_by']}> (`{req.get('added_by_tag', 'user')}`)\n"
                f"📄 **Filename:** `{req['filename']}`\n"
                f"📦 **Type:** `{typ}`\n"
                f"⏰ **Time:** <t:{int(time.time())}:R>"
            ),
            color=0x2b2d31
        )
        ann_id = get_ann_channel_id()
        if ann_id:
            try:
                ch = client.get_channel(ann_id) or await client.fetch_channel(ann_id)
                if ch:
                    await ch.send(content="@everyone", embed=pub_embed)
            except Exception as e:
                print(f"[ANN FAILED] {e}")

    async def deny_callback(self, interaction: discord.Interaction):
        owner_id = get_owner_id()
        if not owner_id or interaction.user.id != owner_id:
            return await interaction.response.send_message("❌ Only Main Owner can deny.", ephemeral=True)

        req = data["pending_scripts"].pop(self.req_id, None)
        if not req:
            return await interaction.response.send_message("ℹ️ This request was already handled.", ephemeral=True)

        await interaction.response.defer()
        save_data()
        shutil.rmtree(PENDING_DIR / self.req_id, ignore_errors=True)
        data["audit_logs"].append({
            "action": "DENY_FILE",
            "user_id": req["added_by"],
            "denied_by": interaction.user.id,
            "script_id": self.req_id,
            "filename": req["filename"],
            "time": time.time()
        })
        save_data()

        await interaction.edit_original_response(
            embed=discord.Embed(
                title="❌ Script Request Denied",
                description=f"**File:** `{req['filename']}`\n**Uploader:** <@{req['added_by']}>\nDenied by <@{interaction.user.id}>",
                color=0xed4245
            ),
            view=None
        )

        # DM uploader: denied
        await notify_user(
            req["added_by"], req.get("channel_id"),
            f"❌ Your script `{req['filename']}` was **denied** by the Main Owner."
        )

# ==================== SLASH COMMANDS ====================
@client.tree.command(name="info", description="Show information about this bot")
async def info_cmd(interaction: discord.Interaction):
    embed = discord.Embed(
        title="🖤 𝐃𝐀𝐑𝐊 𝐇𝐎𝐒𝐓𝐈𝐍𝐆 𝐒𝐘𝐒𝐓𝐄𝐌 🖤",
        description=(
            "Welcome! I am a script hosting manager bot powered by **Dark**.\n\n"
            "⚡ **Features:** Host `.py`, `.js`, or `.zip` 24/7 with automatic package installation.\n"
            "🛡️ **Approval Required:** Every script is reviewed by the Main Owner before hosting.\n\n"
            "➡️ Use `/hostfile` with your script to request hosting."
        ),
        color=0x2b2d31
    )
    await interaction.response.send_message(embed=embed)

@client.tree.command(name="say", description="Make bot say something (Main Owner only)")
@app_commands.describe(text="The text to send")
async def say_cmd(interaction: discord.Interaction, text: str):
    if interaction.user.id != get_owner_id():
        return await interaction.response.send_message("❌ Only Main Owner can use this.", ephemeral=True)
    await interaction.channel.send(text)
    await interaction.response.send_message("✅ Sent!", ephemeral=True)

@client.tree.command(name="stopall", description="Stop & remove your hosted/pending script")
async def stopall_cmd(interaction: discord.Interaction):
    uid = interaction.user.id
    hosted_ids = [sid for sid, r in data["hosted_scripts"].items() if r.get("added_by") == uid]
    pending_ids = [pid for pid, r in data["pending_scripts"].items() if r.get("added_by") == uid]

    if not hosted_ids and not pending_ids:
        return await interaction.response.send_message("ℹ️ You have no hosted or pending scripts.", ephemeral=True)

    await interaction.response.defer(ephemeral=True)
    removed = 0
    for sid in hosted_ids:
        await stop_hosted_script(sid, remove_files=True)
        removed += 1
    for pid in pending_ids:
        data["pending_scripts"].pop(pid, None)
        shutil.rmtree(PENDING_DIR / pid, ignore_errors=True)
        removed += 1
    save_data()

    await interaction.followup.send(
        f"✅ Stopped & removed **{removed}** of your script(s)/request(s). Other users' scripts are unaffected.",
        ephemeral=True
    )

@client.tree.command(name="hostfile", description="Request to host a .py, .js or .zip script")
@app_commands.describe(file="Upload .py, .js or .zip file")
async def hostfile_cmd(interaction: discord.Interaction, file: discord.Attachment):
    uid = interaction.user.id

    existing_hosted = [r for r in data["hosted_scripts"].values() if r.get("added_by") == uid]
    existing_pending = [r for r in data["pending_scripts"].values() if r.get("added_by") == uid]

    if existing_hosted:
        return await interaction.response.send_message(
            "❌ **You already have a script hosted!**\nRun `/stopall` first before requesting a new script.",
            ephemeral=True
        )
    if existing_pending:
        return await interaction.response.send_message(
            "⏳ **You already have a pending approval request!**\nPlease wait or run `/stopall` to cancel it.",
            ephemeral=True
        )

    if file.size > 25 * 1024 * 1024:
        return await interaction.response.send_message("❌ Max file size is 25 MB.", ephemeral=True)

    await interaction.response.defer(ephemeral=True)

    try:
        raw_bytes = await file.read()
    except Exception as e:
        return await interaction.followup.send(f"❌ Failed to download file: {e}", ephemeral=True)

    req_id = "".join(random.choices(string.ascii_lowercase + string.digits, k=12))
    filename = file.filename or "script.py"

    pending_folder = PENDING_DIR / req_id
    pending_folder.mkdir(parents=True, exist_ok=True)
    (pending_folder / filename).write_bytes(raw_bytes)

    data["pending_scripts"][req_id] = {
        "id": req_id,
        "filename": filename,
        "added_by": uid,
        "added_by_tag": str(interaction.user),
        "channel_id": interaction.channel_id,
        "created_at": time.time()
    }
    data["audit_logs"].append({
        "action": "REQUEST_FILE",
        "user_id": uid,
        "filename": filename,
        "request_id": req_id,
        "time": time.time()
    })
    save_data()

    owner_id = get_owner_id()
    if not owner_id:
        data["pending_scripts"].pop(req_id, None)
        save_data()
        shutil.rmtree(pending_folder, ignore_errors=True)
        return await interaction.followup.send("❌ MAIN_OWNER_ID is not configured correctly.", ephemeral=True)

    view = ApprovalView(req_id)
    client.add_view(view)

    owner_embed = discord.Embed(
        title="🛡️ New Script Host Request",
        description=(
            f"👤 **Requested By:** <@{uid}> (`{interaction.user.name}` | `{uid}`)\n"
            f"📄 **Filename:** `{filename}`\n"
            f"📦 **Size:** {len(raw_bytes) / 1024:.1f} KB\n"
            f"🆔 **Request ID:** `{req_id}`\n"
            f"⏰ **Time:** <t:{int(time.time())}:R>\n\n"
            f"Review the attached file and choose **Approve** or **Deny**."
        ),
        color=0x5865f2
    )

    try:
        owner = await client.fetch_user(owner_id)
        await owner.send(
            embed=owner_embed,
            file=discord.File(io.BytesIO(raw_bytes), filename=filename),
            view=view
        )
    except Exception as e:
        print(f"[OWNER DM FAILED] {e}")
        data["pending_scripts"].pop(req_id, None)
        save_data()
        shutil.rmtree(pending_folder, ignore_errors=True)
        return await interaction.followup.send(
            "❌ Could not send request to Main Owner DM. Make sure owner has DMs open with the bot.",
            ephemeral=True
        )

    await interaction.followup.send(
        f"⏳ **Request sent!** Waiting for <@{owner_id}> approval to host script `{filename}`.",
        ephemeral=True
    )

@client.tree.command(name="auditlog", description="View hosting logs (Main Owner only)")
async def auditlog_cmd(interaction: discord.Interaction):
    if interaction.user.id != get_owner_id():
        return await interaction.response.send_message("❌ Main Owner only.", ephemeral=True)

    lines = []
    for l in list(reversed(data["audit_logs"]))[:15]:
        act = l.get("action")
        t = int(l.get("time", 0))
        if act == "REQUEST_FILE":
            lines.append(f"📥 **Request:** `{l.get('filename')}`\n👤 <@{l.get('user_id')}>\n⏰ <t:{t}:R>")
        elif act == "APPROVE_FILE":
            lines.append(f"✅ **Approved:** `{l.get('filename')}`\n👤 <@{l.get('user_id')}>\n⏰ <t:{t}:R>")
        elif act == "DENY_FILE":
            lines.append(f"❌ **Denied:** `{l.get('filename')}`\n👤 <@{l.get('user_id')}>\n⏰ <t:{t}:R>")
    desc = "\n\n".join(lines) if lines else "No logs."

    embed = discord.Embed(title="📋 Audit Logs (Last 15)", description=desc[:4000], color=0x2b2d31)
    await interaction.response.send_message(embed=embed, ephemeral=True)

@client.tree.command(name="clear", description="Remove scripts of a user (Main Owner only)")
@app_commands.describe(user="The user whose hosted/pending scripts you want to remove")
async def clear_cmd(interaction: discord.Interaction, user: discord.User):
    if interaction.user.id != get_owner_id():
        return await interaction.response.send_message("❌ Main Owner only.", ephemeral=True)

    await interaction.response.defer(ephemeral=True)
    removed = 0
    for sid, rec in list(data["hosted_scripts"].items()):
        if rec.get("added_by") == user.id:
            await stop_hosted_script(sid, remove_files=True)
            removed += 1
    for pid, rec in list(data["pending_scripts"].items()):
        if rec.get("added_by") == user.id:
            data["pending_scripts"].pop(pid, None)
            shutil.rmtree(PENDING_DIR / pid, ignore_errors=True)
            removed += 1
    save_data()
    data["audit_logs"].append({
        "action": "CLEAR_SCRIPTS",
        "user_id": interaction.user.id,
        "target_user": user.id,
        "count": removed,
        "time": time.time()
    })
    save_data()
    await interaction.followup.send(f"✅ Removed **{removed}** hosted/pending script(s) of <@{user.id}>.", ephemeral=True)

# ==================== START ====================
if __name__ == "__main__":
    token = str(config.APP_BOT_TOKEN or "").strip()
    if not token or "YAHAN" in token:
        print("❌ ERROR: config.py (ya env) me APP_BOT_TOKEN nahi daala hai!")
        sys.exit(1)
    if not get_owner_id():
        print("⚠️ WARNING: MAIN_OWNER_ID sahi nahi hai! Approval DM kaam nahi karega.")
    client.run(token)
