# Windows

On Windows, Voidwall runs in Docker Desktop with the WSL 2 backend. The image is the same
Linux image. WSL 2 runs it in a Linux virtual machine on your real CPU, with no
emulation.

> **Not tested yet:** Docker Desktop on Windows. The steps below are not yet tested end
> to end.

## What you need

| | Requirement |
|---|---|
| Windows | Windows 11, x64. Windows on Arm is not supported: there is no ARM build. |
| CPU | x86-64-v3, as on Linux. See [hardware.md](hardware.md). |
| Docker | Docker Desktop with the WSL 2 backend, the default. |
| Memory | 4 GiB for Voidwall inside WSL 2. See [Memory](#memory). |

Docker Desktop is free for personal use, and for companies with fewer than 250 employees
and less than $10 million of annual revenue. Other companies need a paid Docker plan.

## Quick setup

A script does the whole setup. Open Windows PowerShell from the Start menu, and run the
command below. You do not need "Run as administrator": when a step needs admin rights,
Windows asks you.

```powershell
irm https://raw.githubusercontent.com/adaqus/voidwall/main/install/windows.ps1 | iex
```

The script asks before it installs anything. It does these steps:

1. It checks the CPU, Windows, and the memory.
2. If they are missing, it installs WSL 2 and Docker Desktop with winget. After the
   installation of WSL 2, restart Windows and run the script again.
3. It starts Docker Desktop. When the script installs Docker Desktop, you accept the
   Docker Subscription Service Agreement. You do not need a Docker account: if Docker
   Desktop asks you to sign in, select Skip.
4. It finds Ollama or the server of LM Studio. If neither runs, it can install Ollama and
   download the model `gemma3:1b`.
5. It writes a config for that model server to `%LOCALAPPDATA%\Voidwall\voidwall.toml`,
   and starts Voidwall in a container named `voidwall`.
6. It sends three tests: Voidwall reaches the model server, a prompt injection is
   blocked, and a clean message gets the model's answer.
7. It prints the base URL, `http://localhost:8082/v1`, and the values to enter in
   AnythingLLM or in another app.

Voidwall runs only while Docker Desktop runs. Each time Docker Desktop starts, Voidwall
starts again.

To update Voidwall, run the script again. It downloads the newest release, writes a new
config, and keeps the old config as `voidwall.toml.bak`. If you changed the config, copy
your changes from the `.bak` file to the new config, and run `docker restart voidwall`.

To give options to the script, run it in this way:

```powershell
& ([scriptblock]::Create((irm https://raw.githubusercontent.com/adaqus/voidwall/main/install/windows.ps1))) -Upstream lmstudio
```

| Option | Does |
|---|---|
| `-Upstream lmstudio` | Use LM Studio. The default, `auto`, takes the model server that runs, and Ollama when both run. |
| `-Port 8083` | Use another port for apps. The default is `8082`. |
| `-AdminPort 9091` | Use another port for the admin server. The default is `9090`. |
| `-Image ghcr.io/adaqus/voidwall:<version>` | Use another release. The default is `latest`. |
| `-Yes` | Answer yes to each question. |
| `-Uninstall` | Remove the container and the config folder. Docker Desktop and the models stay. |

To set up Voidwall by hand instead, do the steps below.

## 1. Install Ubuntu and Docker Desktop

1. Open PowerShell and run `wsl --install -d Ubuntu`. Restart Windows if it asks you.
2. Install Docker Desktop from [docker.com](https://www.docker.com/products/docker-desktop/).
   Keep the "Use WSL 2" option.
3. In Docker Desktop, open **Settings > Resources > WSL integration**, and turn on
   Ubuntu.

## 2. Use the Ubuntu terminal

Open **Ubuntu** from the Start menu. Type every command of these docs in the Ubuntu
terminal. The commands then work as they are written, also `curl` and `>`. Only a
command for a Windows app, such as `ollama pull`, goes in PowerShell. The step says so.

> **Do not type the other commands in PowerShell.** Windows PowerShell changes the quotes in a
> JSON body such as `-d '{...}'`, and its `>` writes a UTF-16 file, which is not valid
> TOML.

Check that Docker runs Linux containers. This command prints `linux`:

```bash
docker info --format '{{.OSType}}'
```

Now do the steps in [quick-start.md](quick-start.md).

## Apps on the Windows host

LM Studio, Ollama, and the AnythingLLM desktop app can run as Windows apps. The
recipes tell what to do on Windows: step 1 of the
[LM Studio recipe](recipes/lm-studio.md#on-windows) and of the
[Ollama recipe](recipes/ollama.md#on-windows), and
[The desktop app](recipes/anythingllm.md#the-desktop-app) in the AnythingLLM recipe.

## Memory

WSL 2 uses at most half of the memory of your PC. To change the limit, put these lines
in the file `%UserProfile%\.wslconfig`:

```ini
[wsl2]
memory=8GB
```

Then run `wsl --shutdown` in PowerShell, and start Docker Desktop again.

## Files

Keep `voidwall.toml` in your Ubuntu home folder (`~`), not in a Windows folder under
`/mnt/c`. A file under `/mnt/c` works, but WSL 2 reads it more slowly.
