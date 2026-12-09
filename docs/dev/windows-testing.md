# Windows Testing

The Docker of GitHub-hosted Windows runners runs only Windows containers. So CI does not
test [../windows.md](../windows.md). Test it by hand in a Windows 11
virtual machine on a
Linux host with KVM. Do it before a release that changes `windows.md` or a recipe that it
names, and once a quarter, because Docker Desktop changes.

CI tests the parts of `install/windows.ps1` that do not need Docker. The workflow
`.github/workflows/windows.yml` runs on a Windows runner when the script,
`docker/voidwall-image.toml`, or the workflow changes. It parses the script with Windows
PowerShell 5.1 and PowerShell 7, runs PSScriptAnalyzer with
`install/tests/PSScriptAnalyzerSettings.psd1`, and runs the Pester 5 tests in
`install/tests/` on Windows PowerShell 5.1. The tests that need Windows skip in `pwsh` on
Linux. To run the tests on Linux, use a `pwsh` that has curl and Pester 5:

```bash
pwsh -NoProfile -c 'Invoke-Pester install/tests -Output Detailed'
```

## What the host needs

| | Requirement | Check |
|---|---|---|
| CPU | x86-64-v3 with AMD-V or VT-x | `grep -m1 -ow 'svm\|vmx' /proc/cpuinfo` |
| Nested virtualization | On. WSL 2 runs Hyper-V inside the VM. | `cat /sys/module/kvm_amd/parameters/nested` (or `kvm_intel`) prints `1` or `Y` |
| Memory | 16 GiB for the VM | `free -g` |
| Disk | 100 GiB for the VM disk | `df -h /var/lib/libvirt` |

## 1. Install the VM tools

```bash
sudo apt install qemu-system-x86 libvirt-daemon-system virtinst virt-manager \
    virt-viewer swtpm swtpm-tools ovmf
sudo usermod -aG libvirt,kvm "$USER"
```

Log out and in again. `virsh -c qemu:///system list` then works without `sudo`.

## 2. Get Windows 11

Download the Windows 11 Enterprise evaluation ISO (x64) from the Microsoft Evaluation
Center. Take the newest Windows 11 Enterprise version, not LTSC, which leaves out parts
that home users have. The evaluation runs for 90 days. After that, make a new VM.

Move the ISO to the folder of libvirt. QEMU runs as the user `libvirt-qemu`, which
cannot read a file in your home folder:

```bash
sudo mv ~/Downloads/<windows-11-evaluation>.iso /var/lib/libvirt/images/win11-eval.iso
```

## 3. Make the VM

```bash
virt-install --connect qemu:///system --name win11-voidwall \
    --os-variant win11 --memory 16384 --vcpus 8 \
    --cpu host-passthrough --boot uefi \
    --tpm backend.type=emulator,backend.version=2.0,model=tpm-crb \
    --disk size=100,bus=sata --network network=default,model=e1000e \
    --cdrom /var/lib/libvirt/images/win11-eval.iso --graphics spice
```

- `--cpu host-passthrough` gives the VM the real CPU flags: the AVX2 and FMA of
  x86-64-v3, and `svm` or `vmx` for Hyper-V.
- `--boot uefi` and `--tpm` meet the Windows 11 setup checks.
- A SATA disk and an `e1000e` network card need no extra drivers.

Install Windows. Then run Windows Update until it finds no more updates. In PowerShell,
check that `winget --version` works: on a new Windows, winget can need some minutes, or an
update of App Installer from the Microsoft Store.

Shut down the VM, and keep a copy of its disk with Windows only. Test 0 starts from it:

```bash
sudo cp --sparse=always /var/lib/libvirt/images/win11-voidwall.qcow2 \
    /var/lib/libvirt/images/win11-windows-only.qcow2
```

To start a test from a copy, shut down the VM, and copy the file back:

```bash
virsh -c qemu:///system destroy win11-voidwall 2>/dev/null
sudo cp --sparse=always /var/lib/libvirt/images/win11-windows-only.qcow2 \
    /var/lib/libvirt/images/win11-voidwall.qcow2
```

## 4. Install WSL 2, Docker Desktop, and the apps

1. Do step 1 of [../windows.md](../windows.md).
2. In the Ubuntu terminal, run `docker info --format '{{.OSType}}'`. It must print
   `linux`. If WSL 2 does not start, nested virtualization does not work in this VM: see
   [If WSL 2 does not start](#if-wsl-2-does-not-start).
3. Install the Windows versions of Ollama, LM Studio, and the AnythingLLM desktop app.
   The VM has no GPU, so use small models, for example `gemma3:1b` and
   `google/gemma-3-1b`.

Shut down the VM, and keep a second copy of its disk, with the apps. Tests 1 to 8 start
from it:

```bash
sudo cp --sparse=always /var/lib/libvirt/images/win11-voidwall.qcow2 \
    /var/lib/libvirt/images/win11-with-apps.qcow2
```

## 5. Test

Use the Voidwall image of the release. Type each command in the Ubuntu terminal.

| # | Test | Pass when |
|---|---|---|
| 0 | From the Windows-only copy, with no WSL, Docker Desktop, or Ollama: the [Quick setup](../windows.md#quick-setup) command, as a normal user. Then run it again. | It installs WSL 2, Docker Desktop, and Ollama, and its three tests pass. The second run replaces its container. |
| 1 | `docker info --format '{{.OSType}}'` | It prints `linux` |
| 2 | Every step of [../quick-start.md](../quick-start.md) | Each answer is the answer that the page shows |
| 3 | `--print-config > voidwall.toml`, then `--validate` with the file mounted | The validation passes |
| 4 | Every step of the [Ollama recipe](../recipes/ollama.md), with the "On Windows" part of step 1 | Step 4 gets the 400 that the page shows. A clean message gets the model's answer. |
| 5 | Every step of the [LM Studio recipe](../recipes/lm-studio.md), with the "On Windows" part of step 1 | The same as test 4 |
| 6 | Every step of the [AnythingLLM recipe](../recipes/anythingllm.md), with Ollama and with [The desktop app](../recipes/anythingllm.md#the-desktop-app) | A clean message gets the model's answer. A prompt injection gets `400 content blocked`. |
| 7 | After tests 4 to 6, `docker stats --no-stream voidwall` | Memory is below the WSL 2 limit |
| 8 | In Windows PowerShell 5.1, the curl command of quick start step 3, and `docker run --rm ghcr.io/adaqus/voidwall --print-config > voidwall.toml` | The JSON body fails, and the file is UTF-16. If either works, change the PowerShell warning in `windows.md`. |

Tests 4 to 6 check that `host.docker.internal` reaches an app that listens only on
`127.0.0.1` of the Windows host. `windows.md` says that it does.

## 6. After the test

Write the versions: Voidwall, Docker Desktop, Windows (`winver`), and each app.

When every test passes:

- In `windows.md`, put a "Tested with" line in place of the "Not tested yet" notice.
- In each tested recipe, add Windows to its "Tested with" line.
- In `hardware.md`, keep only macOS in the "Not tested yet" notice.
- Change `about.md` and the root `README.md`, which say that the recipes were tested on
  Linux.
- In `../AGENTS.md`, rule 7, keep only macOS as not tested.
- Run the `docs-sync` skill. It also changes the website.

When a test fails, change `windows.md` or file the bug before the release.

## If WSL 2 does not start

On the host, check that nested virtualization is on (see [What the host needs](#what-the-host-needs)),
and that the VM uses `--cpu host-passthrough`. If WSL 2 still does not start, use a cloud
VM that supports nested virtualization, for example an Azure Dv5 VM with Windows 11. Run
the same tests there.
