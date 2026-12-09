# Pester 5 tests of install/windows.ps1. CI runs them on Windows PowerShell 5.1
# (.github/workflows/windows.yml). The tests that need Windows skip elsewhere.
#
# Keep this file ASCII: Windows PowerShell 5.1 reads a file without a BOM as
# ANSI.

BeforeDiscovery {
    $onWindows = ($env:OS -eq 'Windows_NT')
}

BeforeAll {
    $installDir = Split-Path -Parent $PSScriptRoot
    $repoRoot = Split-Path -Parent $installDir
    $scriptPath = Join-Path $installDir 'windows.ps1'

    # The script runs the setup when it loads. So the tests take its parts from
    # the syntax tree: the parameters with their defaults, the settings at the
    # top, and the functions. They leave out the last statement, the try block
    # that runs Invoke-Main.
    $tokens = $null
    $parseErrors = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseFile($scriptPath, [ref]$tokens, [ref]$parseErrors)
    $parts = @()
    foreach ($p in $ast.ParamBlock.Parameters) {
        $default = '$false'
        if ($p.DefaultValue) { $default = $p.DefaultValue.Extent.Text }
        $parts += "$($p.Name.Extent.Text) = $default"
    }
    foreach ($s in $ast.EndBlock.Statements) {
        if ($s -isnot [System.Management.Automation.Language.TryStatementAst]) { $parts += $s.Extent.Text }
    }
    . ([scriptblock]::Create($parts -join "`n"))

    # Returns the lines of one [section] of a TOML file.
    function Get-Section([string[]]$Lines, [string]$Name) {
        $on = $false
        foreach ($l in $Lines) {
            if ($l -match '^\[') { $on = ($l -eq "[$Name]"); continue }
            if ($on) { $l }
        }
    }

    # Points the temporary folder of .NET to an empty folder, so a test can see
    # the files that a function leaves.
    function Set-TempDir {
        $script:SavedTemp = @{ TMP = $env:TMP; TEMP = $env:TEMP; TMPDIR = $env:TMPDIR }
        $dir = Join-Path $TestDrive ([guid]::NewGuid().ToString())
        $null = New-Item -ItemType Directory -Path $dir
        $env:TMP = $dir
        $env:TEMP = $dir
        $env:TMPDIR = $dir
        return $dir
    }

    function Reset-TempDir {
        $env:TMP = $script:SavedTemp.TMP
        $env:TEMP = $script:SavedTemp.TEMP
        $env:TMPDIR = $script:SavedTemp.TMPDIR
    }
}

Describe 'windows.ps1' {
    It 'parses without errors in this PowerShell' {
        $parseErrors | Should -BeNullOrEmpty
    }

    It 'has a try block that runs Invoke-Main as its last statement' {
        $last = $ast.EndBlock.Statements[-1]
        $last | Should -BeOfType ([System.Management.Automation.Language.TryStatementAst])
        $last.Body.Extent.Text | Should -Match 'Invoke-Main'
    }
}

Describe 'Convert-Config' {
    BeforeAll {
        $imageConfig = @(Get-Content -LiteralPath (Join-Path $repoRoot 'docker/voidwall-image.toml'))
    }

    It 'turns on the reverse proxy and uncomments the <Block> routes of the image config' -ForEach @(
        @{ Block = 'ollama'; Port = 11434; OtherPort = 1234 }
        @{ Block = 'lmstudio'; Port = 1234; OtherPort = 11434 }
    ) {
        $out = Convert-Config $imageConfig $Block
        $lines = @($out -split "`n")

        Get-Section $lines 'reverse_proxy' | Should -Contain 'enabled = true'
        Get-Section $lines 'reverse_proxy' | Should -Not -Contain 'enabled = false'
        @($lines | Where-Object { $_ -ceq '[[reverse_proxy.routes]]' }).Count | Should -Be 2
        $lines | Should -Contain 'path_prefix = "/v1/chat/completions"'
        $lines | Should -Contain 'format = "openai-chat"'
        $lines | Should -Contain "upstream = `"http://host.docker.internal:$Port`""
        $lines | Should -Contain "# upstream = `"http://host.docker.internal:$OtherPort`""
    }

    It 'changes only the enabled line and the lines of the <Block> block' -ForEach @(
        @{ Block = 'ollama' }
        @{ Block = 'lmstudio' }
    ) {
        $lines = @((Convert-Config $imageConfig $Block) -split "`n")

        # One more line: the output ends with a newline.
        $lines.Count | Should -Be ($imageConfig.Count + 1)
        $lines[-1] | Should -BeExactly ''

        $start = [array]::IndexOf($imageConfig, "# >>> $Block")
        $end = [array]::IndexOf($imageConfig, "# <<< $Block")
        $proxy = [array]::IndexOf($imageConfig, '[reverse_proxy]')
        $enabled = $proxy + 1
        while ($imageConfig[$enabled] -cne 'enabled = false') { $enabled++ }
        $expected = @((($start + 1)..($end - 1)) + $enabled | Sort-Object)

        $changed = @(0..($imageConfig.Count - 1) | Where-Object { $lines[$_] -cne $imageConfig[$_] })
        $changed | Should -Be $expected
    }

    It 'gives the same output for lines that end with CR' {
        $crlf = @($imageConfig | ForEach-Object { "$_`r" })
        $out = Convert-Config $crlf 'ollama'
        $out | Should -BeExactly (Convert-Config $imageConfig 'ollama')
        $out | Should -Not -Match "`r"
    }

    It 'turns on only the reverse proxy, not another section that is off' {
        $lines = @(
            '[forward_proxy]', 'enabled = false', '',
            '[reverse_proxy]', 'enabled = false', '',
            '# >>> ollama', '# [[reverse_proxy.routes]]', '#', '# path_prefix = "/"', '# <<< ollama'
        )
        $out = @((Convert-Config $lines 'ollama') -split "`n")
        Get-Section $out 'forward_proxy' | Should -Contain 'enabled = false'
        Get-Section $out 'reverse_proxy' | Should -Contain 'enabled = true'
        $out | Should -Contain '[[reverse_proxy.routes]]'
        $out | Should -Contain ''
        $out | Should -Contain 'path_prefix = "/"'
    }

    It 'stops when the image config has no <Block> block' -ForEach @(
        @{ Block = 'ollama' }
        @{ Block = 'lmstudio' }
    ) {
        $noBlock = @($imageConfig | Where-Object { $_ -notmatch "^# (>>>|<<<) $Block\s*$" })
        { Convert-Config $noBlock $Block 6>$null } | Should -Throw 'VOIDWALL_SETUP_FAILED'
    }

    It 'stops when the image config does not turn off the reverse proxy' {
        $on = @($imageConfig | ForEach-Object { $_ -replace '^enabled = false$', 'enabled = true' })
        { Convert-Config $on 'ollama' 6>$null } | Should -Throw 'VOIDWALL_SETUP_FAILED'
    }
}

Describe 'Invoke-Native' {
    BeforeAll {
        # This PowerShell runs as the native program: powershell.exe or pwsh.
        $self = (Get-Process -Id $PID).Path
        $childArgs = @('-NoProfile', '-NonInteractive', '-Command',
            "[Console]::Out.WriteLine('vw-stdout-line'); [Console]::Error.WriteLine('vw-stderr-line'); exit 3")
    }

    BeforeEach { $tempDir = Set-TempDir }
    AfterEach { Reset-TempDir }

    It 'returns the exit code, stdout, and stderr, and does not throw on stderr' {
        $ErrorActionPreference | Should -Be 'Stop'
        $r = Invoke-Native $self $childArgs
        $r.Code | Should -Be 3
        $r.Out.Trim() | Should -BeExactly 'vw-stdout-line'
        $r.Err | Should -Match 'vw-stderr-line'
    }

    It 'removes its temporary file' {
        $null = Invoke-Native $self $childArgs
        Get-ChildItem -LiteralPath $tempDir | Should -BeNullOrEmpty
    }
}

Describe 'Invoke-Http' {
    BeforeAll {
        $script:Curl = Get-CurlExe

        # A local HTTP server. It answers 201, and its body is the request
        # line, a newline, and the request body.
        $listener = New-Object System.Net.Sockets.TcpListener ([System.Net.IPAddress]::Loopback, 0)
        $listener.Start()
        $port = $listener.LocalEndpoint.Port
        $server = [powershell]::Create()
        $null = $server.AddScript({
            param($Listener)
            try {
                while ($true) {
                    $client = $Listener.AcceptTcpClient()
                    try {
                        $stream = $client.GetStream()
                        $head = New-Object 'System.Collections.Generic.List[byte]'
                        $one = New-Object byte[] 1
                        while (-not ($head.Count -ge 4 -and $head[$head.Count - 4] -eq 13 -and
                                $head[$head.Count - 3] -eq 10 -and $head[$head.Count - 2] -eq 13 -and
                                $head[$head.Count - 1] -eq 10)) {
                            if ($stream.Read($one, 0, 1) -eq 0) { break }
                            $head.Add($one[0])
                        }
                        $headText = [Text.Encoding]::ASCII.GetString($head.ToArray())
                        $length = 0
                        if ($headText -match '(?im)^content-length:\s*(\d+)') { $length = [int]$Matches[1] }
                        $body = New-Object byte[] $length
                        $read = 0
                        while ($read -lt $length) {
                            $n = $stream.Read($body, $read, $length - $read)
                            if ($n -eq 0) { break }
                            $read += $n
                        }
                        $requestLine = ($headText -split "`r`n")[0]
                        $payload = [byte[]]([Text.Encoding]::UTF8.GetBytes("$requestLine`n") + $body)
                        $header = [Text.Encoding]::ASCII.GetBytes(
                            "HTTP/1.1 201 Created`r`nContent-Length: $($payload.Length)`r`nConnection: close`r`n`r`n")
                        $stream.Write($header, 0, $header.Length)
                        $stream.Write($payload, 0, $payload.Length)
                        $stream.Flush()
                    } finally {
                        $client.Close()
                    }
                }
            } catch {
                # The listener stopped.
                return
            }
        }).AddArgument($listener)
        $null = $server.BeginInvoke()
    }

    AfterAll {
        if ($listener) { $listener.Stop() }
        if ($server) { $server.Dispose() }
    }

    BeforeEach { $tempDir = Set-TempDir }
    AfterEach { Reset-TempDir }

    It 'uses curl.exe, not the curl alias of Windows PowerShell' -Skip:(-not $onWindows) {
        Split-Path -Leaf $script:Curl | Should -Be 'curl.exe'
    }

    It 'sends a JSON body without a change, and returns the status and the body' {
        # Quotes, a backslash, and non-ASCII text: Windows PowerShell 5.1 changes
        # quotes in the arguments of a program, and the body goes through a file.
        $text = 'za' + [char]0x017C + [char]0x00F3 + [char]0x0142 + 'w'
        $body = (@{ model = 'a "b" \c'; text = $text } | ConvertTo-Json -Compress)
        $r = Invoke-Http 'POST' "http://127.0.0.1:$port/v1/chat/completions" $body
        $r.Status | Should -Be 201
        $r.Body | Should -BeExactly "POST /v1/chat/completions HTTP/1.1`n$body"
    }

    It 'sends a GET without a body' {
        $r = Invoke-Http 'GET' "http://127.0.0.1:$port/readyz"
        $r.Status | Should -Be 201
        $r.Body | Should -BeExactly "GET /readyz HTTP/1.1`n"
    }

    It 'returns status 0 when nothing listens' {
        $free = New-Object System.Net.Sockets.TcpListener ([System.Net.IPAddress]::Loopback, 0)
        $free.Start()
        $freePort = $free.LocalEndpoint.Port
        $free.Stop()
        (Invoke-Http 'GET' "http://127.0.0.1:$freePort/" '' 5).Status | Should -Be 0
    }

    It 'removes its temporary files' {
        $null = Invoke-Http 'POST' "http://127.0.0.1:$port/" '{"a":1}'
        Get-ChildItem -LiteralPath $tempDir | Should -BeNullOrEmpty
    }
}

Describe 'PATH of the session' -Skip:(-not $onWindows) {
    BeforeEach { $savedPath = $env:Path }
    AfterEach { $env:Path = $savedPath }

    It 'Add-SessionPath puts a folder first, once' {
        $dir = Join-Path $TestDrive 'bin'
        Add-SessionPath $dir
        Add-SessionPath $dir
        $parts = @($env:Path -split ';')
        $parts[0] | Should -Be $dir
        @($parts | Where-Object { $_ -eq $dir }).Count | Should -Be 1
    }

    It 'Update-SessionPath adds a folder of the Windows PATH that the session does not have, once' {
        $machine = @([Environment]::GetEnvironmentVariable('Path', 'Machine') -split ';' | Where-Object { $_ -ne '' })
        $dir = [Environment]::ExpandEnvironmentVariables($machine[0])
        $env:Path = (@($env:Path -split ';' | Where-Object { $_ -ne $dir }) -join ';')

        Update-SessionPath
        $once = $env:Path
        Update-SessionPath

        @($env:Path -split ';' | Where-Object { $_ -eq $dir }).Count | Should -Be 1
        $env:Path | Should -BeExactly $once
    }
}

Describe 'Test-Pc' -Skip:(-not $onWindows) {
    It 'passes on the runner, which has an x64 CPU with AVX2' {
        $out = Test-Pc 6>&1 | Out-String
        $out | Should -Match '\[ok\] x64 CPU'
        $out | Should -Match '\[ok\] The CPU has AVX2'
        $out | Should -Match '\[ok\] Windows build'
    }
}
